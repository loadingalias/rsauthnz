//! The site of the health record: the route set of its `Auth`, its pages, the chart of each ward, and the routes of
//! the agents.

use core::num::NonZeroUsize;
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request as AxumRequest;
use axum::http::{Request, Response, header};
use axum::routing::{get, post};
use rsauthnz::auth::{self, Auth};
use rsauthnz::authz::Granted;
use rsauthnz::bridge::{Client, Format, Resource as BridgeResource, Scope};
use rsauthnz::cbor::Value;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::id::{Agent, AuthorityVersion, Human, Id};
use rsauthnz::store::Capacity;
use rsauthnz::store::driver::{Answer, Lookup, Plan};
use rsauthnz::transition::{OperationId, Proposal, Recovery};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::routes::{self, AGENT_PAGE, BODY_BYTES_MAX, CONSENT_PAGE};
use rsauthnz_http::{Problem, Routes, machine_json};
use rscodec::json;

use super::agent::{Dose, DoseId};
use super::{CHART_READ, Clock, DOSE_RECORD, Error, ORIGIN, PATIENTS, Staff, action, members, ward};

/// The capacity of the replay records of the signatures of the agents. A record lives for the window of its signature,
/// 10 seconds for the ward agent, plus the skew of an agent (30 seconds) and twice the bound of the clock: about 42
/// seconds. So the record keeps 64 agents that each sign about 24 requests each second.
const REPLAY_CAPACITY: Capacity = Capacity {
    records_max: 65_536,
    share_max: 1_024,
    shards: NonZeroUsize::MIN,
};

/// The most vital signs that the chart of a ward keeps: a new reading replaces the oldest one.
const VITALS_MAX: usize = 64;

/// The doses of the chart of a ward at which the record refuses a new dose, because a chart never drops a dose. The
/// doses that commit while the check runs can still enter, at most one for each waiting commit.
const DOSES_MAX: usize = 1_024;

/// The OAuth client of the clinical assistant, which the record configures.
pub(crate) const ASSISTANT: &str = "clinical-assistant";

/// The redirect URI of the clinical assistant: a loopback listener on a port that it picks at each start.
pub(crate) const ASSISTANT_REDIRECT: &str = "http://127.0.0.1:33418/callback";

/// The path of the chart: the resource of the bearer bridge, and the route of each chart read.
pub(crate) const CHART: &str = "/chart";

/// One entry of a chart: who did it, for whom, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    /// The patient.
    patient: String,
    /// The text of the entry, such as `pulse 72, SpO2 98` or `paracetamol 1000 mg`.
    text: String,
    /// The agent that recorded it.
    agent: Id<Agent>,
    /// The nurse who owns the agent and granted it the action.
    nurse: Id<Human>,
    /// The time of the record, in seconds since the Unix epoch.
    at: u64,
}

/// The chart of each ward: its latest vital signs and its doses. A dose enters the chart only after its commit.
#[derive(Debug, Default)]
pub struct Chart {
    vitals: BTreeMap<String, VecDeque<Entry>>,
    doses: BTreeMap<String, BTreeMap<[u8; 16], Entry>>,
}

impl Chart {
    /// Keeps the vital signs `text` of `patient` of `ward`, which the agent of `scope` recorded at `at`.
    pub(crate) fn vitals(&mut self, ward: &str, patient: &str, text: String, scope: &Granted, at: u64) {
        let vitals = self.vitals.entry(ward.into()).or_default();
        if vitals.len() == VITALS_MAX {
            vitals.pop_front();
        }
        vitals.push_back(entry(patient, text, scope, at));
    }

    /// Keeps the committed dose `dose`, which the agent of `scope` recorded at `at`, once.
    fn dose(&mut self, dose: &Dose, scope: &Granted, at: u64) {
        let text = format!("{} {} mg", dose.drug, dose.mg);
        let doses = self.doses.entry(dose.ward.clone()).or_default();
        doses
            .entry(dose.id.0)
            .or_insert_with(|| entry(&dose.patient, text, scope, at));
    }

    /// The number of doses of `ward`.
    #[must_use]
    pub fn doses(&self, ward: &str) -> usize {
        self.doses.get(ward).map_or(0, BTreeMap::len)
    }

    /// The JSON of the chart of `ward`: `{"ward","patients","vitals","doses"}`, each entry
    /// `{"patient","text","agent","nurse","at"}`.
    fn json(&self, ward: &str) -> Result<Vec<u8>, json::Error> {
        let patients = PATIENTS
            .iter()
            .find(|(name, _)| *name == ward)
            .map_or(&[][..], |(_, list)| list);
        let vitals = self.vitals.get(ward).into_iter().flatten();
        let doses = self.doses.get(ward).into_iter().flat_map(BTreeMap::values);
        let entries = |list: &mut json::Array<'_>, entries: &mut dyn Iterator<Item = &Entry>| {
            for entry in entries {
                list.item().object(|out| {
                    out.member("patient").str(&entry.patient)?;
                    out.member("text").str(&entry.text)?;
                    out.member("agent").str(&entry.agent.to_string())?;
                    out.member("nurse").str(&entry.nurse.to_string())?;
                    out.member("at").u64(entry.at)
                })?;
            }
            Ok(())
        };
        let mut out = vec![0; 64 * 1024 + 256 * (VITALS_MAX + DOSES_MAX)];
        let len = json::write(&mut out, |place| {
            place.object(|chart| {
                chart.member("ward").str(ward)?;
                chart
                    .member("patients")
                    .array(|list| patients.iter().try_for_each(|patient| list.item().str(patient)))?;
                chart
                    .member("vitals")
                    .array(|list| entries(list, &mut vitals.clone()))?;
                chart.member("doses").array(|list| entries(list, &mut doses.clone()))
            })
        })?;
        out.truncate(len);
        Ok(out)
    }
}

fn entry(patient: &str, text: String, scope: &Granted, at: u64) -> Entry {
    Entry {
        patient: patient.into(),
        text,
        agent: scope.agent().clone(),
        nurse: scope.owner().clone(),
        at,
    }
}

/// The health record: the route set of its `Auth`, and the chart of each ward.
#[derive(Clone, Debug)]
pub struct HealthRecord {
    routes: Routes<Memory>,
    chart: Arc<Mutex<Chart>>,
}

impl HealthRecord {
    /// The record at `origin`, with its site secret and its issuer key in the custody of `directory`, on the memory
    /// binding `store` with the clock `clock`.
    ///
    /// # Errors
    ///
    /// The errors of the custody and of the build of the `Auth`.
    pub async fn start(origin: &str, directory: &Path, store: Memory, clock: Clock) -> Result<Self, Error> {
        private_directory(directory)?;
        let custody = Arc::new(FileCustody::open(directory, Isolation::User)?);
        let store = store.with_capacity(REPLAY_CAPACITY).with_clock(Arc::clone(&clock));
        let policy = Staff(AuthorityVersion::new(auth::authority(), &[1])?);
        let assistant = Client {
            id: ASSISTANT.into(),
            name: "Clinical assistant".into(),
            redirects: vec![ASSISTANT_REDIRECT.into()],
            jwks: None,
        };
        let chart = BridgeResource {
            uri: format!("{origin}{CHART}"),
            audience: auth::audience(),
            format: Format::Native,
        };
        let read = Scope {
            name: "chart.read".into(),
            action: action(CHART_READ),
        };
        let build = Auth::builder(origin, "Regional health record")
            .authorization(policy)
            .issuer(Arc::clone(&custody))
            .bridge(vec![assistant], vec![chart], vec![read])
            .build(store, &*custody, move || clock());
        let routes = Routes::new(build.await?)?;
        let chart = Arc::new(Mutex::new(Chart::default()));
        Ok(Self { routes, chart })
    }

    /// The record of the example on the memory binding, with no fault.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::start`].
    pub async fn local(directory: &Path, clock: Clock) -> Result<Self, Error> {
        Self::start(ORIGIN, directory, Memory::new(Schedule::None), clock).await
    }

    /// The route set of the record.
    #[must_use]
    pub const fn routes(&self) -> &Routes<Memory> {
        &self.routes
    }

    /// The chart of each ward.
    pub fn chart(&self) -> std::sync::MutexGuard<'_, Chart> {
        self.chart.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The pages of the record, the routes of the agents, and the route set of its `Auth`.
    pub fn router(&self) -> Router {
        let page = |text: &'static str| {
            get(move || async move {
                let mut response = Response::new(Body::from(text));
                let html = header::HeaderValue::from_static("text/html; charset=utf-8");
                response.headers_mut().insert(header::CONTENT_TYPE, html);
                response
            })
        };
        let record = self.clone();
        let chart = move |request: AxumRequest| async move { record.serve(request, Self::read).await };
        let record = self.clone();
        let dose = move |request: AxumRequest| async move { record.serve(request, Self::record_dose).await };
        let record = self.clone();
        let outcome = move |request: AxumRequest| async move { record.serve(request, Self::outcome).await };
        let record = self.clone();
        let fallback = move |request: AxumRequest| async move {
            record
                .serve(request, |record, request| async move {
                    Ok(record.routes.serve(request).await)
                })
                .await
        };
        Router::new()
            .route("/", page(include_str!("../www/index.html")))
            .route(AGENT_PAGE, page(include_str!("../www/agent.html")))
            .route(CONSENT_PAGE, page(include_str!("../www/consent.html")))
            .route(CHART, get(chart))
            .route("/doses", post(dose))
            .route("/doses/outcome", post(outcome))
            .fallback(fallback)
    }

    /// The response of `route` to `request`, whose body has at most [`BODY_BYTES_MAX`] bytes.
    async fn serve<F, R>(self, request: AxumRequest, route: F) -> Response<Body>
    where
        F: FnOnce(Self, Request<Bytes>) -> R,
        R: Future<Output = Result<Response<Vec<u8>>, Problem>>,
    {
        let (parts, body) = request.into_parts();
        let served = match axum::body::to_bytes(body, BODY_BYTES_MAX).await {
            Ok(body) => route(self.clone(), Request::from_parts(parts, body)).await,
            Err(_) => Err(Problem::Recovery(Recovery::Refuse)),
        };
        let response = served.unwrap_or_else(|problem| problem.response(self.routes.site()));
        response.map(Body::from)
    }

    /// The chart of the ward of the query `?ward=`, for an agent with a signature or a client with a token of the
    /// bridge. Each read checks the grant for [`CHART_READ`] on the ward.
    async fn read(self, request: Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let refuse = || Problem::Recovery(Recovery::Refuse);
        let query = request.uri().query().unwrap_or_default();
        let name = query.strip_prefix("ward=").ok_or_else(refuse)?;
        let resource = ward(name).ok_or_else(refuse)?;
        self.routes.agent(&request, &action(CHART_READ), &resource).await?;
        let chart = self.chart().json(name).map_err(|_| refuse())?;
        Ok(rsauthnz_http::json(chart))
    }

    /// The dose of the signed request of an agent: `{"dose","ward","patient","drug","mg"}`. One commit records it with
    /// an audit that names the agent and its nurse, and the chart keeps it after the commit. The commit runs on its own
    /// task: a client that stops waiting does not cut it, so its outcome stays to look up.
    async fn record_dose(self, request: Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let dose = dose(&request)?;
        let resource = ward(&dose.ward).ok_or(Problem::Recovery(Recovery::Refuse))?;
        let scope = self.routes.agent(&request, &action(DOSE_RECORD), &resource).await?;
        // A chart never drops a dose, so a full chart refuses a new one before its commit.
        (self.chart().doses(&dose.ward) < DOSES_MAX)
            .then_some(())
            .ok_or(Problem::Recovery(Recovery::Refuse))?;
        let proposal = proposal(&scope, &dose, self.routes.auth().now())?;
        let record = self.clone();
        let task = tokio::spawn(async move {
            let auth = record.routes.auth();
            let now = auth.now();
            let mut slot = auth.slot().await.map_err(routes::problem)?;
            let receipt = slot.commit(proposal, Plan::default(), now).await;
            receipt.map_err(routes::problem)?;
            record.chart().dose(&dose, &scope, now.estimate().as_secs());
            Ok::<_, Problem>(())
        });
        task.await.map_err(|_| Problem::Recovery(Recovery::Lookup))??;
        Ok(rsauthnz_http::json(br#"{"outcome":"recorded"}"#.to_vec()))
    }

    /// The outcome of a dose after a lost reply: the same signed body as the dose. The route looks up the operation of
    /// the dose, and never commits it. It answers `{"outcome"}`: `recorded`, `refused`, or `unknown` while no retained
    /// outcome establishes it.
    async fn outcome(self, request: Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let dose = dose(&request)?;
        let resource = ward(&dose.ward).ok_or(Problem::Recovery(Recovery::Refuse))?;
        let scope = self.routes.agent(&request, &action(DOSE_RECORD), &resource).await?;
        let auth = self.routes.auth();
        let now = auth.now();
        let operation = proposal(&scope, &dose, now)?.operation().clone();
        let mut slot = auth.slot().await.map_err(routes::problem)?;
        let (store, driver, _) = slot.parts();
        let in_doubt = |_| Problem::Recovery(Recovery::Lookup);
        let ticket = driver.lookup(operation).map_err(in_doubt)?;
        driver
            .run(store)
            .await
            .map_err(|_| Problem::Recovery(Recovery::Lookup))?;
        let outcome = match driver.take(ticket) {
            Some(Answer::Lookup(Lookup::Committed(_))) => {
                // A commit whose reply the record lost too enters the chart at its lookup.
                self.chart().dose(&dose, &scope, now.estimate().as_secs());
                "recorded"
            }
            Some(Answer::Lookup(Lookup::Refused(_))) => "refused",
            _ => "unknown",
        };
        Ok(rsauthnz_http::json(
            format!(r#"{{"outcome":"{outcome}"}}"#).into_bytes(),
        ))
    }
}

/// The dose of the JSON body of `request`.
fn dose(request: &Request<Bytes>) -> Result<Dose, Problem> {
    let refuse = || Problem::Recovery(Recovery::Refuse);
    let body = machine_json(request, BODY_BYTES_MAX)?;
    let found = members(body, ["dose", "ward", "patient", "drug", "mg"]).ok_or_else(refuse)?;
    let [Some(id), Some(ward), Some(patient), Some(drug), Some(mg)] = found else {
        return Err(refuse());
    };
    let id = DoseId::parse(&id).ok_or_else(refuse)?;
    Dose::new(id, &ward, &patient, &drug, &mg).ok_or_else(refuse)
}

/// The proposal of `dose` in `scope`: the operation identity `dose:` and the identity of the dose, so the record
/// commits each dose at most once, and the request names the patient, the drug, and the amount.
fn proposal(scope: &Granted, dose: &Dose, now: rsauthnz::time::Reading) -> Result<Proposal, Problem> {
    let id = OperationId::new(&[b"dose:".as_slice(), &dose.id.0].concat())?;
    let request = Value::Array(vec![
        Value::Text(&dose.patient),
        Value::Text(&dose.drug),
        Value::Text(&dose.mg),
    ]);
    Ok(scope.propose(id, request, now)?)
}

/// Makes `directory` for a custody, readable only by its owner on Unix, or keeps it when it exists.
fn private_directory(directory: &Path) -> std::io::Result<()> {
    let made = cfg_select! {
        unix => std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(directory),
        _ => std::fs::create_dir(directory),
    };
    match made {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}
