//! The operations of an agent that works in parallel, through the short path. The tests of the memory binding and of the
//! PostgreSQL binding run [`journey`].

use core::future::poll_fn;
use core::num::{NonZeroU64, NonZeroUsize};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::approval::{Field, FieldKind, FieldValue, Operation, Type};
use rsauthnz::auth::{Auth, Error};
use rsauthnz::authz::Granted;
use rsauthnz::evidence::Evidence;
use rsauthnz::grant::{self, Approval, Budget, DEADLINE_DEFAULT, Permission, Refusal, Window};
use rsauthnz::id::{Id, Unit};
use rsauthnz::session::Access;
use rsauthnz::store::Store;
use rsauthnz::transition::OperationId;
use rsauthnz_conformance::suite::Subject;
use rscrypto::ChaCha20Rng;

use super::clock::{Clock, START};
use super::held::Held;
use super::revocation::owner;
use super::tenant::{Vault, configured, read};

/// The operations at one time.
const BURST: usize = 20;

/// The drivers of each server.
pub(crate) const DRIVERS: usize = 8;

/// The documents of the agent, each with the limit of its budget: room for each operation of a burst and two holds, room
/// for half of a burst, and no budget.
const LIMITS: [(&str, Option<u64>); 3] = [("wide", Some(22)), ("narrow", Some(10)), ("open", None)];

const RESOURCE: &str = "https%3A%2F%2Fapp.example%2Fmcp";
const REDIRECT: &str = "https%3A%2F%2Fclient.example%2Fcallback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// One request of a burst.
type Request<'a, S> = Pin<Box<dyn Future<Output = Result<(), Error<<S as Store>::Error>>> + 'a>>;

/// Two servers of one store, and an agent of a person of the site.
pub(crate) struct Payers<S: Subject> {
    pub(crate) held: Held<S>,
    pub(crate) servers: [Auth<Held<S>>; 2],
    access: Access,
    evidence: Evidence,
}

impl<S: Subject> Payers<S> {
    pub(crate) async fn new(store: S) -> Self {
        let (vault, clock, held) = (Arc::<Vault>::default(), Clock::new(), Held::new(store.clone()));
        store.set_clock(clock.now());
        let server = async |seed: u8| {
            let builder = configured(&vault, 1).random(ChaCha20Rng::from_seed([seed; 32]));
            let builder = builder.drivers(NonZeroUsize::new(DRIVERS).expect("a driver"));
            let auth = builder.build(held.clone(), &vault, clock.reading()).await;
            auth.expect("a server")
        };
        let servers = [server(1).await, server(2).await];
        // The first sign-in challenge comes after the replay floor of the start.
        clock.advance(10);
        store.set_clock(clock.now());

        let auth = &servers[0];
        let access = owner(auth).await;
        let query = format!(
            "response_type=code&client_id=client-00&redirect_uri={REDIRECT}&state=1&code_challenge={CHALLENGE}\
             &code_challenge_method=S256&resource={RESOURCE}&scope=doc.read"
        );
        let request = auth.authorization_request(&query).await.expect("an answer");
        let permissions = LIMITS.map(|(document, limit)| Permission {
            resource: Id::new("example", document).expect("a resource"),
            action: read(),
            approval: Approval::NotRequired,
            budget: limit.map(|limit| Budget::new(unit(), NonZeroU64::new(limit).expect("a limit"), Window::Grant)),
        });
        let deadline = Duration::from_secs(START + 3_600);
        let approve = auth.approve_client(&access, request.as_ref().expect("a request"), &permissions, deadline);
        let redirect = approve.await.expect("the redirect");
        let (_, code) = redirect.split_once("code=").expect("a code");
        let (code, _) = code.split_once('&').unwrap_or((code, ""));
        let form = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={REDIRECT}&client_id=client-00\
             &code_verifier={VERIFIER}&resource={RESOURCE}"
        );
        let token = auth.token(form.as_bytes(), None).await.expect("a token");
        let evidence = auth.bearer_agent(token.access_token()).await.expect("the evidence");
        Self {
            held,
            servers,
            access,
            evidence,
        }
    }

    /// The scope of a request of the agent for `document` on the server `server`.
    pub(crate) async fn scope(&self, server: usize, document: &str) -> Granted {
        let (action, resource) = (read(), Id::new("example", document).expect("a resource"));
        let permissions = [(&action, &resource)];
        let scope = self.servers[server].agent_limited(&self.evidence, &permissions);
        scope.await.expect("a scope")
    }

    /// The sum of the window of each budget of [`LIMITS`].
    pub(crate) async fn sums(&self) -> Vec<u64> {
        let page = self.servers[0].agents(&self.access, None).await.expect("the agents");
        let grants = page.agents.iter().filter_map(|agent| agent.grant.as_ref());
        grants.flat_map(|grant| &grant.spent).map(|spent| spent.sum).collect()
    }

    /// The count of the operations that commit of [`BURST`] operations at one time, each of one unit for `document`, on
    /// `servers` servers. Each other one finds no room. At the same time, the first server voids `holds`.
    async fn burst(&self, servers: usize, document: &str, holds: &[OperationId]) -> usize {
        let mut scopes = Vec::new();
        for at in 0..BURST {
            scopes.push(self.scope(at % servers, document).await);
        }
        let typed = operation();
        let mut requests: Vec<(Request<'_, S>, _)> = Vec::new();
        for (at, scope) in scopes.iter_mut().enumerate() {
            let (auth, typed, id) = (
                &self.servers[at % servers],
                &typed,
                identity(&format!("{document}-{at}")),
            );
            let request = async move {
                if at % 4 < 2 {
                    auth.execute(scope, &id, typed).await.map(drop)
                } else {
                    auth.hold(scope, &id, typed, DEADLINE_DEFAULT).await.map(drop)
                }
            };
            requests.push((Box::pin(request), None));
        }
        for hold in holds {
            let refusal = Refusal::new(b"the release failed").expect("a refusal");
            let void = async { self.servers[0].void(hold, refusal).await.map(drop) };
            requests.insert(requests.len() / 2, (Box::pin(void), None));
        }

        let mut pass = |context: &mut Context<'_>| {
            for (request, answer) in &mut requests {
                if answer.is_none()
                    && let Poll::Ready(value) = request.as_mut().poll(context)
                {
                    *answer = Some(value);
                }
            }
            requests.iter().all(|(_, answer)| answer.is_some())
        };
        let ready = |ready| if ready { Poll::Ready(()) } else { Poll::Pending };
        let commits = servers + holds.len();
        self.held.pass(0);
        poll_fn(|context| ready(pass(context) || self.held.arrived() >= commits)).await;
        assert_eq!(self.held.arrived(), commits, "a burst takes one driver of a server");
        self.held.open();
        poll_fn(|context| ready(pass(context))).await;
        let answers = requests.into_iter().filter_map(|(_, answer)| answer);
        let paid = answers.filter(|answer| {
            assert!(
                matches!(answer, Ok(()) | Err(Error::Grant(grant::Error::Spent))),
                "an operation refused with {answer:?}"
            );
            answer.is_ok()
        });
        paid.count() - holds.len()
    }
}

fn unit() -> Id<Unit> {
    Id::new("example", "unit").expect("a unit")
}

/// The operation identity `name`.
pub(crate) fn identity(name: &str) -> OperationId {
    OperationId::new(name.as_bytes()).expect("an identity")
}

/// An operation that costs one unit.
pub(crate) fn operation() -> Operation {
    let kind = FieldKind::Amount {
        unit: unit(),
        decimals: 0,
    };
    let fields = vec![Field::new("cost", "Cost", kind)];
    let typed = Type::new(
        Id::new("example", "read").expect("a type"),
        1,
        "Read",
        fields,
        Some("cost"),
    );
    Operation::new(&typed.expect("a type"), vec![FieldValue::Number(1)]).expect("an operation")
}

/// Contract: each operation of an agent that works in parallel commits while its budget has room, also with voids of
/// earlier holds at the same time, and also on two servers. None conflicts, and the sum of the window is exact. When the
/// budget has room for half of them, half commit. The operations take one driver of each server, so the site serves
/// other people during the burst.
pub(crate) async fn journey<S: Subject>(store: S) {
    let site = Payers::new(store).await;
    let holds = [identity("hold-1"), identity("hold-2")];
    for hold in &holds {
        let (auth, mut scope) = (&site.servers[1], site.scope(1, "wide").await);
        auth.hold(&mut scope, hold, &operation(), DEADLINE_DEFAULT)
            .await
            .expect("a hold");
    }
    assert_eq!(site.sums().await, [2, 0]);
    assert_eq!(site.burst(1, "wide", &holds).await, BURST);
    assert_eq!(site.burst(2, "narrow", &[]).await, 10);
    assert_eq!(site.sums().await, [20, 10]);
}
