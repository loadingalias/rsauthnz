//! The operation approval example: a bank where the owner of an agent approves one payment with a passkey.
//!
//! The agent asks for the approval of a payment of an amount to a payee. The owner reads the payment on the approval
//! page and approves it with a passkey. The payment route then consumes the approval in the commit of the payment. A
//! changed amount or payee refuses, as the dynamic linking of PSD2 strong customer authentication requires. The bank
//! keeps each account, grant, approval, and payment in the memory binding, so a restart loses them.

pub mod agent;

use core::time::Duration;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request as AxumRequest;
use axum::http::{Request, Response, header};
use axum::routing::{get, post};
use rsauthnz::approval::InstanceId;
use rsauthnz::auth::{self, Auth};
use rsauthnz::authz::{Permit, Policy, Requirements};
use rsauthnz::cbor::Value;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::id::{Action, AuthorityVersion, Id, Resource};
use rsauthnz::store::driver::Plan;
use rsauthnz::time::Reading;
use rsauthnz::transition::{OperationId, Recovery};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::routes::{self, BODY_BYTES_MAX};
use rsauthnz_http::{Problem, Routes, machine_json};
use rscodec::json::{self, Profile::Rfc8259, Slot};

/// The origin of the bank on this computer.
pub const ORIGIN: &str = "http://localhost:8090";

/// The account of the payments, the resource of each grant.
pub const ACCOUNT: (&str, &str) = ("bank", "account-1");

/// The action of a payment.
pub const SEND: (&str, &str) = ("bank", "payments.send");

/// The path of the payment route of the agent.
pub const PAYMENTS: &str = "/payments";

/// A clock of the host.
pub type Clock = Arc<dyn Fn() -> Reading + Send + Sync>;

/// A refusal of the example.
pub type Error = Box<dyn core::error::Error + Send + Sync>;

/// A payment: an amount with two decimals, its currency, and the IBAN of the payee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// The amount, such as `120.00`.
    pub amount: String,
    /// The ISO 4217 code of the currency, such as `EUR`.
    pub currency: String,
    /// The IBAN of the payee, such as `DE89370400440532013000`.
    pub payee: String,
}

impl Payment {
    /// The payment of `amount`, `currency`, and `payee`, or `None` for a field that is not of its form.
    #[must_use]
    pub fn new(amount: &str, currency: &str, payee: &str) -> Option<Self> {
        let (units, cents) = amount.split_once('.')?;
        let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
        let amount_valid = (1..=12).contains(&units.len())
            && digits(units)
            && (units == "0" || !units.starts_with('0'))
            && cents.len() == 2
            && digits(cents);
        let currency_valid = currency.len() == 3 && currency.bytes().all(|byte| byte.is_ascii_uppercase());
        let payee_valid = (15..=34).contains(&payee.len())
            && payee.bytes().take(2).all(|byte| byte.is_ascii_uppercase())
            && payee
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());
        (amount_valid && currency_valid && payee_valid).then(|| Self {
            amount: amount.into(),
            currency: currency.into(),
            payee: payee.into(),
        })
    }

    /// The canonical description of the payment, which the approval binds: JSON with its members in a fixed order and
    /// no spaces. Each field holds only letters, digits, and a point, so it needs no escape.
    #[must_use]
    pub fn description(&self) -> String {
        format!(
            r#"{{"amount":"{}","currency":"{}","payee":"{}"}}"#,
            self.amount, self.currency, self.payee
        )
    }
}

/// The authorization policy of the bank: each account may let its agents send payments from `bank:account-1`, with a
/// passkey with user verification.
#[derive(Debug)]
struct Owners(AuthorityVersion);

impl Policy for Owners {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &rsauthnz::authz::Request<'_>) -> Option<Permit> {
        let send = (request.action.namespace(), request.action.value()) == SEND
            && (request.resource.namespace(), request.resource.value()) == ACCOUNT;
        send.then(|| Permit {
            principal: request.principal.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            version: self.0.clone(),
            requires: Requirements {
                user_verified: true,
                phishing_resistant: true,
                max_age: Duration::from_secs(24 * 60 * 60),
            },
            expires: Duration::MAX,
        })
    }
}

/// The bank: the route set of its `Auth`, its pages, and its payment route.
#[derive(Clone, Debug)]
pub struct Bank {
    routes: Routes<Memory>,
}

impl Bank {
    /// The bank at `origin`, with its site secret and its issuer key in the custody of `directory`, on the memory
    /// binding with the clock `clock`.
    ///
    /// # Errors
    ///
    /// The errors of the custody and of the build of the `Auth`.
    pub async fn start(origin: &str, directory: &Path, clock: Clock) -> Result<Self, Error> {
        private_directory(directory)?;
        let custody = Arc::new(FileCustody::open(directory, Isolation::User)?);
        let store = Memory::new(Schedule::None).with_clock(Arc::clone(&clock));
        let policy = Owners(AuthorityVersion::new(auth::authority(), &[1])?);
        let build = Auth::builder(origin, "Bank")
            .authorization(policy)
            .issuer(Arc::clone(&custody))
            .build(store, &*custody, move || clock());
        let routes = Routes::new(build.await?)?;
        Ok(Self { routes })
    }

    /// The route set of the bank.
    #[must_use]
    pub const fn routes(&self) -> &Routes<Memory> {
        &self.routes
    }

    /// The pages of the bank, its payment route, and the route set of its `Auth`.
    pub fn router(&self) -> Router {
        let page = |text: &'static str| {
            get(move || async move {
                let mut response = Response::new(Body::from(text));
                let html = header::HeaderValue::from_static("text/html; charset=utf-8");
                response.headers_mut().insert(header::CONTENT_TYPE, html);
                response
            })
        };
        let bank = self.clone();
        let payments = move |request: AxumRequest| async move { bank.serve(request, Self::pay).await };
        let bank = self.clone();
        let fallback = move |request: AxumRequest| async move {
            bank.serve(
                request,
                |bank, request| async move { Ok(bank.routes.serve(request).await) },
            )
            .await
        };
        Router::new()
            .route("/", page(include_str!("../www/index.html")))
            .route(routes::APPROVAL_PAGE, page(include_str!("../www/approve.html")))
            .route(PAYMENTS, post(payments))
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

    /// The payment of a signed request of an agent: `{"instance","amount","currency","payee"}`. The route checks the
    /// request for the action on the account, consumes the approval of the instance with the description of this
    /// payment, and commits the payment with the consumption. A payment that is not the approved one refuses.
    async fn pay(self, request: Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let refuse = || Problem::Recovery(Recovery::Refuse);
        let body = machine_json(&request, BODY_BYTES_MAX)?;
        let [instance, amount, currency, payee] =
            strings(body, ["instance", "amount", "currency", "payee"]).ok_or_else(refuse)?;
        let payment = Payment::new(&amount, &currency, &payee).ok_or_else(refuse)?;
        let instance = InstanceId::parse(&instance)?;
        let action: Id<Action> = Id::new(SEND.0, SEND.1).map_err(|_| refuse())?;
        let resource: Id<Resource> = Id::new(ACCOUNT.0, ACCOUNT.1).map_err(|_| refuse())?;
        let mut scope = self.routes.agent(&request, &action, &resource).await?;
        let auth = self.routes.auth();
        let description = payment.description();
        let consume = auth.approval_consume(&mut scope, &instance, description.as_bytes());
        consume.await.map_err(routes::problem)?;
        // One payment for each approval: a lost reply finds the outcome of this operation identity.
        let operation = OperationId::new(&[b"payment:".as_slice(), instance.as_bytes()].concat())?;
        let now = auth.now();
        let proposal = scope.propose(operation, Value::Text(&description), now)?;
        let mut slot = auth.slot().await.map_err(routes::problem)?;
        slot.commit(proposal, Plan::default(), now)
            .await
            .map_err(routes::problem)?;
        Ok(rsauthnz_http::json(format!(r#"{{"paid":{description}}}"#).into_bytes()))
    }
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

/// The string members `names` of the JSON object `json`, in their order, or `None` for a missing member or another
/// form.
#[must_use]
pub fn strings<const N: usize>(json: &[u8], names: [&str; N]) -> Option<[String; N]> {
    const LIMITS: json::Limits = json::Limits {
        input_bytes_max: 64 * 1024,
        depth_max: 2,
        string_bytes_max: 16 * 1024,
        members_max: 16,
        elements_max: 16,
        number_digits_max: 20,
    };
    let mut scratch = [Slot::EMPTY; 64];
    let found = json::read(json, &LIMITS, Rfc8259, &mut scratch, |reader| {
        let mut found: [Option<String>; N] = [const { None }; N];
        let mut members = reader.value().members()?;
        while let Some((key, value)) = members.next()? {
            if let Some(at) = names.iter().position(|name| key == *name) {
                let mut buffer = vec![0; 16 * 1024];
                found[at] = Some(value.str()?.decode(&mut buffer)?.to_owned());
            }
        }
        Ok(found)
    });
    let found = found.ok()?;
    found
        .iter()
        .all(Option::is_some)
        .then(|| found.map(Option::unwrap_or_default))
}
