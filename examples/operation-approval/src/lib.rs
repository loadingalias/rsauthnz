//! The operation approval example: a bank where the owner of an agent approves one payment with a passkey.
//!
//! The bank declares one type of operation, a payment ([`payment_type`]): an amount in euros and the IBAN of the payee.
//! The agent asks for the approval of a payment of that type. The owner reads the card of the payment on the approval
//! page and approves it with a passkey. The payment route then builds the typed operation from its own inputs and
//! consumes the approval in the commit of the payment. A changed amount or payee refuses, as the dynamic linking of
//! PSD2 strong customer authentication requires. The bank keeps each account, grant, approval, and payment in the
//! memory binding, so a restart loses them.

pub mod agent;

use core::time::Duration;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request as AxumRequest;
use axum::http::{Request, Response, header};
use axum::routing::{get, post};
use rsauthnz::approval::{self, Field, FieldKind, FieldValue, InstanceId, Operation, Type};
use rsauthnz::auth::{self, Auth};
use rsauthnz::authz::{Permit, Policy, Requirements};
use rsauthnz::cbor::Value;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::id::{Action, AuthorityVersion, Id, OperationType, Resource};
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

/// The type of a payment: `bank:payment`, version 1.
pub const PAYMENT: (&str, &str, u64) = ("bank", "payment", 1);

/// The type of a payment that the bank declares: the amount in euros, which is its cost field, and the IBAN of the
/// payee. The card of an approval shows the title and each label.
///
/// # Panics
///
/// Never: the type is valid.
#[must_use]
pub fn payment_type() -> Type {
    let (namespace, value, version) = PAYMENT;
    let euro = Id::new("iso4217", "EUR").expect("a unit");
    let fields = vec![
        Field::new(
            "amount",
            "Amount",
            FieldKind::Amount {
                unit: euro,
                decimals: 2,
            },
        ),
        Field::new("payee", "Payee", FieldKind::Iban),
    ];
    let id = Id::<OperationType>::new(namespace, value).expect("a type identifier");
    Type::new(id, version, "Payment", fields, Some("amount")).expect("the type of a payment is valid")
}

/// A payment in euros: an amount in cents, and the IBAN of the payee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// The amount in cents, such as 12,000 for `120.00`.
    pub cents: u64,
    /// The IBAN of the payee, such as `DE89370400440532013000`. The type of the payment checks it.
    pub payee: String,
}

impl Payment {
    /// The payment of `amount` euros with two decimals, such as `120.00`, to `payee`, or `None` for an amount that is
    /// not of its form.
    #[must_use]
    pub fn new(amount: &str, payee: &str) -> Option<Self> {
        let (units, cents) = amount.split_once('.')?;
        let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
        let amount_valid = (1..=12).contains(&units.len())
            && digits(units)
            && (units == "0" || !units.starts_with('0'))
            && cents.len() == 2
            && digits(cents);
        let cents = format!("{units}{cents}").parse().ok().filter(|_| amount_valid)?;
        Some(Self {
            cents,
            payee: payee.into(),
        })
    }

    /// The amount with two decimals, such as `120.00`.
    #[must_use]
    pub fn amount(&self) -> String {
        format!("{}.{:02}", self.cents / 100, self.cents % 100)
    }

    /// The typed operation of the payment, of the declared type `declared` ([`payment_type`]).
    ///
    /// # Errors
    ///
    /// [`approval::Error::Value`] for an IBAN that the type refuses, such as one with a wrong check digit.
    pub fn operation(&self, declared: &Type) -> Result<Operation, approval::Error> {
        let values = vec![
            FieldValue::Number(self.cents),
            FieldValue::Text(self.payee.as_str().into()),
        ];
        Operation::new(declared, values)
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
            .operation(payment_type())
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

    /// The payment of a signed request of an agent: `{"instance","amount","payee"}`. The route builds the typed
    /// operation of the payment from these inputs, checks the request for the action on the account, consumes the
    /// approval of the instance with the operation, and commits the payment with the consumption. A payment that is not
    /// the approved one refuses.
    async fn pay(self, request: Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let refuse = || Problem::Recovery(Recovery::Refuse);
        let body = machine_json(&request, BODY_BYTES_MAX)?;
        let [instance, amount, payee] = strings(body, ["instance", "amount", "payee"]).ok_or_else(refuse)?;
        let payment = Payment::new(&amount, &payee).ok_or_else(refuse)?;
        let auth = self.routes.auth();
        let (namespace, value, version) = PAYMENT;
        let declared = auth.operation_type(&Id::new(namespace, value).map_err(|_| refuse())?, version)?;
        let operation = payment.operation(declared)?;
        let instance = InstanceId::parse(&instance)?;
        let action: Id<Action> = Id::new(SEND.0, SEND.1).map_err(|_| refuse())?;
        let resource: Id<Resource> = Id::new(ACCOUNT.0, ACCOUNT.1).map_err(|_| refuse())?;
        let mut scope = self.routes.agent(&request, &action, &resource).await?;
        let consume = auth.approval_consume(&mut scope, &instance, &operation);
        consume.await.map_err(routes::problem)?;
        // One payment for each approval: a lost reply finds the outcome of this operation identity.
        let id = OperationId::new(&[b"payment:".as_slice(), instance.as_bytes()].concat())?;
        let now = auth.now();
        let proposal = scope.propose(id, Value::Bytes(operation.form()), now)?;
        let mut slot = auth.slot().await.map_err(routes::problem)?;
        slot.commit(proposal, Plan::default(), now)
            .await
            .map_err(routes::problem)?;
        let paid = format!(
            r#"{{"paid":{{"amount":"{}","payee":"{}"}}}}"#,
            payment.amount(),
            payment.payee
        );
        Ok(rsauthnz_http::json(paid.into_bytes()))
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
