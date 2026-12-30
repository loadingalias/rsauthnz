//! A web application on axum that mounts `rsauthnz-http`, with each journey of a person: the sign-up and the sign-in with
//! a passkey, the account, an invitation, the recovery, a CLI, and an agent that orders within a budget. It builds one
//! [`Auth`] on a store of the storage contract, and serves its route set ([`Routes`]). Each page is one or more components
//! of the browser module. Its own routes are the status call of a CLI and the order of an agent. The binaries use the
//! memory binding of `rsauthnz-conformance`, so a restart loses each account.
//!
//! [`router`] gives the routes. Each route reads the body within [`BODY_BYTES_MAX`]. A read takes no lock. A commit
//! takes one of the [`DRIVERS`] drivers of the `Auth`, and a request that finds no free driver waits in a queue of
//! [`PENDING_MAX`] places. A request over a limit gets its refusal on the request path. [`serve`] serves the routes until
//! its shutdown. `docs/content/web-example.md` gives the journey, the limits, and the commands.

use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;
use std::task::Wake;
use std::thread;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request as AxumRequest;
use axum::routing::get;
use http::{Request, Response, header};
use rsauthnz::approval::{Field, FieldKind, FieldValue, Operation, Type};
use rsauthnz::auth::{self, Admission, Auth, Budget};
use rsauthnz::authz::{self, Permit, Requirements};
use rsauthnz::cbor;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::id::{AuthorityVersion, Id};
use rsauthnz::limits::Limits;
use rsauthnz::session;
use rsauthnz::store::{Journal, Retention, Store};
use rsauthnz::time::Reading;
use rsauthnz::transition::{OperationId, Recovery};
use rsauthnz_http::routes::AGENT_PAGE;
use rsauthnz_http::{Problem, ProblemKind, Refusal, Routes, machine_json};
use rscodec::json::{self, Slot};
use rscrypto::ChaCha20Rng;

/// The most bytes of a request body: a registration response with an RSA key fits.
pub const BODY_BYTES_MAX: usize = rsauthnz_http::routes::BODY_BYTES_MAX;

/// The most requests that wait for a driver. The next one gets the overload response.
pub const PENDING_MAX: usize = 64;

/// The drivers of the `Auth`: the most commits, and the most sign-in verifications, at one time.
pub const DRIVERS: NonZeroUsize = NonZeroUsize::new(2).expect("2 is not zero");

/// The commit budget: one commit in each interval, which is 20 commits in each second.
pub const COMMIT_INTERVAL: Duration = Duration::from_millis(50);

/// The most commits that the budget takes at one time.
pub const COMMIT_BURST: u32 = 100;

/// The time that the store of the binaries keeps an audit record and an outcome record.
pub const RETENTION: Retention = Retention {
    audit: Duration::from_secs(60 * 60),
    outcome: Duration::from_secs(60 * 60),
};

/// The times of a session: a family lives 8 hours, a generation 30 minutes, and a replaced identifier serves for 30
/// seconds.
const SESSION_POLICY: session::Policy = session::Policy {
    lifetime: Duration::from_secs(8 * 60 * 60),
    idle: Duration::from_secs(30 * 60),
    grace: Duration::from_secs(30),
};

/// The pages of the site: the path, the title, and the components of each one.
const PAGES: [(&str, &str, &str); 6] = [
    (
        "/",
        "Web example",
        "<rsauthnz-sign-in></rsauthnz-sign-in><rsauthnz-account></rsauthnz-account><rsauthnz-agents></rsauthnz-agents>\
         <rsauthnz-pairing></rsauthnz-pairing><rsauthnz-invite></rsauthnz-invite>",
    ),
    (
        "/join",
        "Make your account",
        r#"<rsauthnz-invitation next="/"></rsauthnz-invitation>"#,
    ),
    (
        "/recover",
        "Recover your account",
        "<rsauthnz-recovery></rsauthnz-recovery>",
    ),
    ("/cli", "Connect a CLI", "<rsauthnz-cli></rsauthnz-cli>"),
    (AGENT_PAGE, "Connect an agent", "<rsauthnz-agent></rsauthnz-agent>"),
    (
        auth::APPROVAL_PAGE,
        "Approvals",
        "<rsauthnz-approval></rsauthnz-approval>",
    ),
];

/// The policy of each page: only the scripts and the styles of the site run, and no other site shows the page in a frame.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; base-uri 'none'; frame-ancestors 'self'";

/// The action that a person can give to an agent, and its resource. `www/site.js` offers it.
const PLACE: (&str, &str) = ("web", "orders.place");
const ORDERS: (&str, &str) = ("web", "orders");

/// The clock of the host: a time reading with a known bound.
pub type Clock = Arc<dyn Fn() -> Reading + Send + Sync>;

/// The application: the route set of its `Auth`, the status call of a CLI, and the order of an agent.
pub struct App<S> {
    routes: Routes<S>,
}

impl<S> core::fmt::Debug for App<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The application holds secrets, such as the keys of the relying party.
        f.debug_struct("App").finish_non_exhaustive()
    }
}

impl<S: Store + Journal + Clone + Send + Sync + 'static> App<S> {
    /// The application of the site `origin` on `store`, with the clock `clock` and the root generator `random`. It
    /// opens the CLI issuer key and the site secret in `directory`, builds the `Auth`, and commits its policy.
    ///
    /// # Errors
    ///
    /// Returns the cause if the issuer key, the `Auth`, the CLI authority, or the policy cannot start.
    pub fn new(
        origin: &str,
        store: S,
        clock: Clock,
        random: ChaCha20Rng,
        directory: &std::path::Path,
    ) -> Result<Self, String> {
        Self::build(Auth::builder(origin, "Web example"), store, clock, random, directory)
    }

    /// The application of [`Self::new`] on an `Auth` builder of the caller, such as one with identity providers.
    ///
    /// # Errors
    ///
    /// The causes of [`Self::new`], and a registered provider that cannot start.
    pub fn build(
        builder: auth::Builder,
        store: S,
        clock: Clock,
        random: ChaCha20Rng,
        directory: &std::path::Path,
    ) -> Result<Self, String> {
        let custody = Arc::new(custody(directory)?);
        let admission = Admission {
            waiting_max: PENDING_MAX,
            budget: Some(Budget {
                interval: COMMIT_INTERVAL,
                burst: COMMIT_BURST,
            }),
        };
        let version =
            AuthorityVersion::new(auth::authority(), &[1]).map_err(|error| format!("the version: {error}"))?;
        let build = builder
            .policy(SESSION_POLICY)
            .authorization(Members(version))
            .operation(order_type())
            .drivers(DRIVERS)
            .admission(admission)
            .random(random);
        // One file custody keeps the site secret and the issuer key of the CLI.
        let build = build
            .issuer(Arc::clone(&custody))
            .build(store, &*custody, move || clock());
        let auth = wait(build).map_err(|error| format!("the auth: {error}"))?;
        let routes = Routes::new(auth).map_err(|error| format!("the routes: {error}"))?;
        Ok(Self { routes })
    }

    /// The response to `request`: a route of the application, or else a route of the route set.
    pub async fn serve(&self, request: Request<Bytes>) -> Response<Vec<u8>> {
        let served = match request.uri().path() {
            "/cli/status" => self.cli_status(&request).await,
            "/orders" => self.order(&request).await,
            _ => return self.routes.serve(request).await,
        };
        served.unwrap_or_else(|problem| problem.response(self.routes.site()))
    }

    /// The status call of a CLI: the account that approved it.
    async fn cli_status(&self, request: &Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let (admitted, _) = self.routes.cli(request).await?;
        let lookup = ProblemKind::Recovery(Recovery::Lookup);
        let body = cbor::encode(&admitted.subject().to_cbor(), Limits::default());
        Response::builder()
            .header(header::CONTENT_TYPE, "application/cbor")
            .header(header::CACHE_CONTROL, "no-store")
            .body(body.map_err(|error| Problem::new(lookup, error))?)
            .map_err(|error| Problem::new(lookup, error))
    }

    /// The order of an agent, `{"id","article","cents"}`: one commit charges its price to the budget that the person
    /// gave. An order that the person approves first gets the address of the approval page, and the agent sends it again
    /// after the approval. A repeated order gets the answer of the first one.
    async fn order(&self, request: &Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let refuse = |error| Problem::new(ProblemKind::Recovery(Recovery::Refuse), error);
        let (id, article, cents) = order(machine_json(request, BODY_BYTES_MAX)?).map_err(refuse)?;
        let auth = self.routes.auth();
        let declared = auth.operation_type(&Id::new("web", "order")?, 1)?;
        let values = vec![FieldValue::Text(article.into()), FieldValue::Number(cents)];
        let operation = Operation::new(declared, values)?;
        let (action, resource) = (Id::new(PLACE.0, PLACE.1)?, Id::new(ORDERS.0, ORDERS.1)?);
        let mut scope = self.routes.agent_limited(request, &[(&action, &resource)]).await?;
        let id = OperationId::new(format!("order:{id}").as_bytes())?;
        auth.execute(&mut scope, &id, &operation).await?;
        // A shop calls its payment service here, with `id` as the idempotency key.
        Ok(rsauthnz_http::json(b"{}".to_vec()))
    }
}

/// The type of an order, which the approval page shows: the article, and the price in euros, which is its cost.
fn order_type() -> Type {
    let unit = Id::new("iso4217", "EUR").expect("a unit");
    let fields = vec![
        Field::new("article", "Article", FieldKind::Text { max: 64 }),
        Field::new("price", "Price", FieldKind::Amount { unit, decimals: 2 }),
    ];
    let id = Id::new("web", "order").expect("a type identifier");
    Type::new(id, 1, "Order", fields, Some("price")).expect("the type of an order is valid")
}

/// The identity, the article, and the price in cents of the JSON body of an order.
fn order(body: &[u8]) -> Result<(String, String, u64), json::Error> {
    let limits = json::Limits {
        input_bytes_max: 1024,
        depth_max: 1,
        string_bytes_max: 256,
        members_max: 3,
        elements_max: 0,
        number_digits_max: 9,
    };
    json::read(body, &limits, json::Profile::Rfc8259, &mut [Slot::EMPTY; 4], |reader| {
        let (mut id, mut article, mut cents) = (String::new(), String::new(), 0);
        let mut members = reader.value().members()?;
        while let Some((name, value)) = members.next()? {
            if name == "cents" {
                cents = value.number()?.to_u64()?;
            } else {
                let text = if name == "id" { &mut id } else { &mut article };
                value.str()?.decode(&mut [0; 256])?.clone_into(text);
            }
        }
        Ok((id, article, cents))
    })
}

/// The request with its body, or `None` for a body over [`BODY_BYTES_MAX`].
async fn bounded(request: AxumRequest) -> Option<Request<Bytes>> {
    let (parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, BODY_BYTES_MAX).await.ok()?;
    Some(Request::from_parts(parts, bytes))
}

/// A store binding of the example. A server needs `Send` futures, and the language proves that for a named binding
/// only, so each binding gives the response of the application as a `Send` future.
pub trait Binding: Store + Journal + Clone + Send + Sync + 'static {
    /// The response of `app` to `request` ([`App::serve`]).
    fn serve(app: Arc<App<Self>>, request: Request<Bytes>) -> impl Future<Output = Response<Vec<u8>>> + Send;
}

impl Binding for rsauthnz_conformance::memory::Memory {
    async fn serve(app: Arc<App<Self>>, request: Request<Bytes>) -> Response<Vec<u8>> {
        app.serve(request).await
    }
}

/// The routes of the application: its pages, its own routes, and the route set of its `Auth`.
pub fn router<S: Binding>(app: Arc<App<S>>) -> Router {
    let file = |kind: &'static str, text: String| {
        let text = Bytes::from(text);
        get(move || async move {
            let policy = (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY);
            ([(header::CONTENT_TYPE, kind), policy], text)
        })
    };
    let mut router = Router::new()
        .route(
            "/site.js",
            file("text/javascript; charset=utf-8", include_str!("../www/site.js").into()),
        )
        .route(
            "/site.css",
            file("text/css; charset=utf-8", include_str!("../www/site.css").into()),
        );
    for (path, title, components) in PAGES {
        router = router.route(path, file("text/html; charset=utf-8", page(title, components)));
    }
    router.fallback(move |request: AxumRequest| {
        let app = Arc::clone(&app);
        async move {
            match bounded(request).await {
                Some(request) => S::serve(app, request).await,
                None => Refusal::BodyBytes.response(),
            }
            .map(Body::from)
        }
    })
}

/// The page with the title `title` and the HTML `body`.
#[must_use]
pub fn page(title: &str, body: &str) -> String {
    format!(include_str!("../www/page.html"), title = title, body = body)
}

/// Serves `router` on `listener` until `shutdown` completes. Then it takes no new connection, and waits for the response
/// of each request that it took.
///
/// # Errors
///
/// Returns the error of the listener.
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router).with_graceful_shutdown(shutdown).await
}

/// The runtime of the server: a worker for each core, so a sign-in that verifies leaves the other workers to the
/// connections.
///
/// # Errors
///
/// Returns the error of the runtime.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .build()
}

/// The file custody of the site secret and the issuer key in `directory`, which it makes with access for the user only.
fn custody(directory: &std::path::Path) -> Result<FileCustody, String> {
    let made = cfg_select! {
        unix => std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(directory),
        _ => std::fs::create_dir(directory),
    };
    match made {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(format!("the key directory: {error}"));
        }
        _ => {}
    }
    FileCustody::open(directory, Isolation::User).map_err(|error| format!("the custody: {error}"))
}

/// The policy of the example: each account that signed in with user verification can invite a person to the site, and can
/// let its agents order.
struct Members(AuthorityVersion);

impl authz::Policy for Members {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &authz::Request<'_>) -> Option<Permit> {
        let (action, resource) = (request.action, request.resource);
        let invites = *action == auth::invite_action() && *resource == auth::invite_resource();
        let orders =
            (action.namespace(), action.value()) == PLACE && (resource.namespace(), resource.value()) == ORDERS;
        (invites || orders).then(|| Permit {
            requires: Requirements {
                max_age: SESSION_POLICY.lifetime,
                ..Requirements::PASSKEY
            },
            ..request.permit(&self.0)
        })
    }
}

/// Wakes the thread that waits for a future of the store.
struct Unpark(thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// The output of `future`, at the start of the application. A future of the memory binding is ready at its first poll.
/// For a store that does not answer at once, the thread parks until the store wakes it.
fn wait<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        return output;
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}
