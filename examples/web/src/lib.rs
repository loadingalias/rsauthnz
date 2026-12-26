//! A web application on axum that mounts `rsauthnz-http`: a sign-up with a passkey, the sign-in, the names, the
//! passkeys, and the sessions of an account, an invitation of a new account, recovery with a code, and the approval of a
//! CLI and of an agent. It builds one [`Auth`] on a store of the storage contract, and serves its route set ([`Routes`]).
//! Its own routes serve the pages and the status call of a CLI. The binaries use the memory binding of
//! `rsauthnz-conformance`, so a restart loses each account.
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
use rsauthnz::auth::{self, Admission, Auth, Budget};
use rsauthnz::authz::{self, Permit, Requirements};
use rsauthnz::cbor;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::id::AuthorityVersion;
use rsauthnz::limits::Limits;
use rsauthnz::session;
use rsauthnz::store::{Journal, Retention, Store};
use rsauthnz::time::Reading;
use rsauthnz::transition::Recovery;
use rsauthnz_http::{Problem, ProblemKind, Refusal, Routes};
use rscrypto::ChaCha20Rng;

/// The most bytes of a request body: a registration response with an RSA key fits.
pub const BODY_BYTES_MAX: usize = rsauthnz_http::routes::BODY_BYTES_MAX;

/// The most requests that wait for a driver. The next one gets the overload response.
pub const PENDING_MAX: usize = 64;

/// The most waiting sign-ins of one credential. A flood with one credential thus leaves places for each other one.
pub const SHARE_MAX: usize = 8;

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

/// The times of a session: a family lives 8 hours, a generation 30 minutes, and a replaced identifier serves 30 seconds
/// after its renewal.
const SESSION_POLICY: session::Policy = session::Policy {
    lifetime: Duration::from_secs(8 * 60 * 60),
    idle: Duration::from_secs(30 * 60),
    grace: Duration::from_secs(30),
};

/// The clock of the host: a time reading with a known bound.
pub type Clock = Arc<dyn Fn() -> Reading + Send + Sync>;

/// The application: the route set of its `Auth`, and the status call of a CLI.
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
    /// opens the CLI issuer key and the site secret in `directory`, builds the `Auth`, and commits the invitation policy.
    ///
    /// # Errors
    ///
    /// Returns the cause if the issuer key, the `Auth`, the CLI authority, or the invitation policy cannot start.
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
            share_max: SHARE_MAX,
            budget: Some(Budget {
                interval: COMMIT_INTERVAL,
                burst: COMMIT_BURST,
            }),
        };
        let version =
            AuthorityVersion::new(auth::authority(), &[1]).map_err(|error| format!("the version: {error}"))?;
        let invitations = Invitations {
            version,
            expires: clock().estimate() + Duration::from_secs(30 * 24 * 60 * 60),
        };
        let build = builder
            .policy(SESSION_POLICY)
            .authorization(invitations)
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
    let page = |kind: &'static str, text: &'static str| get(move || async move { page(kind, text) });
    Router::new()
        .route("/", page("text/html; charset=utf-8", include_str!("../www/index.html")))
        .route(
            "/app.js",
            page("text/javascript; charset=utf-8", include_str!("../www/app.js")),
        )
        .route(
            "/cli",
            page("text/html; charset=utf-8", include_str!("../www/cli.html")),
        )
        .route(
            "/request.js",
            page("text/javascript; charset=utf-8", include_str!("../www/request.js")),
        )
        .route(
            rsauthnz_http::routes::AGENT_PAGE,
            page("text/html; charset=utf-8", include_str!("../www/agent.html")),
        )
        .fallback(move |request: AxumRequest| {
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

/// A static page of the application.
fn page(kind: &'static str, text: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(text));
    response
        .headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(kind));
    response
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

/// The policy of the example: each account that signed in with user verification may invite on the site.
struct Invitations {
    version: AuthorityVersion,
    expires: Duration,
}

impl authz::Policy for Invitations {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn resolve(&self, request: &authz::Request<'_>) -> Option<Permit> {
        (*request.action == auth::invite_action() && *request.resource == auth::invite_resource()).then(|| Permit {
            requires: Requirements {
                max_age: SESSION_POLICY.lifetime,
                ..Requirements::PASSKEY
            },
            expires: self.expires,
            ..request.permit(&self.version)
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
