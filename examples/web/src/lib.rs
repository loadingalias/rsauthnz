//! A web application on axum that mounts `rsauthnz-http`: a sign-up with a passkey, the sign-in, the names, the
//! passkeys, and the sessions of an account, an invitation of a new account, and recovery with a code. It builds one
//! [`Auth`] on a store of the storage contract, and serves its route set ([`Routes`]): the sign-up, the sign-in, the
//! sign-out, and the sessions. Its own routes serve the account page, the passkeys, the names, the invitations,
//! recovery, and the CLI on the same `Auth`. The binaries use the memory binding of `rsauthnz-conformance`, so a restart
//! loses each account.
//!
//! [`router`] gives the routes. Each route reads the body within [`BODY_BYTES_MAX`]. A read takes no lock. A commit
//! takes one of the [`DRIVERS`] drivers of the `Auth`, and a request that finds no free driver waits in a queue of
//! [`PENDING_MAX`] places. A request over a limit gets its refusal on the request path. [`serve`] serves the routes until
//! its shutdown. `docs/content/web-example.md` gives the journey, the limits, and the commands.

mod cli;
#[path = "../../shared/keys.rs"]
mod keys;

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
use http::{Request, Response};
use rsauthnz::account::Account;
use rsauthnz::auth::{self, Admission, Auth, Budget, Slot};
use rsauthnz::authz::{self, Permit, Requirements};
use rsauthnz::cbor::Value;
use rsauthnz::id::{AuthorityVersion, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::local;
use rsauthnz::session::{self, Access};
use rsauthnz::store::driver::Plan;
use rsauthnz::store::{self, Journal, Store};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Audit, Change, Dependency, OperationId, Proposal, Receipt, Recovery};
use rsauthnz_http::routes::problem;
use rsauthnz_http::{Problem, Refusal, Routes, json as json_reply};
use rscodec::json::{self, Profile::Rfc8259, Slot as JsonSlot};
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
pub const RETENTION: Duration = Duration::from_secs(60 * 60);

/// The times of a session: a family lives 8 hours, a generation 30 minutes, and a replaced identifier serves 30 seconds
/// after its renewal.
const SESSION_POLICY: session::Policy = session::Policy {
    lifetime: Duration::from_secs(8 * 60 * 60),
    idle: Duration::from_secs(30 * 60),
    grace: Duration::from_secs(30),
};

/// The clock of the host: a time reading with a known bound.
pub type Clock = Arc<dyn Fn() -> Reading + Send + Sync>;

/// A handler's answer, or the problem response of its refusal.
type Reply = Result<Response<Vec<u8>>, Problem>;

/// The application: the route set of its `Auth`, the CLI authority, and its issuer key.
pub struct App<S> {
    routes: Routes<S>,
    cli: local::Authority,
    issuer: keys::Keys,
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
        let issuer = keys::Keys::open(directory, "issuer", &mut random.child(b"issuer\0\0", 0))
            .map_err(|error| format!("the CLI issuer key: {error}"))?;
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
            version: version.clone(),
            expires: clock().estimate() + Duration::from_secs(30 * 24 * 60 * 60),
        };
        let build = Auth::builder(origin, "Web example")
            .policy(SESSION_POLICY)
            .invitations(invitations)
            .drivers(DRIVERS)
            .admission(admission)
            .random(random)
            .build(store.clone(), &issuer.custody, move || clock());
        let auth = wait(build).map_err(|error| format!("the auth: {error}"))?;
        let grant = local::HostGrant {
            owner: id("owner"),
            origin: id("app"),
        };
        let mut handle = store;
        let cli = local::Authority::open(&mut handle, &grant, id("cli"), issuer.handle.clone(), auth.limits());
        let cli = wait(cli).map_err(|error| format!("the CLI authority: {error}"))?;
        let now = auth.now();
        let routes = Routes::new(auth).map_err(|error| format!("the routes: {error}"))?;
        let app = Self { routes, cli, issuer };
        let record = app.policy_record(version, now);
        wait(record).map_err(|problem| format!("the commit of the policy: {problem:?}"))?;
        Ok(app)
    }

    fn auth(&self) -> &Auth<S> {
        self.routes.auth()
    }

    /// The response to `request`: a route of the application, or else a route of the route set.
    pub async fn serve(&self, request: Request<Bytes>) -> Response<Vec<u8>> {
        let served = match request.uri().path() {
            "/cli/request" => self.cli_request(&request).await,
            "/cli/approve" => self.cli_approve(&request).await,
            "/cli/enroll" => self.cli_enroll(&request).await,
            "/cli/poll" => self.cli_poll(&request).await,
            "/cli/finish" => self.cli_finish(&request).await,
            "/cli/credential" => self.cli_credential(&request).await,
            "/cli/challenge" => self.cli_challenge(&request).await,
            "/cli/status" => self.cli_status(&request).await,
            _ => return self.routes.serve(request).await,
        };
        served.unwrap_or_else(|problem| problem.response(self.routes.site()))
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
            "/cli.js",
            page("text/javascript; charset=utf-8", include_str!("../www/cli.js")),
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

/// The identifier `value` of the namespace `web`, which each caller gives in a valid form.
fn id<K: rsauthnz::id::Kind>(value: &str) -> Id<K> {
    Id::new("web", value).expect("an identifier of the example")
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
            principal: request.principal.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            version: self.version.clone(),
            requires: Requirements {
                user_verified: true,
                phishing_resistant: true,
                max_age: SESSION_POLICY.lifetime,
            },
            expires: self.expires,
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

/// The most string members of the JSON body of a request.
const MEMBERS_MAX: u32 = 8;

/// The limits of the JSON body of a request: one object of at most [`MEMBERS_MAX`] string members.
const BODY: json::Limits = json::Limits {
    input_bytes_max: 4 * 1024,
    depth_max: 1,
    string_bytes_max: 1024,
    members_max: MEMBERS_MAX,
    elements_max: 0,
    number_digits_max: 1,
};

/// The string members `names` of the JSON object `body`. A missing member refuses.
fn fields<const N: usize>(body: &[u8], names: [&str; N]) -> Result<[String; N], Problem> {
    // The reader takes one slot for the object and one for each of its keys.
    let mut scratch = [JsonSlot::EMPTY; 1 + MEMBERS_MAX as usize];
    let found = json::read(body, &BODY, Rfc8259, &mut scratch, |reader| {
        let mut found: [Option<String>; N] = [const { None }; N];
        let mut members = reader.value().members()?;
        while let Some((name, value)) = members.next()? {
            if let Some(at) = names.iter().position(|wanted| name == *wanted) {
                let mut buffer = [0; 1024];
                found[at] = Some(value.str()?.decode(&mut buffer)?.to_owned());
            }
        }
        Ok(found)
    })
    .map_err(|_| Problem::Recovery(Recovery::Refuse))?;
    let mut out = [const { String::new() }; N];
    for (out, found) in out.iter_mut().zip(found) {
        *out = found.ok_or(Problem::Recovery(Recovery::Refuse))?;
    }
    Ok(out)
}

/// A JSON response that `value` writes. A handler writes it after its commit, so a refused write gives
/// [`Recovery::Lookup`]: the client loads the current state, and never sends the request again.
fn reply(value: impl FnOnce(json::Place<'_>) -> Result<(), json::Error>) -> Reply {
    let mut out = vec![0; 64 * 1024];
    let len = json::write(&mut out, value).map_err(|_| Problem::Recovery(Recovery::Lookup))?;
    out.truncate(len);
    Ok(json_reply(out))
}

impl<S: Store + Journal + Clone + Send + Sync + 'static> App<S> {
    /// A driver of the `Auth`.
    async fn slot(&self) -> Result<Slot<'_, S>, Problem> {
        self.auth().slot().await.map_err(problem)
    }

    /// The receipt of the accepted commit of `proposal` on `slot`.
    async fn commit(
        &self,
        slot: &mut Slot<'_, S>,
        (proposal, plan): (Proposal, Plan),
        now: Reading,
    ) -> Result<Receipt, Problem> {
        slot.commit(proposal, plan, now).await.map_err(problem)
    }

    /// The artifact of the accepted commit of `proposal`. A receipt after a lost reply has no artifact, so the client
    /// starts again.
    async fn artifact(
        &self,
        slot: &mut Slot<'_, S>,
        proposal: (Proposal, Plan),
        now: Reading,
    ) -> Result<Vec<u8>, Problem> {
        let receipt = self.commit(slot, proposal, now).await?;
        receipt
            .artifact()
            .map(<[u8]>::to_vec)
            .ok_or(Problem::Recovery(Recovery::Restart))
    }

    /// Commits the policy record of invitations at its version, once for the store.
    async fn policy_record(&self, version: AuthorityVersion, now: Reading) -> Result<(), Problem> {
        let key = store::policy_key(self.auth().authority());
        if Store::read(&mut self.auth().store(), &key)
            .await
            .map_err(|_| Problem::Recovery(Recovery::Restart))?
            .is_some()
        {
            return Ok(());
        }
        let audit = Audit {
            actor: Principal::Human(id("operator")),
            action: id("policy.change"),
            time: now,
        };
        let mut slot = self.slot().await?;
        let (_, _, random) = slot.parts();
        let mut operation = [0; 16];
        random.fill_bytes(&mut operation);
        let mut proposal = Proposal::new(OperationId::new(&operation)?, audit, &Value::Null, Limits::default())?;
        proposal.read(Dependency::Absent(key.clone()))?;
        proposal.change(Change::Write {
            key,
            version,
            end: None,
            data: Box::from(*b"each account may invite"),
        })?;
        self.commit(&mut slot, (proposal, Plan::default()), now).await?;
        Ok(())
    }

    /// The session of `request` and its account.
    async fn access<B>(&self, request: &Request<B>) -> Result<(Access, Account), Problem> {
        self.routes.session(request).await
    }
}
