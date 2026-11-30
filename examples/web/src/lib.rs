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
use rsauthnz::account::{self, Account, FRESH_MAX, Fresh, INVITATION_BYTES, Invite, Name};
use rsauthnz::auth::{Admission, Auth, Budget, Slot};
use rsauthnz::authz::{self, Permit, Requirements};
use rsauthnz::cbor::Value;
use rsauthnz::id::{Action, AuthorityVersion, Human, Id, Principal, Resource};
use rsauthnz::limits::Limits;
use rsauthnz::local;
use rsauthnz::passkey::{self, Decision, UserHandle};
use rsauthnz::recovery::{Code, Passkeys};
use rsauthnz::session::{self, Access};
use rsauthnz::store::driver::Plan;
use rsauthnz::store::{self, Journal, Store};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Audit, Change, Dependency, OperationId, Outcome, Proposal, Receipt, Recovery};
use rsauthnz_http::routes::problem;
use rsauthnz_http::{Problem, Refusal, Routes, json as json_reply};
use rscodec::base64::Profile::Url;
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

/// The lifetime of an invitation.
const INVITATION_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The clock of the host: a time reading with a known bound.
pub type Clock = Arc<dyn Fn() -> Reading + Send + Sync>;

/// A handler's answer, or the problem response of its refusal.
type Reply = Result<Response<Vec<u8>>, Problem>;

/// The application: the route set of its `Auth`, the CLI authority, its issuer key, and the policy of invitations.
pub struct App<S> {
    routes: Routes<S>,
    cli: local::Authority,
    issuer: keys::Keys,
    policy: Invitations,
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
        let build = Auth::builder(origin, "Web example")
            .policy(SESSION_POLICY)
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
        let policy = Invitations {
            version: AuthorityVersion::new(auth.authority().clone(), &[1])
                .map_err(|error| format!("the version: {error}"))?,
            expires: now.estimate() + Duration::from_secs(30 * 24 * 60 * 60),
        };
        let routes = Routes::new(auth).map_err(|error| format!("the routes: {error}"))?;
        let app = Self {
            routes,
            cli,
            issuer,
            policy,
        };
        wait(app.policy_record(now)).map_err(|problem| format!("the commit of the policy: {problem:?}"))?;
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
            "/account" => self.account(&request).await,
            "/account/rename" => self.rename_account(&request).await,
            "/passkeys/rename" => self.rename(&request).await,
            "/passkeys/remove" => self.remove(&request).await,
            "/passkeys/add/options" => self.add_options(&request).await,
            "/passkeys/add/finish" => self.add_finish(&request).await,
            "/invitations" => self.invite(&request).await,
            "/invitation/options" => self.activation_options(&request).await,
            "/invitation/finish" => self.activate(&request).await,
            "/recovery-code" => self.recovery_code(&request).await,
            "/recover/options" => self.recovery_options(&request).await,
            "/recover/finish" => self.recover(&request).await,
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
        (*request.action == id("account.invite") && *request.resource == id("site")).then(|| Permit {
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

/// The answer `{}` of a change.
fn done() -> Reply {
    Ok(json_reply(b"{}".to_vec()))
}

/// The bytes of the base64url text `text`.
fn base64url(text: &str) -> Result<Vec<u8>, Problem> {
    let text = text.as_bytes();
    let mut out = vec![0; Url.decoded_len(text).map_err(|_| Problem::Recovery(Recovery::Refuse))?];
    Url.decode(text, &mut out)
        .map_err(|_| Problem::Recovery(Recovery::Refuse))?;
    Ok(out)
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
    async fn policy_record(&self, now: Reading) -> Result<(), Problem> {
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
            version: self.policy.version.clone(),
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

    /// The account and the fresh user verification of the session of `request`.
    async fn fresh<B>(&self, request: &Request<B>) -> Result<(Access, Fresh, Account), Problem> {
        let (access, account) = self.access(request).await?;
        let fresh = Fresh::check(&access, FRESH_MAX, self.auth().now())?;
        Ok((access, fresh, account))
    }

    /// The identifier and the user handle of a new account, both random, so two servers never draw one. Only the
    /// committed activation claims its name.
    fn draft(random: &mut ChaCha20Rng) -> (Id<Human>, UserHandle) {
        let serial = random.next_u64();
        (id(&format!("u-{serial:016x}")), UserHandle::random(random))
    }

    /// The account, its passkeys, and its sessions. The current session is the one of the request. The relying party
    /// ID, the user handle, the names, and the IDs of the passkeys are the data of `signalRenamed` and
    /// `signalAccepted`, which the page calls at each load.
    async fn account(&self, request: &Request<Bytes>) -> Reply {
        let (access, account) = self.access(request).await?;
        let auth = self.auth();
        let passkeys = auth
            .relying_party()
            .passkeys(&mut auth.store(), &account.handle())
            .await?;
        let page = auth.list(&access).await.map_err(problem)?;
        reply(|place| {
            place.object(|object| {
                object.member("rpId").str(auth.relying_party().id())?;
                object.member("userId").base64url(&account.handle().to_bytes())?;
                object.member("name").str(account.name().as_str())?;
                object.member("displayName").str(account.display_name())?;
                object.member("passkeys").array(|items| {
                    for passkey in &passkeys {
                        items.item().object(|item| {
                            item.member("id").base64url(passkey.credential().id())?;
                            item.member("name").str(passkey.credential().name())
                        })?;
                    }
                    Ok(())
                })?;
                object.member("sessions").array(|items| {
                    for session in &page.sessions {
                        items.item().object(|item| {
                            item.member("key").base64url(session.key().as_bytes())?;
                            item.member("current").bool(session.key() == access.session().key())
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }

    /// The passkey `id` (base64url) of `account`.
    async fn passkey(&self, account: &Account, id: &str) -> Result<account::Passkey, Problem> {
        let id = base64url(id)?;
        let auth = self.auth();
        let passkeys = auth
            .relying_party()
            .passkeys(&mut auth.store(), &account.handle())
            .await?;
        passkeys
            .into_iter()
            .find(|passkey| passkey.credential().id() == id)
            .ok_or(Problem::Recovery(Recovery::Refuse))
    }

    /// A new name of a passkey of the account. A rename needs no fresh user verification, and the page makes no
    /// Signals call: a provider keeps its own label of a passkey.
    async fn rename(&self, request: &Request<Bytes>) -> Reply {
        let [id, text] = fields(self.routes.site().json_change(request, BODY_BYTES_MAX)?, ["id", "name"])?;
        let (access, account) = self.access(request).await?;
        let passkey = self.passkey(&account, &id).await?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (_, driver, random) = slot.parts();
        let proposal = self
            .auth()
            .relying_party()
            .rename(&access, &passkey, &text, now, random, driver)?;
        self.commit(&mut slot, proposal, now).await?;
        done()
    }

    /// The removal of a passkey of the account, with a fresh user verification. The page then calls `signalDeleted`
    /// with the ID of the passkey, and its next load calls `signalAccepted`.
    async fn remove(&self, request: &Request<Bytes>) -> Reply {
        let [id] = fields(self.routes.site().json_change(request, BODY_BYTES_MAX)?, ["id"])?;
        let (_, fresh, account) = self.fresh(request).await?;
        let removed = self.passkey(&account, &id).await?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, driver, random) = slot.parts();
        let proposal = self
            .auth()
            .relying_party()
            .remove(store, &fresh, &removed, now, random, driver)
            .await?;
        self.commit(&mut slot, proposal, now).await?;
        done()
    }

    /// A new name and a new display name of the account of the session. A new name needs a fresh user verification,
    /// because the name finds the account at a recovery. A new display name needs only the session. The next load of
    /// the page gives the new names to `signalRenamed`.
    async fn rename_account(&self, request: &Request<Bytes>) -> Reply {
        let site = self.routes.site();
        let [text, display_name] = fields(site.json_change(request, BODY_BYTES_MAX)?, ["name", "displayName"])?;
        let name = Name::new(&text)?;
        let (access, account) = self.access(request).await?;
        let now = self.auth().now();
        let rp = self.auth().relying_party();
        let fresh = if *account.name() == name {
            None
        } else {
            Some(Fresh::check(&access, FRESH_MAX, now)?)
        };
        let mut slot = self.slot().await?;
        let (store, driver, random) = slot.parts();
        let proposal = match &fresh {
            None => rp.set_display_name(&access, &account, &display_name, now, random, driver)?,
            Some(fresh) => {
                rp.rename_account(store, fresh, &name, &display_name, now, random, driver)
                    .await?
            }
        };
        self.commit(&mut slot, proposal, now).await?;
        done()
    }

    /// The options of an additional passkey of the account, with a fresh user verification.
    async fn add_options(&self, request: &Request<Bytes>) -> Reply {
        self.routes.site().check_change(request)?;
        let (_, fresh, account) = self.fresh(request).await?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, driver, random) = slot.parts();
        let user = account.user();
        let start = self
            .auth()
            .relying_party()
            .start(store, &user, Decision::Add(&fresh, &[]), now, random, driver);
        let proposal = start.await?;
        Ok(json_reply(self.artifact(&mut slot, proposal, now).await?))
    }

    /// An additional passkey of the account. The verification must still hold at the commit.
    async fn add_finish(&self, request: &Request<Bytes>) -> Reply {
        let response = passkey::Response::parse(self.routes.site().json_change(request, BODY_BYTES_MAX)?)?;
        let (_, fresh, _) = self.fresh(request).await?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, driver, _) = slot.parts();
        let registration = self
            .auth()
            .relying_party()
            .finish(store, &response, now, driver)
            .await?;
        self.commit(&mut slot, registration.propose(Decision::Add(&fresh, &[]))?, now)
            .await?;
        done()
    }

    /// An invitation of a new account with the name of the request, from the session of the request. Only the
    /// accepted commit gives its value.
    async fn invite(&self, request: &Request<Bytes>) -> Reply {
        let [text] = fields(self.routes.site().json_change(request, BODY_BYTES_MAX)?, ["name"])?;
        let name = Name::new(&text)?;
        let (access, _) = self.access(request).await?;
        let auth = self.auth();
        // The activation claims the name. This read only refuses a name that an account holds already.
        let held = auth.relying_party().find(&mut auth.store(), &name).await?;
        held.is_none().ok_or(passkey::Error::Taken)?;
        let now = auth.now();
        let mut slot = self.slot().await?;
        let (_, driver, random) = slot.parts();
        let (recipient, handle) = Self::draft(random);
        let (action, resource): (Id<Action>, Id<Resource>) = (id("account.invite"), id("site"));
        let invite = Invite {
            recipient: &recipient,
            handle,
            name: &name,
            display_name: name.as_str(),
            action: &action,
            resource: &resource,
            lifetime: INVITATION_LIFETIME,
        };
        let proposal =
            auth.relying_party()
                .invite(access.session().evidence(), &self.policy, &invite, now, random, driver)?;
        let value = self.artifact(&mut slot, proposal, now).await?;
        reply(|place| place.object(|object| object.member("invitation").base64url(&value)))
    }

    /// The options of the activation of an invitation, with the names of its recipient.
    async fn activation_options(&self, request: &Request<Bytes>) -> Reply {
        let [value] = fields(self.routes.site().json_change(request, BODY_BYTES_MAX)?, ["invitation"])?;
        let value = base64url(&value)?;
        (value.len() == INVITATION_BYTES).ok_or(Problem::Recovery(Recovery::Refuse))?;
        let auth = self.auth();
        let mut random = auth.random().map_err(problem)?;
        let options = auth
            .relying_party()
            .activation_options(&mut auth.store(), &value, auth.now(), &mut random)
            .await?;
        Ok(json_reply(options))
    }

    /// The activation of an invitation: its first passkey and the name of its recipient, in one commit that consumes
    /// the invitation.
    async fn activate(&self, request: &Request<Bytes>) -> Reply {
        let response = passkey::Response::parse(self.routes.site().json_change(request, BODY_BYTES_MAX)?)?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, driver, _) = slot.parts();
        let activation = self
            .auth()
            .relying_party()
            .activate(store, &response, &self.policy, now, driver)
            .await?;
        self.commit(&mut slot, activation.propose(&[])?, now).await?;
        done()
    }

    /// A new recovery code of the account, with a fresh user verification. Only the accepted commit gives its text.
    async fn recovery_code(&self, request: &Request<Bytes>) -> Reply {
        self.routes.site().check_change(request)?;
        let (_, fresh, account) = self.fresh(request).await?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, driver, random) = slot.parts();
        let code = self
            .auth()
            .relying_party()
            .recovery_code(store, &fresh, &account.handle(), now, random, driver)
            .await?;
        let text = self.artifact(&mut slot, code, now).await?;
        let text = core::str::from_utf8(&text).map_err(|_| Problem::Recovery(Recovery::Restart))?;
        reply(|place| place.object(|object| object.member("code").str(text)))
    }

    /// The options of a recovery of the account with the name of the request, with its code.
    async fn recovery_options(&self, request: &Request<Bytes>) -> Reply {
        let [text, code] = fields(
            self.routes.site().json_change(request, BODY_BYTES_MAX)?,
            ["name", "code"],
        )?;
        let auth = self.auth();
        let mut store = auth.store();
        let account = auth
            .relying_party()
            .find(&mut store, &Name::new(&text)?)
            .await?
            .ok_or(Problem::Recovery(Recovery::Refuse))?;
        let code = Code::parse(code.as_bytes())?;
        let mut random = auth.random().map_err(problem)?;
        let options = auth
            .relying_party()
            .recovery_options(&mut store, &account.user(), &code, auth.now(), &mut random)
            .await?;
        Ok(json_reply(options))
    }

    /// A recovery: one commit consumes the code, writes the new passkey, ends each other passkey and each session that
    /// fits, and opens a new session. The page offers a new code at once.
    async fn recover(&self, request: &Request<Bytes>) -> Reply {
        let response = passkey::Response::parse(self.routes.site().json_change(request, BODY_BYTES_MAX)?)?;
        let auth = self.auth();
        let now = auth.now();
        let mut slot = self.slot().await?;
        let (store, driver, random) = slot.parts();
        let attempt = auth
            .relying_party()
            .recover(store, &response, auth.sessions(), Passkeys::End, now, random, driver)
            .await?;
        let (proposal, plan, opening) = attempt.propose(&[])?;
        let receipt = self.commit(&mut slot, (proposal, plan), now).await?;
        let opened = opening
            .release(&Outcome::Accepted(receipt))
            .ok_or(Problem::Recovery(Recovery::Lookup))?;
        let mut response = json_reply(b"{}".to_vec());
        self.routes
            .site()
            .set_session(
                response.headers_mut(),
                rsauthnz_http::routes::SESSION,
                opened.session.identifier(),
                opened.session.max_age(now),
            )
            .map_err(|_| Problem::Recovery(Recovery::Lookup))?;
        Ok(response)
    }
}
