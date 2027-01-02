//! The short path: one [`Auth`] serves the passkey sign-up and sign-in and the sessions of a site.
//!
//! The application builds one `Auth` from its passkey site, its store binding, its custody, and its clock
//! ([`Builder::build`]), and `rsauthnz-http` serves its routes. Each operation runs its ceremony, its checks, and its
//! one commit, and it releases a session only after the commit accepts it. The commit driver, the lookup of a lost
//! reply, the restore journal, and the expiry of ended records stay inside `Auth`. The explicit path of the other
//! modules runs on the same mechanisms: [`Auth::slot`] gives a driver of the pool to a proposal of the application.
//!
//! - **Concurrency.** A read, such as a session check, takes no lock: it runs on its own clone of the store handle. A
//!   commit takes one driver of a bounded pool ([`Builder::drivers`]). Each driver is an independent committer under
//!   the rules of several application servers, so a pool adds no rule to the commit protocol. A request that finds no
//!   free driver waits in a queue of [`Admission::waiting_max`] places, and at that limit it refuses with
//!   [`Error::Overload`]. The sign-ins and approvals of one passkey, and the operations of one owner grant, leave places
//!   for each other request, and a burst of them delays it by about one commit. The operations of one owner grant with a
//!   budget or an approval take turns, one driver at a time. A store with one writer has a pool of one. A request holds
//!   no driver while the custody of the issuer signs or makes a key, so a custody that waits, such as a key service,
//!   delays no other commit.
//! - **Entropy.** `Auth` takes one root generator ([`Builder::random`], by default [`random::system`](crate::random::system)). It derives the
//!   generator of each driver and of each request from it with [`ChaCha20Rng::child`], so one seed replays the whole
//!   stack. In a copy of the process that a fork made, each draw refuses with [`Error::Fork`], so a child never repeats
//!   a value of its parent.
//! - **Time.** `Auth` reads the clock of the host at each operation. The build reads it once and refuses a clock with
//!   no bound ([`Error::Clock`]).
//! - **Site secret.** The custody keeps one secret of 32 bytes with the ID [`site_secret`] of the site, and makes it at
//!   the first build ([`Custody::secret`]). HKDF-SHA256 derives the key of the challenges, the key of the names, the key
//!   of the pairing codes of agents, the key of the refresh tokens of the bridge, the keys of the session assertions, the
//!   key of the sealed records, and a check value from it, each with its own context. The application never holds the
//!   secret. The store keeps the check value ([`Kind::Site`]), so a server with another secret refuses at build
//!   ([`Error::Secret`]), and each server with the same secret finishes the challenges of the others. No session and no
//!   recovery code needs the secret, but the name of an account does ([`passkey::Keys::names`]).
//! - **Issuer key.** The custody of the issuer ([`Builder::issuer`]) keeps the issuer key, which signs the credentials
//!   of CLIs and agents, the tokens of the bridge, and the checkpoints of the receipts. The first build makes the key
//!   [`issuer_key`] of the site. Each custody ID comes from the relying-party ID, so two sites on one custody never share
//!   a key. The issuer record ([`Kind::Site`]) names each key, so a server whose custody does not hold the key that signs
//!   refuses at build ([`Error::Issuer`]). One audited commit rotates the key, and no server stops ([`issuer`]).
//! - **Events.** A site can tell other services of each change of access ([`Builder::events`], [`crate::event`]). The
//!   audit log is the queue, so a commit writes no more for its events.
//! - **Receipts.** An auditor can check the audit log with public keys alone ([`Builder::receipts`], [`crate::receipt`]).
//!   One signature covers many commits, and no commit waits for it.
//! - **Moves.** A site moves to another store with [`Auth::export`] and [`Builder::import`]. A site key that cannot
//!   leave its custody stays behind, and the destination makes a new one with no person.
//! - **Lost keys.** A site starts again after the loss of its site secret or its issuer key, with one call and no person
//!   ([`Builder::replace_lost_keys`]).
//! - **Sessions.** The default policy is the AAL2 time of NIST SP 800-63B-4 ([`Policy::AAL2`]).
//! - **Expiry.** Once in each [`EXPIRY_INTERVAL`], the next request that takes a driver first runs one expiry pass,
//!   which removes at most [`EXPIRY_BATCH`] ended records of each kind. Then it runs one commit of the deletion that an
//!   erasure or a recovery left ([`account::Records::purge`]). When more remains, the next request continues.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::account::Name;
//! use rsauthnz::auth::Auth;
//! use rsauthnz::custody::{FileCustody, Isolation};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//!
//! # fn ready<T>(future: impl Future<Output = T>) -> T {
//! #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
//! #     output
//! # }
//! # let dir = std::env::temp_dir().join(format!("rsauthnz-auth-example-{}", std::process::id()));
//! # std::fs::create_dir(&dir)?;
//! // The clock of the host. A real host reads its system clock, such as `rsasync::clock::PhysicalClock`.
//! let clock = || Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let custody = FileCustody::open(&dir, Isolation::User)?;
//! // The memory binding loses each account at a restart.
//! let auth = ready(Auth::builder("https://app.example", "Example").build(Memory::new(Schedule::None), &custody, clock))?;
//!
//! // The options of a sign-up, for `PublicKeyCredential.parseCreationOptionsFromJSON()`.
//! let options = ready(auth.sign_up_options(&Name::new("alice@app.example")?))?;
//! assert!(options.starts_with(br#"{"rp":{"id":"app.example","name":"Example"}"#));
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

mod agents;
mod approvals;
mod cli;
mod documents;
mod events;
mod holds;
mod hosted;
pub use self::hosted::{Backend, call_challenge};
pub mod issuer;
mod log;
mod manage;
mod moves;
mod pool;
mod providers;

use alloc::boxed::Box;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::{Mutex, PoisonError, RwLock};

use rscrypto::{ChaCha20Rng, HkdfSha256};

pub use documents::{
    DOCUMENT_FETCHES_MAX, DOCUMENT_LIFE_DEFAULT, DOCUMENT_LIFE_MAX, DOCUMENT_LIFE_MIN, DOCUMENTS_MAX, DocumentBody,
};
use hosted::{Fetched, Workloads};
pub use manage::{AccountExport, INVITATION_LIFETIME, invite_action, invite_resource};
use moves::Moved;
pub use moves::{Export, Import};
pub use pool::{Admission, Budget};
use pool::{Driven, Pool};
pub use providers::{PROVIDER, ProviderAction, ProviderFetch, ProviderReply, ProviderRequest, ProviderStart};

use crate::account::{self, Account, FRESH_MAX, Fresh, Name};
use crate::approval::{OWNER_PENDING_MAX, Waiting};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::crypto::Algorithm;
use crate::custody::{self, Custody, KeyId};
use crate::event::{Receiver, Type};
use crate::id::{Authority, AuthorityVersion, Human, Id, Principal};
use crate::limits::Limits;
use crate::passkey::{self, Assertion, Decision, RelyingParty, User, UserHandle};
use crate::session::{self, Access, Check, Identifier, Issued, Opened, Page, Policy, Revoker, Sessions, Use};
use crate::store::driver::{self, Driver, Plan, Status};
use crate::store::{self, Journal, Kind, Profile, Progress, Store};
use crate::time::Reading;
use crate::transition::{self, Audit, Cause, Key, OperationId, Outcome, Proposal, Receipt, Recover, Recovery};

/// The custody ID of the site secret of the [`Auth`] with the relying-party ID `rp_id`: the first 16 bytes of the
/// SHA-256 digest of `rsauthnz.custody.site-secret.1`, one zero byte, and `rp_id`. Each site has its own ID, so two
/// sites on one custody never share a secret. A move keeps the ID, because the destination has the same relying-party
/// ID.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
#[must_use]
pub fn site_secret(rp_id: &str) -> KeyId {
    let digest = crate::crypto::sha256_parts(&[b"rsauthnz.custody.site-secret.1\0", rp_id.as_bytes()]);
    KeyId::from_bytes(*digest.first_chunk().expect("a digest has 32 bytes"))
}

/// The custody ID of the first issuer key of the [`Auth`] with the relying-party ID `rp_id`, in the custody of its
/// issuer ([`Builder::issuer`]): the first 15 bytes of the SHA-256 digest of `rsauthnz.custody.issuer-key.1`, one zero
/// byte, and `rp_id`, then the byte 1. The key is of the default composite, ML-DSA-65 + ECDSA P-256, and the first
/// build makes it ([`Custody::key`]). Each rotation makes a key with the next ID: the last byte one higher
/// ([`issuer::Rotation`]). Each site has its own IDs, so two sites on one custody never share an issuer key.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
#[must_use]
pub fn issuer_key(rp_id: &str) -> KeyId {
    let digest = crate::crypto::sha256_parts(&[b"rsauthnz.custody.issuer-key.1\0", rp_id.as_bytes()]);
    let mut id = *digest.first_chunk::<16>().expect("a digest has 32 bytes");
    id[15] = 1;
    KeyId::from_bytes(id)
}

/// The ID of the key of the names ([`passkey::Keys::names`]) of the [`Auth`] with the relying-party ID `rp_id`, in the
/// stream and the report of a move ([`Auth::export`]): the first 16 bytes of the SHA-256 digest of
/// `rsauthnz.site.names.1`, one zero byte, and `rp_id`. No custody holds an item with this ID, because the site secret
/// derives the key. The destination uses the key of the stream only when the site secret stays behind.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
#[must_use]
pub fn names_key(rp_id: &str) -> KeyId {
    let digest = crate::crypto::sha256_parts(&[NAMES_FORM.as_bytes(), b"\0", rp_id.as_bytes()]);
    KeyId::from_bytes(*digest.first_chunk().expect("a digest has 32 bytes"))
}

/// The default path of the approval page ([`Builder::approval_page`]).
pub const APPROVAL_PAGE: &str = "/approve";

/// The time between two expiry passes, when the first one leaves nothing to remove.
pub const EXPIRY_INTERVAL: Duration = Duration::from_secs(60);

/// The most ended records of each kind that one expiry pass removes.
pub const EXPIRY_BATCH: NonZeroUsize = NonZeroUsize::new(256).expect("256 is not zero");

/// The default admission: 64 waiting requests, and no commit budget.
pub const ADMISSION: Admission = Admission {
    waiting_max: 64,
    budget: None,
};

/// The name of the form of the site record and the salt of the keys of the secret.
const FORM: &str = "rsauthnz.site.1";

/// The domain of the ID of the key of the names in a move, and of the key of its record after one.
const NAMES_FORM: &str = "rsauthnz.site.names.1";

/// The most attempts of the write of the site keys at a build. A conflict shows that a peer wrote them first.
const SITE_ATTEMPTS: u32 = 2;

/// The time between two raises of the clock record of a binding with a clock record, by one driver.
const RAISE_INTERVAL: Duration = Duration::from_secs(1);

/// The most checks of one session identifier or of one user code in one request. The commit of a check can conflict with
/// another request of the browser. The second check then commits again, and the third one reads the result.
const CHECKS_MAX: u32 = 3;

/// The most proposals of one operation of a budget. A conflict shows that another operation changed the budget first, and
/// the operations of one server take turns, so only the other servers can bring an operation to this limit.
const PROPOSALS_MAX: u32 = 32;

/// Who can sign up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SignUp {
    /// Each visitor can make an account with a free name. The admission limits of the host bound a flood. The default.
    #[default]
    Open,
    /// Only an invitation makes an account ([`Auth::invite`]). [`Auth::operator_invite`] gives the first one.
    InvitationOnly,
}

/// The short path of one site: its relying party, its sessions, its store, and the pool of its commit drivers. A clone
/// is a handle of the same value.
pub struct Auth<S> {
    inner: Arc<Inner<S>>,
}

impl<S> Clone for Auth<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<S> fmt::Debug for Auth<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The relying party holds the keys of the secret.
        f.debug_struct("Auth")
            .field("sign_up", &self.inner.sign_up)
            .finish_non_exhaustive()
    }
}

struct Inner<S> {
    rp: RelyingParty,
    sessions: Sessions,
    sign_up: SignUp,
    /// The authorization policy of the application ([`Builder::authorization`]).
    authorization: Option<Authorization>,
    /// The digest of the secret of each enforcement point ([`Builder::enforcement`]).
    enforcement: Box<[[u8; 32]]>,
    /// The receivers of security events ([`Builder::events`]).
    receivers: Box<[Receiver]>,
    /// The algorithms of the JWTs of the site: of the receivers, and of the resources of the bridge.
    jwt: Vec<Algorithm>,
    /// The push of the host ([`Builder::push_events`]).
    pushing: Option<Box<events::Pushing>>,
    /// The log of receipts ([`Builder::receipts`]).
    receipts: Option<log::Receipts>,
    /// The issuer key ([`Builder::issuer`]), with the verifiers of its keys.
    issuer: Option<issuer::Issuer>,
    /// The agents of the site and their grants.
    grants: crate::grant::Grants,
    /// The uses of the grants that this server noted in the current window ([`Auth::agent_limited`]).
    uses: Mutex<crate::grant::Usage>,
    /// The bearer bridge ([`Builder::bridge`]). Each optional part is boxed, so an `Auth` with none of them stays small
    /// for a server that holds one `Auth` for each tenant: a verifier holds a composite public key of about 2 KB.
    bridge: Option<Box<crate::bridge::Bridge>>,
    /// The client metadata documents of the bridge ([`Builder::documents`]).
    documents: Option<Box<documents::Documents>>,
    /// The OpenID Connect issuers and the host that serves their requests.
    identity: Option<Box<providers::Providers>>,
    /// The resource of the bridge that is the site.
    site: Option<crate::bridge::Resource>,
    /// The platforms of hosted agents ([`Builder::platform`]).
    platforms: Vec<Fetched<crate::agent::Platform>>,
    /// The workload authority of hosted agents ([`Builder::workloads`]).
    workloads: Option<Box<Workloads>>,
    /// The backends that prove each call with their own key ([`Builder::backend`]).
    backends: Box<[hosted::Registered]>,
    /// The declared types of operation ([`Builder::operation`]).
    operations: Box<[crate::approval::Type]>,
    /// The address of the approval page ([`Builder::approval_page`]).
    page: String,
    limits: Limits,
    /// The handle that each read clones.
    store: S,
    clock: Box<dyn Fn() -> Reading + Send + Sync>,
    root: ChaCha20Rng,
    /// The index of the next generator of a request.
    draws: AtomicU64,
    /// The earliest time of a sign-in challenge that the store accepts, in nanoseconds since the Unix epoch.
    not_before: AtomicU64,
    /// The time of the next expiry pass, in nanoseconds since the Unix epoch.
    expiry_next: AtomicU64,
    pool: Pool<S>,
}

/// The values of an [`Auth`] before its build.
#[derive(Debug)]
pub struct Builder {
    origin: String,
    name: String,
    rp_id: Option<String>,
    providers: &'static [passkey::Provider],
    assertion_audience: Id<crate::id::Audience>,
    assertion_lifetime: Duration,
    policy: Policy,
    sign_up: SignUp,
    authorization: Option<Authorization>,
    enforcement: Vec<[u8; 32]>,
    receivers: Vec<Receiver>,
    pushing: Option<Effect<events::Pushing>>,
    receipts: Option<log::Receipts>,
    issuer: Option<IssuerCustody>,
    bridge: Option<BridgeConfig>,
    documents: Option<Effect<documents::Fetch>>,
    enterprise: Vec<crate::bridge::Enterprise>,
    identity: Option<Box<providers::Providers>>,
    remote: crate::agent::Remote,
    platforms: Vec<Fetched<crate::agent::Platform>>,
    workloads: Option<Box<Workloads>>,
    /// Each backend, with the fingerprint of its key.
    backends: Vec<(Backend, String)>,
    operations: Vec<crate::approval::Type>,
    page: String,
    drivers: NonZeroUsize,
    admission: Admission,
    limits: Limits,
    random: Option<ChaCha20Rng>,
    /// The site keys that stayed behind in a move ([`Builder::import`]).
    moved: Moved,
}

impl Builder {
    /// The relying party ID: a domain name in lowercase that the host of the origin ends with, such as `example.com`
    /// for the origin `https://app.example.com`. The default is the host of the origin.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn rp_id(mut self, id: &str) -> Self {
        self.rp_id = Some(id.into());
        self
    }

    /// The providers that name a passkey on the account page by the AAGUID of its registration. The default is
    /// [`passkey::PROVIDERS`]. The build refuses a name that fails the [text check](crate::text::check).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn providers(mut self, providers: &'static [passkey::Provider]) -> Self {
        self.providers = providers;
        self
    }

    /// The times of the sessions. The default is [`Policy::AAL2`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// The audience and lifetime of browser session assertions. The default is the site audience and 60 seconds.
    /// The build refuses a zero lifetime or one over 300 seconds.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn assertions(mut self, audience: Id<crate::id::Audience>, lifetime: Duration) -> Self {
        self.assertion_audience = audience;
        self.assertion_lifetime = lifetime;
        self
    }

    /// Who can sign up. The default is [`SignUp::Open`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn sign_up(mut self, sign_up: SignUp) -> Self {
        self.sign_up = sign_up;
        self
    }

    /// The authorization policy of the application. It decides each request of the short path that needs the authority
    /// of the application: the issue of an invitation ([`invite_action`] on [`invite_resource`]), at the issue and at
    /// the activation, and each resource action of a grant to an agent or to an OAuth client, at the issue and at each
    /// check. A grant keeps only what the policy permits its owner. The first build writes the record of its version
    /// ([`store::policy_key`]); a later version is a policy change of the application, which writes the record of the
    /// new version. With no policy, an invitation of a person and each grant refuse with [`Error::NoPolicy`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn authorization(mut self, policy: impl crate::authz::Policy + Send + Sync + 'static) -> Self {
        self.authorization = Some(Authorization {
            current: RwLock::new(Some(Arc::new(policy))),
            load: None,
        });
        self
    }

    /// The authorization policy of the application as data of the store, in place of [`Self::authorization`]: `load`
    /// gives the policy of the policy record of the site ([`store::policy_key`]), such as `Stored::load` of
    /// `rsauthnz-policy`, or `None` for a record with no valid form. The `Auth` loads the policy at its first use, and
    /// again after a decision read a later version of the record
    /// ([`Policy::superseded`](crate::authz::Policy::superseded)), so a rule change needs no new `Auth`. With no policy
    /// record, each operation that needs the policy refuses with [`Error::NoPolicy`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn stored<P, F>(mut self, load: F) -> Self
    where
        P: crate::authz::Policy + Send + Sync + 'static,
        F: Fn(&store::Record) -> Option<P> + Send + Sync + 'static,
    {
        self.authorization = Some(Authorization {
            current: RwLock::new(None),
            load: Some(Box::new(move |record| Some(Arc::new(load(record)?)))),
        });
        self
    }

    /// The enforcement points that can ask a decision of the authorization policy ([`Auth::evaluate`]), such as a
    /// service of the application in another language at the evaluation endpoints of AuthZEN: the SHA-256 digest of
    /// the secret of each one. Make each secret with
    /// [`introspection_secret`](crate::bridge::introspection_secret). The default is none.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn enforcement(mut self, digests: Vec<[u8; 32]>) -> Self {
        self.enforcement = digests;
        self
    }

    /// The receivers of the security events of the site ([`crate::event`]): services outside the site, such as a
    /// resource server that ends its own sessions, or a notifier that tells an owner of an approval that waits. Each
    /// one makes its stream with its secret, and polls ([`Auth::poll_events`]) or gets each event from
    /// [`Self::push_events`]. It needs [`Builder::issuer`], whose custody makes the key of each algorithm of a receiver
    /// at the build. The default is none.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn events(mut self, receivers: Vec<Receiver>) -> Self {
        self.receivers = receivers;
        self
    }

    /// The push of security events to each receiver with [`Receiver::push`]: [`Auth::push_events`] calls `send` for
    /// each event. `send` makes one HTTPS POST with the values of [`Push`](crate::event::Push), and gives the status and
    /// the complete body of the answer, or `None` for each failure. The host owns its egress policy: it follows no
    /// redirect, sends no cookie, retries nothing, reads a bounded body, and ends at a deadline.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn push_events<F, R>(mut self, send: F) -> Self
    where
        F: Fn(crate::event::Push) -> R + Send + Sync + 'static,
        R: Future<Output = Option<(u16, Vec<u8>)>> + Send + 'static,
    {
        self.pushing = Some(Effect(Box::new(move |push| Box::pin(send(push)))));
        self
    }

    /// The receipts of the audit log ([`crate::receipt`]). [`Auth::append_log`] appends each audit record to the log and
    /// signs at most one checkpoint in each `interval`, such as one minute, with the issuer key. `auditors` has the
    /// SHA-256 digest of the secret of each auditor that can ask for a receipt over HTTP. Make each secret with
    /// [`introspection_secret`](crate::bridge::introspection_secret). A receipt gives its auditor the whole audit record.
    /// It needs [`Builder::issuer`]. The default is no log.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn receipts(mut self, interval: Duration, auditors: Vec<[u8; 32]>) -> Self {
        self.receipts = Some(log::Receipts { interval, auditors });
        self
    }

    /// A type of operation that an agent can ask its owner to approve ([`crate::approval::Type`]). Declare each version
    /// that a route of the site executes: a request names the type and the version, and the route builds the operation
    /// with [`Auth::operation_type`]. Two declarations of one type and version refuse at the build.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn operation(mut self, declared: crate::approval::Type) -> Self {
        self.operations.push(declared);
        self
    }

    /// The path of the page where the owner of an agent approves or denies an operation or a grant request, which the
    /// application serves. The answer to the agent and the event of each one ([`crate::event`]) have the address
    /// ([`Auth::approval_page`]). The default is [`APPROVAL_PAGE`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn approval_page(mut self, path: &str) -> Self {
        self.page = path.into();
        self
    }

    /// The custody of the issuer key. The build opens the key [`issuer_key`] of the site there, or makes it at the first build, so
    /// the application keeps no handle. The key signs the credentials of CLIs and agents, the tokens of the bearer bridge,
    /// and the checkpoints of the receipts, and each binds its own purpose. The custody can be the one of the site
    /// secret, shared through an `Arc`, or another one, such as a custody of the OS vault. The build also opens the CLI
    /// authority `rsauthnz:cli`. With no issuer, each of these operations refuses with [`Error::NoIssuer`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn issuer(mut self, custody: impl Custody + 'static) -> Self {
        self.issuer = Some(IssuerCustody(Box::new(custody)));
        self
    }

    /// The bearer bridge for OAuth clients, such as MCP clients: its `clients`, its protected `resources`, and the
    /// `scopes` that name actions. Its issuer is the origin of the site. A route of the site checks the bearer token of a
    /// client for the resource whose audience is [`audience`] in the native format. It needs [`Builder::issuer`] and
    /// [`Builder::authorization`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn bridge(
        mut self,
        clients: Vec<crate::bridge::Client>,
        resources: Vec<crate::bridge::Resource>,
        scopes: Vec<crate::bridge::Scope>,
    ) -> Self {
        self.bridge = Some(BridgeConfig {
            clients,
            resources,
            scopes,
        });
        self
    }

    /// The fetch of the client metadata documents of the bridge ([`Builder::bridge`]): with it, the bridge also serves
    /// each client whose `client_id` is the URL of a document ([`bridge::Document`](crate::bridge::Document)), and its
    /// server metadata says so. `fetch` gets the URL and gives the complete body with its `max-age`, or `None` for
    /// each failure. The host owns its egress policy: it follows no redirect, reaches no special-use address
    /// (RFC 6890), sends `Accept: application/json` and no cookie, reads at most
    /// [`DOCUMENT_BYTES_MAX`](crate::bridge::DOCUMENT_BYTES_MAX) bytes, and ends at a deadline that covers the body
    /// and its decoding.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn documents<F, R>(mut self, fetch: F) -> Self
    where
        F: Fn(&str) -> R + Send + Sync + 'static,
        R: Future<Output = Option<DocumentBody>> + Send + 'static,
    {
        self.documents = Some(Effect(Box::new(move |url| Box::pin(fetch(url)))));
        self
    }

    /// An identity provider whose ID-JAGs the bearer bridge takes ([`Auth::token`] with the JWT bearer grant), and what
    /// a pre-approval of it can grant ([`bridge::Enterprise`](crate::bridge::Enterprise)). The issuer must be an issuer
    /// of [`Builder::identity_providers`]: the issuer and the subject of an ID-JAG find the account of the owner through
    /// its provider link. It needs [`Builder::bridge`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn enterprise(mut self, provider: crate::bridge::Enterprise) -> Self {
        self.enterprise.push(provider);
        self
    }

    /// What a remote agent with no workload identity can use to enroll. The default is
    /// [`Remote::Pairing`](crate::agent::Remote::Pairing): the agent pairs with a code that its owner makes
    /// ([`Auth::agent_offer`]). [`Remote::ShownCode`](crate::agent::Remote::ShownCode) also takes a user code that the
    /// agent shows, for an agent that cannot take input: turn it on only for such agents, because an attacker can send
    /// a code that the attacker started to a victim.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn remote_agents(mut self, remote: crate::agent::Remote) -> Self {
        self.remote = remote;
        self
    }

    /// A platform of hosted agents: an outside issuer of workload identity tokens, such as a SPIFFE trust domain or a
    /// cloud OpenID Connect issuer. A hosted agent enrolls with a token of the platform for its key
    /// ([`Auth::agent_enroll`]), and the review of its request gives the verified workload first. The issuer of a token
    /// selects its platform, so give one platform for each issuer.
    ///
    /// `fetch` fetches the key set of the platform with the I/O of the host: over TLS, from the address that the host
    /// configures for the issuer, never from an address in a token. It gives the complete body within the limits of
    /// the host, or `None` for a failure. The request that finds the key set due fetches it
    /// ([`KeySet::refresh`](crate::trust::KeySet::refresh)): one fetch at a time, and after a failure, at most one in
    /// each retry time of the freshness. A body that does not install counts as a failed fetch.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn platform<F, R>(mut self, platform: crate::agent::Platform, fetch: F) -> Self
    where
        F: Fn() -> R + Send + Sync + 'static,
        R: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        self.platforms.push(Fetched::new(platform, fetch));
        self
    }

    /// The workload authority of hosted agents and backends: a hosted agent enrolls with a workload credential of this
    /// library that `issuer` issued for `audience`, and a proof by its registered key ([`Workload::credential`]). A
    /// backend in another process proves each call with a credential of `issuer` for the assertion audience
    /// ([`Auth::backend`]). The snapshots of `trust` admit the credential, so a rotation, a recovery, or a
    /// revocation ends it at the next snapshot. `fetch` fetches a snapshot of the authority, as [`Builder::platform`]
    /// fetches a key set.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// [`Workload::credential`]: crate::agent::Workload::credential
    #[must_use]
    pub fn workloads<F, R>(
        mut self,
        trust: crate::trust::Trust,
        issuer: Id<Authority>,
        audience: Id<crate::id::Audience>,
        fetch: F,
    ) -> Self
    where
        F: Fn() -> R + Send + Sync + 'static,
        R: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        let trust = Fetched::new(trust, fetch);
        self.workloads = Some(Box::new(Workloads {
            trust,
            issuer,
            audience,
        }));
        self
    }

    /// A backend of the application in another process that proves each call with its own key ([`Auth::backend`]), such as
    /// a service in another language. `name` is its identity in the audit, `fingerprint` is the
    /// [fingerprint](crate::custody::Handle::fingerprint) of its composite ML-DSA-65 + ECDSA P-256 key, and `actions` has
    /// each action that it can do with no request of a person or of an agent, such as the change of one relation of a
    /// stored policy. Give only the actions that it needs, because a stolen key can do each of them. The key has no end:
    /// to end its access, build the `Auth` without this line.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn backend(
        mut self,
        name: Id<crate::id::Workload>,
        fingerprint: &str,
        actions: Vec<Id<crate::id::Action>>,
    ) -> Self {
        let principal = Principal::Workload(name);
        self.backends
            .push((Backend { principal, actions }, fingerprint.to_owned()));
        self
    }

    /// The drivers of the pool: the most commits at one time. The default is one, for a store with one writer.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn drivers(mut self, drivers: NonZeroUsize) -> Self {
        self.drivers = drivers;
        self
    }

    /// The admission limits of the commits. The default is [`ADMISSION`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn admission(mut self, admission: Admission) -> Self {
        self.admission = admission;
        self
    }

    /// The limits of each parse and each proposal. The default is [`Limits::default`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The root generator. The default is [`random::system`](crate::random::system), and a target with no source of the
    /// operating system needs this value.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn random(mut self, random: ChaCha20Rng) -> Self {
        self.random = Some(random);
        self
    }

    /// Applies the restore journal to `store` at `now`, after the operator restored a snapshot of it, so nothing that
    /// ended after the snapshot serves again ([`Driver::restore`]). Stop each server of the store before the restore of
    /// the snapshot, call this once, and then start the servers. [`Builder::build`] refuses a restored store without
    /// this call ([`driver::Error::Restored`]) only when the journal proves the restore, which it does not for each
    /// snapshot ([the limit](driver)).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One activation. It is linear in the entries of the journal
    /// after the mark of the snapshot.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`] if `now` has no bound, and [`Error::Random`] as for [`Builder::build`]. [`Error::Profile`] if the
    /// store declares a binding that the core refuses. [`Error::Driver`] for a store with no journal, and for a journal
    /// that does not reach back to the snapshot: restore from another snapshot, or repair the journal.
    pub async fn restore<S: Store + Journal>(
        &self,
        store: &mut S,
        now: Reading,
    ) -> Result<(), Error<<S as Store>::Error>> {
        now.bound().ok_or(Error::Clock)?;
        let mut random = self.draw(b"restore\0")?;
        self.activate(store, &mut random, |driver| driver.restore(now)).await
    }

    /// Replaces a lost journal. Stop each server and check the clock first ([`Driver::replace_journal`]).
    /// Each session ends. A backup can lack later revocations. Take a new backup immediately.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One activation and the work of a restore.
    ///
    /// # Errors
    ///
    /// The errors of [`Builder::restore`] and [`Driver::replace_journal`].
    pub async fn replace_lost_journal<S: Store + Journal>(
        &self,
        store: &mut S,
        now: Reading,
    ) -> Result<(), Error<<S as Store>::Error>> {
        now.bound().ok_or(Error::Clock)?;
        let mut random = self.draw(b"replace\0")?;
        self.activate(store, &mut random, |driver| driver.replace_journal(now))
            .await
    }

    /// Opens `store` again at `now`, when the move of its site stops after the cut-over ([`Auth::export`]). Then
    /// [`Builder::build`] serves the site again. Never call it after an import activated the export: two deployments
    /// would then serve one site ([`Driver::reopen`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One activation.
    ///
    /// # Errors
    ///
    /// The errors of [`Builder::restore`].
    pub async fn reopen<S: Store + Journal>(
        &self,
        store: &mut S,
        now: Reading,
    ) -> Result<(), Error<<S as Store>::Error>> {
        now.bound().ok_or(Error::Clock)?;
        let mut random = self.draw(b"reopen\0\0")?;
        let activation = |driver: &mut Driver| {
            driver.reopen(now);
            Ok(())
        };
        self.activate(store, &mut random, activation).await
    }

    /// Gives `store` the record forms of this release at `now` ([`Driver::upgrade`]). Call it one time, when each server of
    /// the site runs this release. Until then, the operator can go back to the release before it. The servers serve
    /// during the call. After an error, call it again: it continues, and so does the next [`Builder::build`].
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One pass over the credentials of the site, a page at a time.
    ///
    /// # Errors
    ///
    /// The errors of [`Builder::restore`].
    pub async fn upgrade<S: Store + Journal>(
        &self,
        store: &mut S,
        now: Reading,
    ) -> Result<(), Error<<S as Store>::Error>> {
        now.bound().ok_or(Error::Clock)?;
        let mut random = self.draw(b"upgrade\0")?;
        let activation = |driver: &mut Driver| {
            driver.upgrade(now);
            Ok(())
        };
        self.activate(store, &mut random, activation).await
    }

    /// The generator of `label` for one operation before the build.
    fn draw<E>(&self, label: &[u8; 8]) -> Result<ChaCha20Rng, Error<E>> {
        match &self.random {
            Some(root) => Ok(root.child(label, 0)),
            None => system().ok_or(Error::Random),
        }
    }

    /// Runs the activation `begin` of `store`, such as a restore or the import of a move, with a driver of its own.
    async fn activate<S: Store + Journal>(
        &self,
        store: &mut S,
        random: &mut ChaCha20Rng,
        begin: impl FnOnce(&mut Driver) -> Result<(), driver::Error>,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let profile = Profile::new(store.declaration()).map_err(Error::Profile)?;
        let mut driver = Driver::new(profile, self.limits, random)?;
        begin(&mut driver)?;
        serve(&mut driver, store).await
    }

    /// Builds the `Auth` of the site on `store`, with the site secret of `custody` and the time of `clock`. It reads the
    /// clock once, opens or makes the secret, starts each driver, completes an upgrade that stopped
    /// ([`Builder::upgrade`]), and writes the check value of the secret when the store has none.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One secret operation of the custody, one start of each
    /// driver, and at most one commit. After an upgrade that stopped, also its remaining pages.
    ///
    /// # Errors
    ///
    /// - [`Error::Clock`] if a reading of `clock` has no bound.
    /// - [`Error::Random`] if the builder has no root generator and the operating system gives no entropy.
    /// - [`Error::Custody`] if a custody refuses its key. [`Error::Secret`] if the store holds the check value of another
    ///   secret, and [`Error::Issuer`] if the custody of the issuer does not hold the key that signs. For a key that is
    ///   lost, use [`Builder::replace_lost_keys`].
    /// - [`Error::Passkey`] and [`Error::Session`] for a value of the builder that they refuse, such as an origin that
    ///   is not the relying party ID or a subdomain of it.
    /// - [`Error::Profile`] if the store declares a binding that the core refuses, and [`Error::Driver`] if a driver
    ///   does not start. [`Error::Store`] if a read fails.
    /// - [`Error::Approval`] with [`approval::Error::Type`](crate::approval::Error::Type) for two declarations of one
    ///   type and version ([`Builder::operation`]), and with [`approval::Error::Page`](crate::approval::Error::Page) for
    ///   a path that is not valid ([`Builder::approval_page`]).
    /// - [`Error::Event`] with [`event::Error::Receiver`](crate::event::Error::Receiver) for a receiver whose values are
    ///   not valid ([`Builder::events`]), or with a push address and no [`Builder::push_events`].
    /// - [`Error::Workload`] for a backend whose fingerprint is not one, or that has the name or the key of another one
    ///   ([`Builder::backend`]).
    /// - [`Error::NoIssuer`] for a bearer bridge, a receiver, or receipts with no [`Builder::issuer`].
    /// - [`Error::Provider`] for an entity that the providers cannot use ([`Builder::federation_entity`]).
    pub async fn build<S, C>(
        self,
        store: S,
        custody: &dyn Custody,
        clock: C,
    ) -> Result<Auth<S>, Error<<S as Store>::Error>>
    where
        S: Store + Journal + Clone,
        C: Fn() -> Reading + Send + Sync + 'static,
    {
        let now = clock();
        now.bound().ok_or(Error::Clock)?;
        let unique = self.operations.iter().enumerate().all(|(at, declared)| {
            !self.operations[..at]
                .iter()
                .any(|other| other.id() == declared.id() && other.version() == declared.version())
        });
        unique.ok_or(Error::Approval(crate::approval::Error::Type))?;
        let in_path = |byte: u8| byte.is_ascii_graphic() && !matches!(byte, b'?' | b'#');
        let path = self.page.starts_with('/') && self.page.bytes().all(in_path);
        path.ok_or(Error::Approval(crate::approval::Error::Page))?;
        for (at, receiver) in self.receivers.iter().enumerate() {
            receiver.check()?;
            let mut others = self.receivers[..at].iter();
            let unique = others.all(|other| other.audience != receiver.audience);
            let pushed = receiver.push.is_none() || self.pushing.is_some();
            (unique && pushed).ok_or(Error::Event(crate::event::Error::Receiver))?;
        }
        (self.receipts.is_none() || self.issuer.is_some()).ok_or(Error::NoIssuer)?;
        let mut backends: Vec<hosted::Registered> = Vec::with_capacity(self.backends.len());
        for (backend, fingerprint) in self.backends {
            let thumbprint = crate::crypto::digest_from_text(&fingerprint).ok_or(Error::Workload)?;
            let mut others = backends.iter();
            let unique =
                others.all(|other| other.thumbprint != thumbprint && other.backend.principal != backend.principal);
            unique.ok_or(Error::Workload)?;
            backends.push(hosted::Registered {
                backend,
                thumbprint,
                key: std::sync::OnceLock::new(),
            });
        }
        let root = match self.random {
            Some(random) => random,
            None => system().ok_or(Error::Random)?,
        };
        root.origin().is_current().ok_or(Error::Fork)?;
        let rp_id = match &self.rp_id {
            Some(id) => id.as_str(),
            None => host(&self.origin).ok_or(Error::Passkey(passkey::Error::RelyingParty))?,
        };
        let authority = site_id::<Authority>();
        let form = Value::Array(vec![Value::Text(FORM), authority.to_cbor(), Value::Text(rp_id)]);
        let form = cbor::encode(&form, Limits::FORM).map_err(|_| Error::Passkey(passkey::Error::RelyingParty))?;
        let mut setup = root.child(b"secret\0\0", 0);
        let secret = custody.secret(site_secret(rp_id), &mut setup).await?;
        let (mut rp, check, pairing, refresh, assertion_seed) = cleared(|| {
            let hkdf = HkdfSha256::new(&form, secret.as_bytes());
            let key = |info: &[u8]| {
                hkdf.expand_array::<32>(info)
                    .expect("32 bytes is within the bound of HKDF-SHA256")
            };
            let rp = RelyingParty::new(
                authority.clone(),
                rp_id,
                &self.origin,
                &self.name,
                passkey::Keys {
                    challenges: key(b"challenge"),
                    names: key(b"names"),
                },
                self.limits,
            );
            rp.and_then(|rp| rp.with_providers(self.providers)).map(|mut rp| {
                let providers = self.identity.as_ref();
                rp.provider_api = providers.is_some_and(|providers| providers.rp.keeps_provider_tokens());
                rp.seal = Some(Arc::new(crate::seal::SiteSeal::new(key(b"site-seal.1"))));
                (
                    rp,
                    key(b"check"),
                    key(b"pairing"),
                    key(b"refresh"),
                    rscrypto::SecretBytes::new(key(b"session-assertion")),
                )
            })
        })?;
        drop(secret);
        let mut sessions = Sessions::new(authority.clone(), site_id(), self.policy, self.limits)?;
        sessions.seal = rp.seal.clone();
        sessions.assertions = Some(session::assertion::Issuer::new(
            assertion_seed.as_bytes(),
            &self.assertion_audience,
            self.assertion_lifetime,
        )?);
        drop(assertion_seed);
        let profile = Profile::new(store.declaration()).map_err(Error::Profile)?;
        let mut free = Vec::with_capacity(self.drivers.get());
        for index in 0..self.drivers.get() {
            let mut random = root.child(b"driver\0\0", index as u64);
            let driver = Driver::new(profile.clone(), self.limits, &mut random)?;
            let mut driven = Driven {
                store: store.clone(),
                driver,
                random,
                raised: None,
                turn: None,
            };
            start(&mut driven, now).await?;
            if index == 0 {
                // One driver completes an upgrade that stopped.
                driven.driver.convert(false);
                serve(&mut driven.driver, &mut driven.store).await?;
            }
            if index == 0 && self.moved.lost && self.moved.names.is_none() {
                // Before the other drivers start, because each running driver reads each journal entry of the pages.
                moves::rekey(&mut driven, &form, &check, &rp, now).await?;
            }
            free.push(driven);
        }
        let first = free.first_mut().expect("the pool has at least one driver");
        let custody = self
            .issuer
            .as_ref()
            .map(|IssuerCustody(custody)| (&**custody as &dyn Custody, issuer_key(rp_id)));
        let mut random = root.child(b"issuer\0\0", 0);
        let keys = site(first, &form, &check, custody, &self.moved, &mut rp, now, &mut random).await?;
        if let Some(rules) = self.authorization.as_ref().and_then(Authorization::compiled) {
            policy(first, &authority, rules.version(), self.limits, now).await?;
        }
        let not_before = rp.sign_in_not_before(&mut store.clone()).await?;
        let mut grants = crate::grant::Grants::new(authority.clone(), self.limits);
        grants.agents = crate::agent::Agents::new(authority.clone(), self.limits)
            .with_remote(self.remote)
            .with_pairing(pairing);
        let audience = audience();
        let (bridge, site) = match self.bridge {
            Some(config) => {
                self.issuer.as_ref().ok_or(Error::NoIssuer)?;
                let site = config
                    .resources
                    .iter()
                    .find(|resource| resource.audience == audience && resource.format == crate::bridge::Format::Native)
                    .cloned();
                let documents = match self.documents {
                    Some(_) => crate::bridge::Documents::On,
                    None => crate::bridge::Documents::Off,
                };
                let configured = |issuer: &str| {
                    let issuers = self.identity.as_ref().map(|providers| providers.rp.issuers());
                    issuers.is_some_and(|issuers| issuers.iter().any(|known| known.id() == issuer))
                };
                let trusted = self.enterprise.iter().all(|provider| configured(&provider.issuer));
                trusted.ok_or(Error::Bridge(crate::bridge::Error::Config))?;
                let bridge = crate::bridge::Bridge::new(
                    grants.clone(),
                    &self.origin,
                    refresh,
                    config.clients,
                    config.resources,
                    config.scopes,
                    documents,
                )
                .and_then(|bridge| bridge.with_enterprise(self.enterprise))?;
                (Some(bridge), site)
            }
            None => {
                self.enterprise.is_empty().ok_or(Error::NoBridge)?;
                (None, None)
            }
        };
        let issuer = match (self.issuer, keys) {
            (Some(IssuerCustody(custody)), Some(keys)) => {
                let handle = keys.signing(now).next().ok_or(Error::Issuer)?;
                let (mut handle_store, grant) = (store.clone(), cli::grant());
                let open =
                    crate::local::Authority::open(&mut handle_store, &grant, cli::authority(), handle, self.limits);
                // One retirement of the site also ends the CLIs of the site.
                let cli = open.await?.with_retired(&authority);
                let parts = issuer::Parts {
                    cli: &cli,
                    grants: &grants,
                    bearer: bridge.as_ref().zip(site.as_ref()),
                };
                let loaded = issuer::Loaded::new(keys, &parts, now)?;
                Some(issuer::Issuer::new(custody, issuer::Keys::key(&form), loaded))
            }
            _ => None,
        };
        // A document fetch serves only the bridge, and its tables key by URLs that clients choose.
        let documents = match self.documents {
            Some(Effect(fetch)) => {
                bridge.as_ref().ok_or(Error::NoBridge)?;
                let Ok(key) = rscrypto::SipHashKey::try_generate_with(|key| {
                    root.child(b"document", 0).fill_bytes(key);
                    Ok::<(), !>(())
                });
                let hasher = rscrypto::SipRandomState::new(key);
                Some(Box::new(documents::Documents::new(fetch, hasher, self.limits)))
            }
            None => None,
        };
        let mut jwt: Vec<Algorithm> = Vec::new();
        let receivers = self.receivers.iter().map(|receiver| receiver.algorithm);
        for algorithm in receivers.chain(bridge.iter().flat_map(|bridge| bridge.algorithms())) {
            if !jwt.contains(&algorithm) {
                jwt.push(algorithm);
            }
        }
        let auth = Auth {
            inner: Arc::new(Inner {
                rp,
                sessions,
                sign_up: self.sign_up,
                authorization: self.authorization,
                enforcement: self.enforcement.into_boxed_slice(),
                receivers: self.receivers.into_boxed_slice(),
                jwt,
                pushing: self.pushing.map(|Effect(send)| send),
                receipts: self.receipts,
                issuer,
                grants,
                uses: Mutex::default(),
                bridge: bridge.map(Box::new),
                documents,
                identity: self.identity,
                site,
                platforms: self.platforms,
                workloads: self.workloads,
                backends: backends.into_boxed_slice(),
                operations: self.operations.into_boxed_slice(),
                page: self.origin + &self.page,
                limits: self.limits,
                store,
                clock: Box::new(clock),
                root,
                draws: AtomicU64::new(0),
                not_before: AtomicU64::new(nanos(not_before)),
                expiry_next: AtomicU64::new(0),
                pool: Pool::new(free, self.admission),
            }),
        };
        if !auth.inner.jwt.is_empty() {
            auth.jwt_signing(now).await?;
        }
        auth.entity_configuration().await?;
        Ok(auth)
    }
}

/// The root generator from the operating system, or `None` if it gives no entropy.
fn system() -> Option<ChaCha20Rng> {
    cfg_select! {
        any(target_os = "linux", target_os = "android", target_os = "macos", windows) => {
            ChaCha20Rng::try_generate().ok()
        }
        _ => None,
    }
}

/// A policy that the requests of an [`Auth`] share.
type Shared = Arc<dyn crate::authz::Policy + Send + Sync>;

/// The loader of a stored policy from its policy record ([`Builder::stored`]).
type Load = Box<dyn Fn(&store::Record) -> Option<Shared> + Send + Sync>;

/// The authorization policy of the application: a compiled policy ([`Builder::authorization`]), or the loader of a
/// stored policy and the policy of its last load ([`Builder::stored`]).
struct Authorization {
    current: RwLock<Option<Shared>>,
    load: Option<Load>,
}

impl Authorization {
    /// The policy that serves now.
    fn current(&self) -> Option<Shared> {
        self.current.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The policy of [`Builder::authorization`], or `None` for a stored policy.
    fn compiled(&self) -> Option<Shared> {
        self.current().filter(|_| self.load.is_none())
    }
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let version = self.current().map(|policy| policy.version().clone());
        f.debug_tuple("Authorization").field(&version).finish()
    }
}

/// The custody of the issuer key before the build ([`Builder::issuer`]).
struct IssuerCustody(Box<dyn Custody + Send + Sync>);

impl fmt::Debug for IssuerCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("IssuerCustody").field(&self.0.report().owner).finish()
    }
}

/// An effect of the host before the build ([`Builder::documents`], [`Builder::push_events`]).
struct Effect<F: ?Sized>(Box<F>);

impl<F: ?Sized> fmt::Debug for Effect<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Effect")
    }
}

/// The bearer bridge before the build ([`Builder::bridge`]).
#[derive(Debug)]
struct BridgeConfig {
    clients: Vec<crate::bridge::Client>,
    resources: Vec<crate::bridge::Resource>,
    scopes: Vec<crate::bridge::Scope>,
}

/// The audience of the requests of agents to a site of an [`Auth`]: `rsauthnz:site`. A grant to an agent of the site
/// names it, and a resource of the bridge of the site has it.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn audience() -> Id<crate::id::Audience> {
    site_id()
}

/// The authority of the records of each [`Auth`]: `rsauthnz:site`. A policy of the application, such as the policy of
/// invitations, names it in its version.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn authority() -> Id<Authority> {
    site_id()
}

/// The identifier `site` of the kind `K` in the namespace of this crate: the authority of the records of an [`Auth`],
/// the audience of its sessions, and the actor of the write of its check value.
fn site_id<K: crate::id::Kind>() -> Id<K> {
    Id::new("rsauthnz", "site").expect("a valid identifier")
}

/// Whether one of `digests` is the SHA-256 digest of `secret`.
fn holds(digests: &[[u8; 32]], secret: &[u8]) -> bool {
    let digest = cleared(|| crate::crypto::sha256(secret));
    digests.iter().any(|held| crate::crypto::digest_eq(held, &digest))
}

/// The host of the origin `origin`: the text after the scheme, without a port.
fn host(origin: &str) -> Option<&str> {
    let (_, rest) = origin.split_once("://")?;
    Some(rest.split_once(':').map_or(rest, |(host, _)| host))
}

/// `time` in nanoseconds since the Unix epoch, at most `u64::MAX`.
fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// Starts the driver of `driven` at `now`.
async fn start<S: Store + Journal>(driven: &mut Driven<S>, now: Reading) -> Result<(), Error<<S as Store>::Error>> {
    driven.driver.start(now);
    serve(&mut driven.driver, &mut driven.store).await
}

/// Completes the start or the activation of `driver` on `store`, and refuses a driver that does not serve then.
async fn serve<S: Store + Journal>(driver: &mut Driver, store: &mut S) -> Result<(), Error<<S as Store>::Error>> {
    let failed = driver.run(store).await?;
    match driver.status() {
        Status::Serving => Ok(()),
        status => Err(stopped(status, failed)),
    }
}

/// The error of a driver that stopped with `status`, after the store failed with `failed`.
fn stopped<E>(status: Status, failed: Option<E>) -> Error<E> {
    match status {
        Status::Refused(error) => Error::Driver(error),
        _ => failed.map_or(Error::Driver(driver::Error::Down), Error::Store),
    }
}

/// The keys of the records of the site of `form`: the check value of its secret, the key of the names after a move, and the
/// issuer record.
fn site_records(form: &[u8]) -> [Key; 3] {
    [
        Kind::Site.hash_key(&crate::crypto::sha256(form)),
        Kind::Site.hash_key(&crate::crypto::sha256_parts(&[NAMES_FORM.as_bytes(), form])),
        issuer::Keys::key(form),
    ]
}

/// Checks the keys of the site of `form` in the store: the check value `check` of the site secret, and the issuer
/// record when the site has the issuer custody `issuer`. It writes each record that the store does not hold: the first
/// issuer record names the first key of the site ([`issuer_key`]), which the custody opens or makes. When `moved` has the
/// names key of a move, it writes the check value of the new secret and that key under the seal of the secret. That key
/// then replaces the key of `rp`, which the site secret derived. When `moved` replaces the lost keys, it rotates an issuer
/// key that the custody does not hold: each earlier key then verifies only CLI credentials. Gives the issuer record.
#[expect(
    clippy::too_many_arguments,
    reason = "the build passes each part of the site to one start"
)]
async fn site<S: Store + Journal>(
    driven: &mut Driven<S>,
    form: &[u8],
    check: &[u8; 32],
    issuer: Option<(&dyn Custody, KeyId)>,
    moved: &Moved,
    rp: &mut RelyingParty,
    now: Reading,
    random: &mut ChaCha20Rng,
) -> Result<Option<issuer::Keys>, Error<<S as Store>::Error>> {
    let limits = rp.limits;
    let seal = rp.seal.clone().ok_or(Error::Secret)?;
    let [check_key, names_key, issuer_key] = site_records(form);
    let action = if moved.lost { moves::REPLACE } else { "site.keys" };
    for _ in 0..SITE_ATTEMPTS {
        let [held, held_names, named] = driven
            .store
            .read_keys([&check_key, &names_key, &issuer_key])
            .await
            .map_err(Error::Store)?;
        let audit = Audit::of(Principal::Workload(site_id()), action, now);
        let operation = OperationId::random(&mut driven.random);
        let mut proposal = Proposal::new(operation, audit, &Value::Bytes(check_key.as_bytes()), limits)?;
        let mut plan = Plan::default();
        let kept = held.as_ref().is_some_and(|record| *record.data == *check);
        if !kept {
            (held.is_none() || moved.names.is_some()).ok_or(Error::Secret)?;
            let previous = held.as_ref().map(|record| &record.version);
            let version = driven.driver.allocate_after(previous)?.version(site_id());
            proposal.write(check_key.clone(), previous, version, None, check.as_slice().into())?;
        }
        let opened;
        let names = match (&moved.names, &held_names) {
            (Some(names), held_names) => {
                let previous = held_names.as_ref().map(|record| &record.version);
                let version = driven.driver.allocate_after(previous)?.version(site_id());
                let data = seal.seal(&names_key, &version, names, random).ok_or(Error::Secret)?;
                proposal.write(names_key.clone(), previous, version, None, data)?;
                Some(names)
            }
            (None, Some(record)) => {
                opened = seal.open(&names_key, record).ok_or(Error::Secret)?;
                Some(&opened)
            }
            (None, None) => None,
        };
        if let Some(names) = names {
            rp.names =
                cleared(|| names.as_bytes().try_into().map(rscrypto::SecretBytes::new)).map_err(|_| Error::Secret)?;
        }
        let mut keys = None;
        if let Some((custody, first)) = issuer {
            let read = issuer::Keys::read(named.as_ref(), limits).ok_or(Error::Issuer)?;
            let mut key = async |id| {
                let key = custody.key(id, crate::crypto::Algorithm::default(), random);
                key.await.map_err(Error::Custody)
            };
            let mut held = true;
            for signing in read.signing(now) {
                held &= key(signing.id()).await?.public_key() == signing.public_key();
            }
            let (named, changed) = match read.next_id() {
                None => (issuer::Keys::first(&key(first).await?), true),
                Some(_) if held => (read, false),
                Some(next) => {
                    // A server with another custody refuses.
                    moved.lost.ok_or(Error::Issuer)?;
                    let rotation: [(&str, &dyn fmt::Display); 2] =
                        [("authority", &rp.authority), ("rotation", &"emergency")];
                    proposal.event(Type::IssuerRotated, &rotation);
                    (read.moved(&key(next).await?, now)?, true)
                }
            };
            if changed {
                let key = issuer_key.clone();
                named.write(key, &site_id(), &mut proposal, &mut plan, &mut driven.driver)?;
            }
            keys = Some(named);
        }
        if proposal.changes().is_empty() {
            return Ok(keys);
        }
        let (outcome, failed) = driven.driver.attempt(&mut driven.store, proposal, plan, now).await?;
        match outcome {
            Outcome::Accepted(_) => return Ok(keys),
            Outcome::Conflict => {}
            outcome => return Err(unsettled(&outcome, failed)),
        }
    }
    Err(Error::Outcome(Recovery::Restart))
}

/// Writes the record of the version `version` of the authorization policy when the store has none, at the first start of
/// a site. A later version is a policy change of the application, so a server with an older policy never writes an
/// older version back. A conflict shows that a peer wrote the record first.
async fn policy<S: Store + Journal>(
    driven: &mut Driven<S>,
    authority: &Id<Authority>,
    version: &AuthorityVersion,
    limits: Limits,
    now: Reading,
) -> Result<(), Error<<S as Store>::Error>> {
    let key = store::policy_key(authority);
    if Store::read(&mut driven.store, &key)
        .await
        .map_err(Error::Store)?
        .is_some()
    {
        return Ok(());
    }
    let audit = Audit::of(Principal::Workload(site_id()), "policy.start", now);
    let operation = OperationId::random(&mut driven.random);
    let mut proposal = Proposal::new(operation, audit, &Value::Bytes(key.as_bytes()), limits)?;
    proposal.write(key, None, version.clone(), None, Box::from(*b"rsauthnz.policy.1"))?;
    let commit = driven.driver.attempt(&mut driven.store, proposal, Plan::default(), now);
    match commit.await? {
        (Outcome::Accepted(_) | Outcome::Conflict, _) => Ok(()),
        (outcome, failed) => Err(unsettled(&outcome, failed)),
    }
}

impl Auth<()> {
    /// The builder of the `Auth` of the site at `origin`, on a store that [`Builder::build`] takes. Its
    /// authenticators show the name `name`. `origin` is the origin in the form that a browser writes, such as
    /// `https://app.example`, or `http://localhost:8080` for development.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn builder(origin: &str, name: &str) -> Builder {
        Builder {
            origin: origin.into(),
            name: name.into(),
            rp_id: None,
            providers: passkey::PROVIDERS,
            assertion_audience: audience(),
            assertion_lifetime: session::assertion::LIFETIME_DEFAULT,
            policy: Policy::AAL2,
            sign_up: SignUp::Open,
            authorization: None,
            enforcement: Vec::new(),
            receivers: Vec::new(),
            pushing: None,
            receipts: None,
            issuer: None,
            bridge: None,
            documents: None,
            enterprise: Vec::new(),
            identity: None,
            remote: crate::agent::Remote::Pairing,
            platforms: Vec::new(),
            workloads: None,
            backends: Vec::new(),
            operations: Vec::new(),
            page: APPROVAL_PAGE.into(),
            drivers: NonZeroUsize::MIN,
            admission: ADMISSION,
            limits: Limits::default(),
            random: None,
            moved: Moved::default(),
        }
    }
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The authorization policy of the application, or [`Error::NoPolicy`].
    async fn authorization(&self) -> Result<Shared, Error<<S as Store>::Error>> {
        let held = self.inner.authorization.as_ref().ok_or(Error::NoPolicy)?;
        let current = held.current();
        let (Some(load), true) = (&held.load, current.as_ref().is_none_or(|policy| policy.superseded())) else {
            return current.ok_or(Error::NoPolicy);
        };
        let key = store::policy_key(self.authority());
        let record = Store::read(&mut self.store(), &key).await.map_err(Error::Store)?;
        let loaded = record.as_ref().and_then(load);
        *held.current.write().unwrap_or_else(PoisonError::into_inner) = loaded.clone();
        loaded.ok_or(Error::NoPolicy)
    }

    /// The issuer key, or [`Error::NoIssuer`].
    fn issuer(&self) -> Result<&issuer::Issuer, Error<<S as Store>::Error>> {
        self.inner.issuer.as_ref().ok_or(Error::NoIssuer)
    }
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The time now, from the clock of the host.
    #[must_use]
    pub fn now(&self) -> Reading {
        (self.inner.clock)()
    }

    /// The relying party, for an operation of the explicit path.
    #[must_use]
    pub fn relying_party(&self) -> &RelyingParty {
        &self.inner.rp
    }

    /// The sessions, for an operation of the explicit path.
    #[must_use]
    pub fn sessions(&self) -> &Sessions {
        &self.inner.sessions
    }

    /// The authority of the records: `rsauthnz` `site`.
    #[must_use]
    pub fn authority(&self) -> &Id<Authority> {
        &self.inner.rp.authority
    }

    /// The limits of each parse and each proposal.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.inner.limits
    }

    /// A handle of the store, for a read of the explicit path. A read takes no driver.
    #[must_use]
    pub fn store(&self) -> S {
        self.inner.store.clone()
    }

    /// A new generator for one request, derived from the root.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One block of ChaCha20.
    ///
    /// # Errors
    ///
    /// [`Error::Fork`] in a copy of the process that a fork made.
    pub fn random(&self) -> Result<ChaCha20Rng, Error<<S as Store>::Error>> {
        let root = &self.inner.root;
        root.origin().is_current().ok_or(Error::Fork)?;
        let draw = self.inner.draws.fetch_add(1, Ordering::Relaxed);
        Ok(root.child(b"request\0", draw))
    }

    /// A driver of the pool, for a proposal of the explicit path. The request waits while no driver is free. Commit
    /// with [`Slot::commit`]. The drop of the slot gives the driver back.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). At most one start of the driver, one raise of the clock
    /// record, and one expiry pass.
    ///
    /// # Errors
    ///
    /// [`Error::Overload`] if the queue has no place, and [`Error::Fork`] in a copy of the process that a fork made.
    /// [`Error::Driver`] if the driver stopped and does not start again.
    pub async fn slot(&self) -> Result<Slot<'_, S>, Error<<S as Store>::Error>> {
        self.take(None, self.now()).await
    }

    async fn take(&self, share: Option<&[u8]>, now: Reading) -> Result<Slot<'_, S>, Error<<S as Store>::Error>> {
        self.queue(share, None, now).await
    }

    /// A slot for a request of the share `share` of the queue, the only one of this server that has the turn `turn`.
    async fn queue(
        &self,
        share: Option<&[u8]>,
        turn: Option<&Key>,
        now: Reading,
    ) -> Result<Slot<'_, S>, Error<<S as Store>::Error>> {
        let driven = self.inner.pool.acquire(share, turn).await;
        let mut slot = Slot {
            auth: self,
            driven: Some(driven.map_err(|_| Error::Overload)?),
        };
        slot.prepare(now).await?;
        Ok(slot)
    }

    /// A slot of a free driver with no wait, or `None` when no driver is free or the driver does not serve.
    async fn idle(&self, now: Reading) -> Option<Slot<'_, S>> {
        let mut slot = Slot {
            auth: self,
            driven: Some(self.inner.pool.idle()?),
        };
        slot.prepare(now).await.ok()?;
        Some(slot)
    }

    /// Reads the earliest time of a sign-in challenge again, after a start of a new store instance.
    async fn refresh(&self) -> Result<(), Error<<S as Store>::Error>> {
        let not_before = self.inner.rp.sign_in_not_before(&mut self.store()).await?;
        self.inner.not_before.store(nanos(not_before), Ordering::Release);
        Ok(())
    }

    /// The options of the sign-up of a new account with the name `name`, for
    /// `PublicKeyCredential.parseCreationOptionsFromJSON()`. The account has a new random identifier and user handle,
    /// and only the finish claims its name.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads and the commit of [`RelyingParty::start`].
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] for [`SignUp::InvitationOnly`]. [`Error::Passkey`] with [`passkey::Error::Taken`] if another
    /// account holds the name. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn sign_up_options(&self, name: &Name) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        (self.inner.sign_up == SignUp::Open).ok_or(Error::Closed)?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let (account, handle) = manage::draft(random);
        let user = User {
            account: &account,
            handle,
            name,
            display_name: name.as_str(),
        };
        let start = self
            .inner
            .rp
            .start(store, &user, Decision::SignUp(&[]), now, random, driver);
        let proposal = start.await?;
        manage::artifact(&mut slot, proposal, now, |bytes| Some(bytes.to_vec())).await
    }

    /// The first passkey of a new account, from the response of `navigator.credentials.create()`. Its commit claims the
    /// name of the sign-up.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The checks of [`RelyingParty::finish`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] for [`SignUp::InvitationOnly`]. [`Error::Passkey`] for each refusal of the response. The
    /// errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn sign_up(&self, response: &passkey::Response) -> Result<(), Error<<S as Store>::Error>> {
        (self.inner.sign_up == SignUp::Open).ok_or(Error::Closed)?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, _) = slot.parts();
        let registration = self.inner.rp.finish(store, response, now, driver).await?;
        let (proposal, plan) = registration.propose(Decision::SignUp(&[]))?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The options of a sign-in, for `PublicKeyCredential.parseRequestOptionsFromJSON()`. They need no store and no
    /// driver ([`RelyingParty::sign_in_options`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One block of ChaCha20 and one HMAC-SHA256 tag.
    ///
    /// # Errors
    ///
    /// [`Error::Early`] with the time to wait, while the clock can be before the replay floor of the store: just after a
    /// start of a new store instance. [`Error::Fork`] in a copy of the process that a fork made, and [`Error::Passkey`]
    /// if the reading has no bound.
    pub fn sign_in_options(&self) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let now = self.now();
        let not_before = Duration::from_nanos(self.inner.not_before.load(Ordering::Acquire));
        let early = now
            .earliest()
            .map_or(Duration::ZERO, |earliest| not_before.saturating_sub(earliest));
        early.is_zero().ok_or(Error::Early(early))?;
        Ok(self.inner.rp.sign_in_options(now, &mut self.random()?)?)
    }

    /// A sign-in with `assertion`, the response of `navigator.credentials.get()`. `replaces` is the current session of
    /// the browser, which the commit ends. Only the accepted commit gives the session, also after a lost reply that the
    /// driver finds committed.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads and the verification of
    /// [`RelyingParty::sign_in_read`], and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Overload`] also when the passkey of `assertion` has no place left ([`Admission::waiting_max`]).
    /// [`Error::Passkey`] for each refusal of the assertion, and [`Error::Outcome`] with [`Recovery::Lookup`] when the
    /// outcome stays unknown: no session. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn sign_in(
        &self,
        assertion: Assertion,
        replaces: Option<&Access>,
    ) -> Result<Opened, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(Some(assertion.id()), now).await?;
        let (store, driver, random) = slot.parts();
        let records = self.inner.rp.sign_in_read(store, assertion, now).await?;
        let (proposal, plan, opening) = records.verify()?.open(&self.inner.sessions, replaces, random, driver)?;
        let receipt = slot.commit(proposal, plan, now).await?;
        opening
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Lookup))
    }

    /// The session of `identifier` and its account. The first use of a new identifier after a renewal costs one commit.
    /// A use of a replaced identifier after its grace time ends the session in one commit, and then signs out.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of [`Sessions::check`] and one keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::SignedOut`] for an unknown, ended, or reused session, a session whose sign-in algorithm the site retired,
    /// or an account that is not in the directory. Clear
    /// the cookie. [`Error::Session`] and [`Error::Store`] for each other failure of the check. The errors of
    /// [`Auth::slot`] and [`Slot::commit`] for a use with a commit.
    pub async fn session(&self, identifier: &Identifier) -> Result<(Access, Account), Error<<S as Store>::Error>> {
        let mut store = self.store();
        let access = self.access(&mut store, identifier).await?;
        let account = self.inner.rp.account(&mut store, access.session().account()).await?;
        Ok((access, account.ok_or(Error::SignedOut)?))
    }

    /// The session of `identifier`, after the commit of a use that changes its family.
    async fn access(&self, store: &mut S, identifier: &Identifier) -> Result<Access, Error<<S as Store>::Error>> {
        for _ in 0..CHECKS_MAX {
            let now = self.now();
            let used = match self.inner.sessions.check(store, identifier, now).await {
                Ok(Check::Active(access)) => return Ok(access),
                Ok(Check::Commit(used)) => used,
                Err(session::Failure::Refused(
                    session::Error::Unknown | session::Error::Ended | session::Error::Retired(_),
                )) => return Err(Error::SignedOut),
                Err(failure) => return Err(failure.into()),
            };
            match self.consume(&used, now).await {
                // Another request changed the family first, so the next check reads it again.
                Ok(()) | Err(Error::Session(session::Error::Replaced | session::Error::Ended)) => {}
                Err(error) if error.restarts() => {}
                Err(error) => return Err(error),
            }
        }
        Err(Error::Outcome(Recovery::Restart))
    }

    async fn consume(&self, used: &Use, now: Reading) -> Result<(), Error<<S as Store>::Error>> {
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let (proposal, plan) = self.inner.sessions.consume(store, used, now, random, driver).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The verifier keys of the configured application audience. Replace the cache at [`session::assertion::Keys::refresh_at`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). At most two HKDF derivations and no I/O.
    ///
    /// # Errors
    ///
    /// Returns the time error of an unbounded reading.
    pub fn assertion_keys(&self, now: Reading) -> Result<session::assertion::Keys, crate::time::TimeError> {
        self.inner
            .sessions
            .assertions
            .as_ref()
            .expect("the short path configures its assertion issuer")
            .keys(now)
    }

    /// Refreshes a browser assertion with one atomic read of the session, recovery generation, and retired algorithms.
    /// A replaced identifier serves only within its grace time. The first use of a new identifier and the reuse of a
    /// replaced one cost one commit, as in [`Auth::session`]. This operation renews no session: use [`Auth::renew`] when
    /// [`Access::renewal_due`] is true.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::session`]. This operation does not read the account.
    pub async fn refresh_assertion(
        &self,
        identifier: &Identifier,
    ) -> Result<(Access, session::assertion::Assertion), Error<<S as Store>::Error>> {
        let access = self.access(&mut self.store(), identifier).await?;
        let session = access.session();
        let assertion = self
            .inner
            .sessions
            .assertions
            .as_ref()
            .expect("the short path configures its assertion issuer")
            .issue(
                session.key(),
                identifier,
                session.evidence(),
                access.assertion_deadline(),
                self.now(),
            )?;
        Ok((access, assertion))
    }

    /// The end of the session of `access`: a sign-out.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One commit.
    ///
    /// # Errors
    ///
    /// The errors of [`Sessions::revoke`], [`Auth::slot`], and [`Slot::commit`].
    pub async fn sign_out(&self, access: &Access) -> Result<(), Error<<S as Store>::Error>> {
        self.end(access.session(), Revoker::Own(access)).await
    }

    /// The page after `after`, or the first page, of the sessions of the account of `access`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`Sessions::list`].
    ///
    /// # Errors
    ///
    /// The errors of [`Sessions::list`].
    pub async fn list(&self, access: &Access, after: Option<&Key>) -> Result<Page, Error<<S as Store>::Error>> {
        Ok(self
            .inner
            .sessions
            .list(&mut self.store(), access, after, self.now())
            .await?)
    }

    /// The end of the session with the key `key` of the account of `access`: the session of `access` with no other
    /// check, and another session with a fresh user verification ([`FRESH_MAX`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The read of [`Sessions::find`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Session`] with [`session::Error::Unknown`] if the account has no live session with the key.
    /// [`Error::Account`] if the end of another session has no fresh user verification. The errors of
    /// [`Auth::sign_out`].
    pub async fn revoke(&self, access: &Access, key: &Key) -> Result<(), Error<<S as Store>::Error>> {
        if key == access.session().key() {
            return self.sign_out(access).await;
        }
        let now = self.now();
        let session = self.inner.sessions.find(&mut self.store(), access, key, now).await?;
        let session = session.ok_or(Error::Session(session::Error::Unknown))?;
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        self.end(&session, Revoker::Fresh(&fresh)).await
    }

    /// The end of `session` by `by`, in one commit.
    async fn end(&self, session: &session::Session, by: Revoker<'_>) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (_, _, random) = slot.parts();
        let (proposal, plan) = self.inner.sessions.revoke(session, by, &[], now, random)?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The renewal of the session of `access`: a new identifier in the same family.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One commit.
    ///
    /// # Errors
    ///
    /// The errors of [`Sessions::renew`], [`Auth::slot`], and [`Slot::commit`]. [`Error::Outcome`] with
    /// [`Recovery::Lookup`] when the outcome stays unknown: no identifier.
    pub async fn renew(&self, access: &Access) -> Result<Issued, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let (proposal, plan, renewal) = self.inner.sessions.renew(store, access, now, random, driver).await?;
        let receipt = slot.commit(proposal, plan, now).await?;
        renewal
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Lookup))
    }
}

/// One driver of the pool of an [`Auth`], with its handle of the store and its generator. Its drop gives the driver to
/// the next waiting request.
pub struct Slot<'a, S: Store + Journal + Clone> {
    auth: &'a Auth<S>,
    /// The driver, until the drop.
    driven: Option<Driven<S>>,
}

impl<S: Store + Journal + Clone> fmt::Debug for Slot<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Slot").finish_non_exhaustive()
    }
}

impl<S: Store + Journal + Clone> Drop for Slot<'_, S> {
    fn drop(&mut self) {
        if let Some(driven) = self.driven.take() {
            self.auth.inner.pool.release(driven);
        }
    }
}

impl<S: Store + Journal + Clone> Slot<'_, S> {
    fn driven(&mut self) -> &mut Driven<S> {
        self.driven.as_mut().expect("a slot holds its driver until its drop")
    }

    /// The handle of the store, the driver, and the generator of the slot, for the calls of a proposal.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    pub fn parts(&mut self) -> (&mut S, &mut Driver, &mut ChaCha20Rng) {
        let driven = self.driven();
        (&mut driven.store, &mut driven.driver, &mut driven.random)
    }

    /// Starts the driver when a crash stopped it.
    async fn serve(&mut self, now: Reading) -> Result<(), Error<<S as Store>::Error>> {
        let auth = self.auth;
        let driven = self.driven();
        if driven.driver.status() != Status::Serving {
            start(driven, now).await?;
            auth.refresh().await?;
        }
        Ok(())
    }

    /// The work of the driver before a request: a start after a crash stopped it, a raise of the clock record, and an
    /// expiry pass with one commit of a pending deletion, each when it is due.
    async fn prepare(&mut self, now: Reading) -> Result<(), Error<<S as Store>::Error>> {
        let inner = &self.auth.inner;
        let driven = self.driven();
        driven.random.origin().is_current().ok_or(Error::Fork)?;
        // A request that stopped while the store worked on an effect of this driver lost its output. The run gives it
        // as a crash, so the start settles the cut work before this request.
        driven.driver.run(&mut driven.store).await?;
        self.serve(now).await?;
        let driven = self.driven();
        let estimate = now.estimate();
        if driven
            .raised
            .is_none_or(|raised| estimate >= raised.saturating_add(RAISE_INTERVAL))
        {
            driven.raised = Some(estimate);
            driven.driver.raise_clock(now);
            driven.driver.run(&mut driven.store).await?;
        }
        let next = inner.expiry_next.load(Ordering::Acquire);
        let due = nanos(estimate) >= next
            && inner
                .expiry_next
                .compare_exchange(
                    next,
                    nanos(estimate.saturating_add(EXPIRY_INTERVAL)),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok();
        if due && let Ok(instance) = driven.driver.instance() {
            // A failed pass removes nothing that a check still accepts, and the next pass continues.
            let expired = store::expire(&mut driven.store, now, EXPIRY_BATCH, instance).await;
            let purged = self.purge(None, now).await;
            if matches!(expired, Ok(Progress::More)) || matches!(purged, Ok(true)) {
                inner.expiry_next.store(0, Ordering::Release);
            }
        }
        // The raise or the pass can stop the driver.
        self.serve(now).await
    }

    /// One commit of a pending deletion of the site, or of the account with the user handle `of`
    /// ([`account::Records::purge`]). It takes nothing of [`Admission::budget`]. It gives whether a deletion was pending.
    async fn purge(&mut self, of: Option<&UserHandle>, now: Reading) -> Result<bool, Error<<S as Store>::Error>> {
        let records = self.auth.records();
        let (store, _, random) = self.parts();
        let Some((proposal, plan)) = records.purge(store, of, now, random).await? else {
            return Ok(false);
        };
        // The next pass continues after a conflict with a pass of another server.
        self.submit(proposal, plan, now).await?;
        Ok(true)
    }

    /// Ends the requests of `owner` that serve nothing after a change of its agents or their grants
    /// ([`Approvals::prune`](crate::approval::Approvals::prune)). It takes nothing of [`Admission::budget`].
    async fn prune(&mut self, owner: &Id<Human>, now: Reading) -> Result<(), Error<<S as Store>::Error>> {
        let approvals = self.auth.approvals();
        // Each commit ends a request, or it conflicts with a decision of the owner that ended one.
        for _ in 0..OWNER_PENDING_MAX {
            let (store, _, random) = self.parts();
            let Some((proposal, plan)) = approvals.prune(store, owner, now, random).await? else {
                break;
            };
            self.submit(proposal, plan, now).await?;
        }
        Ok(())
    }

    /// Commits `proposal` with `plan` at `now` through the driver of the slot ([`Driver::commit`]). It also gives the error
    /// of a store that lost the reply.
    async fn submit(
        &mut self,
        proposal: Proposal,
        plan: Plan,
        now: Reading,
    ) -> Result<(Outcome, Option<<S as Store>::Error>), Error<<S as Store>::Error>> {
        let auth = self.auth;
        let driven = self.driven();
        let instance = driven.driver.instance().ok();
        let committed = driven.driver.attempt(&mut driven.store, proposal, plan, now).await?;
        if driven.driver.instance().ok() != instance {
            auth.refresh().await?;
        }
        Ok(committed)
    }

    /// Commits `proposal` with `plan` at `now` through the driver of the slot ([`Driver::commit`]), and gives its receipt.
    /// The commit also writes the [activity](account::Activity) of its account. A commit over the budget of
    /// [`Admission::budget`] refuses before the store does work for it.
    ///
    /// After the end of an agent, and after a change or the end of a grant, one more commit ends the requests that serve
    /// nothing now ([`Approvals::prune`](crate::approval::Approvals::prune)). Its failure changes no receipt: each such
    /// request then refuses until its own end, or until the next such change of the owner ends it.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The commit, and after a lost reply a start and a recovery.
    /// After such an end or change, also the reads of [`Approvals::prune`](crate::approval::Approvals::prune), and its
    /// commit when a request serves nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Overload`] over the budget, and for a new replay record that does not fit
    /// ([`transition::Error::Full`]). [`Error::Driver`] if the driver refuses the proposal or stops.
    /// [`Error::Transition`] for each other refusal, and [`Error::Outcome`] with the recovery of a conflict or of an
    /// outcome that stays unknown.
    pub async fn commit(
        &mut self,
        mut proposal: Proposal,
        plan: Plan,
        now: Reading,
    ) -> Result<Receipt, Error<<S as Store>::Error>> {
        let pool = &self.auth.inner.pool;
        pool.charge(now.estimate()).map_err(|_| Error::Overload)?;
        account::note(&mut proposal)?;
        let owner = narrowed(&proposal);
        let (outcome, failed) = self.submit(proposal, plan, now).await?;
        match outcome {
            Outcome::Accepted(receipt) => {
                if let Some(owner) = owner {
                    // The commit already took the access, so a failure here changes no answer.
                    let _pruned = Box::pin(self.prune(&owner, now)).await;
                }
                Ok(receipt)
            }
            Outcome::Refused(transition::Error::Full) => Err(Error::Overload),
            Outcome::Refused(error) => Err(Error::Transition(error)),
            outcome => Err(unsettled(&outcome, failed)),
        }
    }
}

/// The error of a commit with `outcome`, which is no receipt, after the store failed with `failed`.
fn unsettled<E>(outcome: &Outcome, failed: Option<E>) -> Error<E> {
    let recovery = outcome.recovery().unwrap_or(Recovery::Restart);
    failed.map_or(Error::Outcome(recovery), |error| Error::Lost(recovery, error))
}

/// The owner of the agents that `proposal` ends, or of the agent whose grant it changes or ends.
fn narrowed(proposal: &Proposal) -> Option<Id<Human>> {
    let kinds = [
        Type::AgentRevoked,
        Type::AgentsStopped,
        Type::GrantChanged,
        Type::GrantRevoked,
    ];
    let mut events = proposal.events.iter();
    let event = events.find(|event| kinds.iter().any(|kind| event.is(*kind)))?;
    event.member("user")?.parse().ok()
}

/// The cause of a refusal of an [`Auth`]. No error holds a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error<E> {
    /// No driver is free, and the queue, the share of the passkey, or the commit budget has no place, or the replay
    /// share of an agent key or the replay store holds only live records. Nothing committed: send the request again
    /// later, with a new signature.
    Overload,
    /// The clock can be before the earliest time of a sign-in challenge that the store accepts, after a start of a new
    /// store instance. Ask for the options again after this time.
    Early(Duration),
    /// A reading of the clock at the build has no bound.
    Clock,
    /// The operating system gives no entropy, or this crate has no source for the target: give a root generator with
    /// [`Builder::random`].
    Random,
    /// This process is a copy that a fork made, so a draw could repeat a value of its parent. Build a new `Auth` in the
    /// child.
    Fork,
    /// The store holds the check value of another site secret: another custody, or a new secret. Use the custody of the
    /// site. Only when its secret is lost, use [`Builder::replace_lost_keys`], and call it again after a run that did not
    /// complete.
    Secret,
    /// The custody of the issuer does not hold the key that the issuer record names, or the record has no valid form:
    /// another custody of the issuer, or a new key. Use the custody of the issuer: each server of a site shares it. Only
    /// when its key is lost, use [`Builder::replace_lost_keys`].
    Issuer,
    /// A routine rotation of the issuer key refuses before this time, as the time since the Unix epoch: a next key
    /// waits for its start, or the issuer record holds its bound of keys and its earliest key ends then
    /// ([`issuer::Rotation`]). An emergency rotation needs no free place before the bound.
    Rotation(Duration),
    /// Sign-up is closed: an invitation makes each account.
    Closed,
    /// The `Auth` has no authorization policy ([`Builder::authorization`]), so it makes no invitation and no grant.
    NoPolicy,
    /// The `Auth` has no issuer key ([`Builder::issuer`]), so it signs no credential, token, event, or checkpoint.
    NoIssuer,
    /// The `Auth` has no bearer bridge, or no resource of the bridge has the audience of the site
    /// ([`Builder::bridge`]).
    NoBridge,
    /// A request with a workload that the `Auth` does not trust: no platform has the issuer of its token or of the
    /// workload to approve ([`Builder::platform`]), the `Auth` has no workload authority ([`Builder::workloads`]), or the
    /// snapshot of the authority does not admit the credential of a backend ([`Auth::backend`]). Also a backend whose key
    /// the site does not know ([`Builder::backend`]).
    Workload,
    /// No fresh snapshot of the workload authority serves now. Ask again later.
    Trust(crate::trust::Error),
    /// The session serves no request: it is unknown, ended, or reused, or its account is not in the directory. Clear
    /// its cookie.
    SignedOut,
    /// The custody refused an operation on the site secret or the issuer key, such as the seal of a key that cannot
    /// leave it. With [`custody::Error::Unavailable`], the custody cannot serve now: send the request again later.
    Custody(custody::Error),
    /// An export or an import of a move refused ([`crate::export`]).
    Export(crate::export::Error),
    /// The store declares a binding that the core refuses.
    Profile(store::Error),
    /// The driver refused, or it does not serve.
    Driver(driver::Error),
    /// A passkey ceremony refused.
    Passkey(passkey::Error),
    /// The provider or its login transaction refused.
    Provider(crate::oidc::Error),
    /// A session operation refused.
    Session(session::Error),
    /// An account check refused, such as a fresh user verification.
    Account(account::Error),
    /// An operation of the CLI authority refused.
    Local(crate::local::Error),
    /// An enrollment operation of an agent refused.
    Agent(crate::agent::Error),
    /// An operation of a grant refused.
    Grant(crate::grant::Error),
    /// An operation approval refused.
    Approval(crate::approval::Error),
    /// The operation needs the approval of the owner of the agent, and the owner now has the request.
    Waiting(Box<Waiting>),
    /// A retirement of an algorithm refused.
    Retire(crate::retire::Error),
    /// An operation of an event stream refused ([`crate::event`]).
    Event(crate::event::Error),
    /// A receipt or a checkpoint refused ([`crate::receipt`]).
    Receipt(crate::receipt::Error),
    /// The authorization policy refused the request of the person.
    Authorization(crate::authz::Refusal),
    /// An operation of the bearer bridge refused. A route of the token endpoint answers with its code.
    Bridge(crate::bridge::Error),
    /// The HTTP message signature of an agent refused.
    Signature(crate::httpsig::Error),
    /// The proof of a native session of an agent refused.
    Native(crate::session_binding::Error),
    /// The issuer key gives no verifier of credentials, such as a key that signs no credential, or the workload
    /// credential or the proof of a backend refused.
    Credential(crate::credential::Error),
    /// The proposal refused.
    Transition(transition::Error),
    /// The commit did not accept the proposal: the recovery of its conflict, its refusal, or its unknown outcome.
    Outcome(Recovery),
    /// The store failed during the commit, and the recovery of its outcome: [`Recovery::Restart`] when nothing committed,
    /// and [`Recovery::Lookup`] when the outcome stays unknown.
    Lost(Recovery, E),
    /// The store failed before a commit, such as at a read or at a start. Nothing committed.
    Store(E),
}

crate::store::converts! {
    Error<E>:
        Custody(custody::Error),
        Driver(driver::Error),
        Passkey(passkey::Error),
        Provider(crate::oidc::Error),
        Session(session::Error),
        Account(account::Error),
        Local(crate::local::Error),
        Agent(crate::agent::Error),
        Grant(crate::grant::Error),
        Approval(crate::approval::Error),
        Retire(crate::retire::Error),
        Event(crate::event::Error),
        Receipt(crate::receipt::Error),
        Authorization(crate::authz::Refusal),
        Credential(crate::credential::Error),
        Bridge(crate::bridge::Error),
        Transition(transition::Error),
}

impl<E> Error<E> {
    /// Whether a commit wrote nothing, because another one came first or because the store failed. So the same request can
    /// read its records again.
    const fn restarts(&self) -> bool {
        matches!(
            self,
            Self::Outcome(Recovery::Restart) | Self::Lost(Recovery::Restart, _)
        )
    }
}

impl<E> Recover for Error<E> {
    /// [`Recovery::Wait`] for an overload, an early sign-in, and a failed store, [`Recovery::SignIn`] for a session that
    /// does not serve, the recovery of the cause of each refusal of an operation, and [`Recovery::Refuse`] for a value
    /// of the host.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Overload | Self::Early(_) | Self::Trust(_) | Self::Store(_) => Recovery::Wait,
            Self::SignedOut => Recovery::SignIn,
            Self::Clock
            | Self::Random
            | Self::Fork
            | Self::Secret
            | Self::Issuer
            | Self::Rotation(_)
            | Self::Closed
            | Self::NoPolicy
            | Self::NoIssuer
            | Self::NoBridge
            | Self::Workload
            | Self::Waiting(_)
            | Self::Credential(_)
            | Self::Export(_)
            | Self::Profile(_) => Recovery::Refuse,
            Self::Custody(error) => error.recovery(),
            Self::Driver(error) => error.recovery(),
            Self::Passkey(error) => error.recovery(),
            Self::Provider(error) => error.recovery(),
            Self::Session(error) => error.recovery(),
            Self::Account(error) => error.recovery(),
            Self::Local(error) => error.recovery(),
            Self::Agent(error) => error.recovery(),
            Self::Grant(error) => error.recovery(),
            Self::Approval(error) => error.recovery(),
            Self::Retire(error) => error.recovery(),
            Self::Event(error) => error.recovery(),
            Self::Receipt(error) => error.recovery(),
            Self::Authorization(error) => error.recovery(),
            Self::Bridge(error) => error.recovery(),
            Self::Signature(error) => error.recovery(),
            Self::Native(error) => error.recovery(),
            Self::Transition(error) => error.recovery(),
            Self::Outcome(recovery) | Self::Lost(recovery, _) => *recovery,
        }
    }

    fn cause(&self) -> Option<Cause> {
        match self {
            Self::Passkey(error) => error.cause(),
            Self::Provider(error) => error.cause(),
            Self::Account(error) => error.cause(),
            Self::Grant(error) => error.cause(),
            Self::Approval(error) => error.cause(),
            Self::Waiting(_) => Some(Cause::ApprovalRequired),
            Self::Authorization(error) => error.cause(),
            Self::Transition(error) => error.cause(),
            _ => None,
        }
    }

    fn waiting(&self) -> Option<&Waiting> {
        match self {
            Self::Waiting(waiting) => Some(waiting),
            _ => None,
        }
    }

    fn reason(&self) -> Option<&str> {
        match self {
            Self::Approval(error) => error.reason(),
            _ => None,
        }
    }
}

impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overload => f.write_str("the host or the replay share has no room for the request now"),
            Self::Early(wait) => write!(f, "sign-in options wait {} ms for the replay floor", wait.as_millis()),
            Self::Clock => f.write_str("a reading of the clock has no bound"),
            Self::Random => f.write_str("the operating system gives no entropy: use `Builder::random`"),
            Self::Fork => f.write_str("this process is a copy that a fork made"),
            Self::Secret => f.write_str(
                "the store has the check value of another site secret: use the custody of the site, or \
                 `Builder::replace_lost_keys` for a lost secret",
            ),
            Self::Issuer => f.write_str(
                "the custody of the issuer does not hold the key of the issuer record: use the custody of the issuer, or \
                 `Builder::replace_lost_keys` for a lost key",
            ),
            Self::Rotation(time) => write!(
                f,
                "the issuer record has no place for a rotation before {}",
                time.as_secs()
            ),
            Self::Closed => f.write_str("sign-up is closed"),
            Self::NoPolicy => f.write_str("the auth has no authorization policy"),
            Self::NoIssuer => f.write_str("the auth has no issuer key"),
            Self::NoBridge => f.write_str("the auth has no bearer bridge for the audience of the site"),
            Self::Workload => f.write_str("the auth trusts no platform or workload authority of the workload"),
            Self::Trust(error) => write!(f, "no fresh snapshot of the workload authority serves: {error}"),
            Self::SignedOut => f.write_str("the session serves no request"),
            Self::Custody(error) => write!(f, "the custody refused an operation on a site key: {error}"),
            Self::Export(error) => write!(f, "the move refused: {error}"),
            Self::Profile(error) => write!(f, "the store declares a binding that the core refuses: {error}"),
            Self::Driver(error) => error.fmt(f),
            Self::Passkey(error) => error.fmt(f),
            Self::Provider(error) => error.fmt(f),
            Self::Session(error) => error.fmt(f),
            Self::Account(error) => error.fmt(f),
            Self::Local(error) => error.fmt(f),
            Self::Agent(error) => error.fmt(f),
            Self::Grant(error) => error.fmt(f),
            Self::Approval(error) => error.fmt(f),
            Self::Waiting(waiting) => write!(f, "the operation waits for its approval at {}", waiting.page),
            Self::Retire(error) => error.fmt(f),
            Self::Event(error) => error.fmt(f),
            Self::Receipt(error) => error.fmt(f),
            Self::Authorization(refusal) => write!(f, "the authorization policy refused: {refusal}"),
            Self::Bridge(error) => error.fmt(f),
            Self::Signature(error) => error.fmt(f),
            Self::Native(error) => error.fmt(f),
            Self::Credential(error) => write!(f, "the issuer key gives no verifier: {error}"),
            Self::Transition(error) => error.fmt(f),
            Self::Outcome(recovery) => write!(f, "the commit did not accept the proposal: {recovery:?}"),
            Self::Lost(_, error) => write!(f, "the store failed during the commit: {error}"),
            Self::Store(error) => write!(f, "the store failed: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for Error<E> {}

impl<R, E> From<store::Failure<R, E>> for Error<E>
where
    Error<E>: From<R>,
{
    fn from(failure: store::Failure<R, E>) -> Self {
        match failure {
            store::Failure::Refused(error) => error.into(),
            store::Failure::Store(error) => Self::Store(error),
        }
    }
}
