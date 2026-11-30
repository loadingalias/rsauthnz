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
//!   [`Error::Overload`]. A sign-in also takes a place of its passkey, at most [`Admission::share_max`]. A store with
//!   one writer has a pool of one.
//! - **Entropy.** `Auth` takes one root generator ([`Builder::random`], by default [`random::system`](crate::random::system)). It derives the
//!   generator of each driver and of each request from it with [`ChaCha20Rng::child`], so one seed replays the whole
//!   stack. In a copy of the process that a fork made, each draw refuses with [`Error::Fork`], so a child never repeats
//!   a value of its parent.
//! - **Time.** `Auth` reads the clock of the host at each operation. The build reads it once and refuses a clock with
//!   no bound ([`Error::Clock`]).
//! - **Site secret.** The custody keeps one secret of 32 bytes with the ID [`SITE_SECRET`], and makes it at the first
//!   build ([`Custody::secret`]). HKDF-SHA256 derives the key of the challenges, the key of the recovery codes, and a
//!   check value from it, each with its own context. The application never holds the secret. The store keeps the
//!   check value ([`Kind::Site`]), so a server with another secret refuses at build ([`Error::Secret`]), and each
//!   server with the same secret finishes the challenges of the others.
//! - **Sessions.** The default policy is the AAL2 time of NIST SP 800-63B-4 ([`Policy::AAL2`]).
//! - **Expiry.** At most once in each [`EXPIRY_INTERVAL`], the next request that takes a driver first runs one expiry
//!   pass, which removes at most [`EXPIRY_BATCH`] ended records of each kind.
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

mod cli;
mod manage;
mod pool;

use alloc::boxed::Box;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

use rscrypto::{ChaCha20Rng, HkdfSha256};

use cli::{Cli, Issuer};
use manage::Invitations;
pub use manage::{INVITATION_LIFETIME, invite_action, invite_resource};
pub use pool::{Admission, Budget};
use pool::{Driven, Pool, Share};

use crate::account::{self, Account, FRESH_MAX, Fresh, Name};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::custody::{self, Custody, KeyId};
use crate::id::{Authority, AuthorityVersion, Id, Principal};
use crate::limits::Limits;
use crate::passkey::{self, Assertion, Decision, RelyingParty, User};
use crate::session::{self, Access, Check, Identifier, Issued, Opened, Page, Policy, Revoker, Sessions};
use crate::store::driver::{self, Driver, Plan, Status};
use crate::store::{self, Journal, Kind, Profile, Store};
use crate::time::Reading;
use crate::transition::{self, Audit, Change, Dependency, OperationId, Outcome, Proposal, Receipt, Recover, Recovery};

/// The ID of the site secret in the custody of an [`Auth`].
pub const SITE_SECRET: KeyId = KeyId::from_bytes(*b"rsauthnz.site.1\0");

/// The time between two expiry passes.
pub const EXPIRY_INTERVAL: Duration = Duration::from_secs(1);

/// The most ended records of each kind that one expiry pass removes.
pub const EXPIRY_BATCH: NonZeroUsize = NonZeroUsize::new(256).expect("256 is not zero");

/// The default admission: 64 waiting requests, 8 for one passkey, and no commit budget.
pub const ADMISSION: Admission = Admission {
    waiting_max: 64,
    share_max: 8,
    budget: None,
};

/// The name of the form of the site record and the salt of the keys of the secret.
const FORM: &str = "rsauthnz.site.1";

/// The most attempts of the write of the check value at a build. A conflict shows that a peer wrote it first.
const SITE_ATTEMPTS: u32 = 2;

/// The time between two raises of the clock record of a binding with a clock record, by one driver.
const RAISE_INTERVAL: Duration = Duration::from_secs(1);

/// Who can sign up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SignUp {
    /// Each visitor can make an account with a free name. The admission limits of the host bound a flood. The default.
    #[default]
    Open,
    /// Only an invitation makes an account ([`RelyingParty::invite`]).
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
    invitations: Option<Invitations>,
    cli: Option<Cli>,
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
    policy: Policy,
    sign_up: SignUp,
    invitations: Option<Invitations>,
    cli: Option<Issuer>,
    drivers: NonZeroUsize,
    admission: Admission,
    limits: Limits,
    random: Option<ChaCha20Rng>,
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

    /// The times of the sessions. The default is [`Policy::AAL2`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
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

    /// The policy of invitations of the application. An invitation asks it to permit [`invite_action`] on
    /// [`invite_resource`] at its issue and at its activation. The store must hold the record of its version
    /// ([`store::policy_key`]). With no policy, [`Auth::invite`] and [`Auth::activate`] refuse with
    /// [`Error::Invitations`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn invitations(mut self, policy: impl crate::authz::Policy + Send + Sync + 'static) -> Self {
        self.invitations = Some(Invitations(Arc::new(policy)));
        self
    }

    /// The CLI approval, with the issuer key `issuer` in `custody`: a person approves a CLI with a passkey session, and
    /// the key signs the credential of the CLI. The custody can be the one of the site secret, shared through an `Arc`,
    /// or another one, such as a custody of the OS vault. The build opens the CLI authority `rsauthnz:cli`. With no
    /// issuer, each CLI operation refuses with [`Error::Cli`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn cli(mut self, custody: impl Custody + Send + Sync + 'static, issuer: custody::Handle) -> Self {
        self.cli = Some(Issuer {
            custody: Box::new(custody),
            handle: issuer,
        });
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

    /// Builds the `Auth` of the site on `store`, with the site secret of `custody` and the time of `clock`. It reads the
    /// clock once, opens or makes the secret, starts each driver, and writes the check value of the secret when the
    /// store has none.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One secret operation of the custody, one start of each
    /// driver, and at most one commit.
    ///
    /// # Errors
    ///
    /// - [`Error::Clock`] if a reading of `clock` has no bound.
    /// - [`Error::Random`] with no root generator on a target with no source of the operating system.
    /// - [`Error::Custody`] if the custody refuses the secret, and [`Error::Secret`] if the store holds the check value
    ///   of another secret.
    /// - [`Error::Passkey`] and [`Error::Session`] for a value of the builder that they refuse, such as an origin that
    ///   is not the relying party ID or a subdomain of it.
    /// - [`Error::Profile`] if the store declares a binding that the core refuses, and [`Error::Driver`] if a driver
    ///   does not start. [`Error::Store`] if a read fails.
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
        let secret = custody.secret(SITE_SECRET, &mut setup).map_err(Error::Custody)?;
        let (rp, check) = cleared(|| {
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
                key(b"challenge"),
                self.limits,
            );
            rp.map(|rp| (rp.with_recovery(key(b"recovery")), key(b"check")))
        })?;
        drop(secret);
        let sessions = Sessions::new(authority.clone(), site_id(), self.policy, self.limits)?;
        let profile = Profile::new(store.declaration()).map_err(Error::Profile)?;
        let mut free = Vec::with_capacity(self.drivers.get());
        for index in 0..self.drivers.get() {
            let mut random = root.child(b"driver\0\0", index as u64);
            let driver = Driver::new(profile.clone(), self.limits, &mut random).map_err(Error::Driver)?;
            let mut driven = Driven {
                store: store.clone(),
                driver,
                random,
                raised: None,
            };
            start(&mut driven, now).await?;
            free.push(driven);
        }
        let first = free.first_mut().expect("the pool has at least one driver");
        site(first, &form, &check, &authority, self.limits, now).await?;
        let not_before = rp.sign_in_not_before(&mut store.clone()).await?;
        let cli = match self.cli {
            Some(issuer) => {
                let (mut handle, grant) = (store.clone(), cli::grant());
                let open = crate::local::Authority::open(
                    &mut handle,
                    &grant,
                    cli::authority(),
                    issuer.handle.clone(),
                    self.limits,
                );
                Some(Cli {
                    authority: open.await?,
                    issuer,
                })
            }
            None => None,
        };
        Ok(Auth {
            inner: Arc::new(Inner {
                rp,
                sessions,
                sign_up: self.sign_up,
                invitations: self.invitations,
                cli,
                limits: self.limits,
                store,
                clock: Box::new(clock),
                root,
                draws: AtomicU64::new(0),
                not_before: AtomicU64::new(nanos(not_before)),
                expiry_next: AtomicU64::new(0),
                pool: Pool::new(free, self.admission),
            }),
        })
    }
}

/// The root generator from the source of the operating system, or `None` on a target with no such source.
fn system() -> Option<ChaCha20Rng> {
    cfg_select! {
        all(target_family = "wasm", target_os = "unknown") => None,
        _ => Some(crate::random::system()),
    }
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
    driven.driver.run(&mut driven.store).await.map_err(Error::Driver)?;
    match driven.driver.status() {
        Status::Serving => Ok(()),
        Status::Refused(error) => Err(Error::Driver(error)),
        Status::Down | Status::Starting => Err(Error::Driver(driver::Error::Down)),
    }
}

/// Checks the check value `check` of the site of `form` in the store, and writes it when the store has none.
async fn site<S: Store + Journal>(
    driven: &mut Driven<S>,
    form: &[u8],
    check: &[u8; 32],
    authority: &Id<Authority>,
    limits: Limits,
    now: Reading,
) -> Result<(), Error<<S as Store>::Error>> {
    let key = Kind::Site
        .key(&crate::crypto::sha256(form))
        .expect("a key of 33 bytes is valid");
    for _ in 0..SITE_ATTEMPTS {
        if let Some(record) = Store::read(&mut driven.store, &key).await.map_err(Error::Store)? {
            return (record.data.as_ref() == check.as_slice()).ok_or(Error::Secret);
        }
        let audit = Audit {
            actor: Principal::Workload(site_id()),
            action: Id::new("rsauthnz", "site.secret").expect("a valid identifier"),
            time: now,
        };
        let operation = OperationId::random(&mut driven.random);
        let mut proposal = Proposal::new(operation, audit, &Value::Bytes(key.as_bytes()), limits)?;
        proposal.read(Dependency::Absent(key.clone()))?;
        let version = driven.driver.allocate().map_err(Error::Driver)?;
        let version = AuthorityVersion::new(authority.clone(), &version.to_be_bytes()).expect("a valid coordinate");
        proposal.change(Change::Write {
            key: key.clone(),
            version,
            end: None,
            data: Box::from(check.as_slice()),
        })?;
        let outcome = driven
            .driver
            .commit(&mut driven.store, proposal, Plan::default(), now)
            .await
            .map_err(Error::Driver)?;
        match outcome {
            Outcome::Accepted(_) => return Ok(()),
            Outcome::Conflict => {}
            outcome => return Err(Error::Outcome(outcome.recovery().unwrap_or(Recovery::Restart))),
        }
    }
    Err(Error::Outcome(Recovery::Restart))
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
            policy: Policy::AAL2,
            sign_up: SignUp::Open,
            invitations: None,
            cli: None,
            drivers: NonZeroUsize::MIN,
            admission: ADMISSION,
            limits: Limits::default(),
            random: None,
        }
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
        let (driven, share) = self.inner.pool.acquire(share).await.map_err(|_| Error::Overload)?;
        let mut slot = Slot {
            auth: self,
            driven: Some(driven),
            _share: share,
        };
        slot.prepare(now).await?;
        Ok(slot)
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
    /// [`Error::Overload`] also when the passkey of `assertion` holds [`Admission::share_max`] places.
    /// [`Error::Passkey`] for each refusal of the assertion, and [`Error::Outcome`] with [`Recovery::Lookup`] when the
    /// outcome stays unknown: no session. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn sign_in(
        &self,
        assertion: Assertion,
        replaces: Option<&Access>,
    ) -> Result<Opened, Error<<S as Store>::Error>> {
        let now = self.now();
        let share: Box<[u8]> = assertion.id().into();
        let mut slot = self.take(Some(&share), now).await?;
        let (store, driver, random) = slot.parts();
        let records = self.inner.rp.sign_in_read(store, assertion, now).await?;
        let (proposal, plan, opening) = records.verify()?.open(&self.inner.sessions, replaces, random, driver)?;
        let receipt = slot.commit(proposal, plan, now).await?;
        opening
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Lookup))
    }

    /// The session of `identifier` and its account. A replaced identifier after its grace time ends its family in one
    /// commit, and then signs out.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The paired read of [`Sessions::check`] and one keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::SignedOut`] for an unknown, ended, or reused session, or an account that is not in the directory. Clear
    /// the cookie. [`Error::Session`] and [`Error::Store`] for each other failure of the check.
    pub async fn session(&self, identifier: &Identifier) -> Result<(Access, Account), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut store = self.store();
        let access = match self.inner.sessions.check(&mut store, identifier, now).await {
            Ok(Check::Active(access)) => access,
            Ok(Check::Reused(proposal, plan)) => {
                let mut slot = self.take(None, now).await?;
                slot.commit(proposal, plan, now).await?;
                return Err(Error::SignedOut);
            }
            Err(session::Failure::Refused(session::Error::Unknown | session::Error::Ended)) => {
                return Err(Error::SignedOut);
            }
            Err(failure) => return Err(failure.into()),
        };
        let account = self.inner.rp.account(&mut store, access.session().account()).await?;
        Ok((access, account.ok_or(Error::SignedOut)?))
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

    /// The first page of the sessions of the account of `access`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`Sessions::list`].
    ///
    /// # Errors
    ///
    /// The errors of [`Sessions::list`].
    pub async fn list(&self, access: &Access) -> Result<Page, Error<<S as Store>::Error>> {
        Ok(self
            .inner
            .sessions
            .list(&mut self.store(), access, None, self.now())
            .await?)
    }

    /// The end of the session with the key `key` of the account of `access`: the session of `access` with no other
    /// check, and another session with a fresh user verification ([`FRESH_MAX`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of [`Sessions::list`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Session`] with [`session::Error::Unknown`] if the first page has no session with the key.
    /// [`Error::Account`] if the end of another session has no fresh user verification. The errors of
    /// [`Auth::sign_out`].
    pub async fn revoke(&self, access: &Access, key: &[u8]) -> Result<(), Error<<S as Store>::Error>> {
        let page = self.list(access).await?;
        let session = page
            .sessions
            .iter()
            .find(|session| session.key().as_bytes() == key)
            .ok_or(Error::Session(session::Error::Unknown))?;
        if session.key() == access.session().key() {
            return self.end(session, Revoker::Own(access)).await;
        }
        let fresh = Fresh::check(access, FRESH_MAX, self.now())?;
        self.end(session, Revoker::Fresh(&fresh)).await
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
        let (_, driver, random) = slot.parts();
        let (proposal, plan, renewal) = self.inner.sessions.renew(access, now, random, driver)?;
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
    _share: Option<Share<'a, S>>,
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

    /// The work of the driver before a request: a start after a crash stopped it, a raise of the clock record, and an
    /// expiry pass, each when it is due.
    async fn prepare(&mut self, now: Reading) -> Result<(), Error<<S as Store>::Error>> {
        let auth = self.auth;
        let inner = &auth.inner;
        let driven = self.driven();
        driven.random.origin().is_current().ok_or(Error::Fork)?;
        // A request that stopped while the store worked on an effect of this driver lost its output. The run gives it
        // as a crash, so the start below settles the cut work before this request.
        driven.driver.run(&mut driven.store).await.map_err(Error::Driver)?;
        if driven.driver.status() != Status::Serving {
            start(driven, now).await?;
            auth.refresh().await?;
        }
        let estimate = now.estimate();
        if driven
            .raised
            .is_none_or(|raised| estimate >= raised.saturating_add(RAISE_INTERVAL))
        {
            driven.raised = Some(estimate);
            driven.driver.raise_clock(now);
            driven.driver.run(&mut driven.store).await.map_err(Error::Driver)?;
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
            let _pass = store::expire(&mut driven.store, now, EXPIRY_BATCH, instance).await;
        }
        Ok(())
    }

    /// Commits `proposal` with `plan` at `now` through the driver of the slot ([`Driver::commit`]), and gives its receipt.
    /// A commit over the budget of [`Admission::budget`] refuses before the store does work for it.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The commit, and after a lost reply a start and a recovery.
    ///
    /// # Errors
    ///
    /// [`Error::Overload`] over the budget. [`Error::Driver`] if the driver refuses the proposal or stops.
    /// [`Error::Outcome`] with the recovery of a conflict, a refusal, or an outcome that stays unknown.
    pub async fn commit(
        &mut self,
        proposal: Proposal,
        plan: Plan,
        now: Reading,
    ) -> Result<Receipt, Error<<S as Store>::Error>> {
        let auth = self.auth;
        auth.inner.pool.charge(now.estimate()).map_err(|_| Error::Overload)?;
        let driven = self.driven();
        let instance = driven.driver.instance().ok();
        let outcome = driven
            .driver
            .commit(&mut driven.store, proposal, plan, now)
            .await
            .map_err(Error::Driver)?;
        if driven.driver.instance().ok() != instance {
            auth.refresh().await?;
        }
        match outcome {
            Outcome::Accepted(receipt) => Ok(receipt),
            outcome => Err(Error::Outcome(outcome.recovery().unwrap_or(Recovery::Restart))),
        }
    }
}

/// The cause of a refusal of an [`Auth`]. No error holds a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error<E> {
    /// No driver is free, and the queue, the share of the passkey, or the commit budget has no place. Nothing
    /// committed: send the request again later.
    Overload,
    /// The clock can be before the earliest time of a sign-in challenge that the store accepts, after a start of a new
    /// store instance. Ask for the options again after this time.
    Early(Duration),
    /// A reading of the clock at the build has no bound.
    Clock,
    /// The build has no root generator on a target with no source of the operating system: give one with
    /// [`Builder::random`].
    Random,
    /// This process is a copy that a fork made, so a draw could repeat a value of its parent. Build a new `Auth` in the
    /// child.
    Fork,
    /// The store holds the check value of another site secret: another custody, or a new secret. Use the custody of the
    /// site.
    Secret,
    /// Sign-up is closed: an invitation makes each account.
    Closed,
    /// The `Auth` has no policy of invitations ([`Builder::invitations`]), so it makes and activates no invitation.
    Invitations,
    /// The `Auth` has no CLI approval ([`Builder::cli`]).
    Cli,
    /// The session serves no request: it is unknown, ended, or reused, or its account is not in the directory. Clear
    /// its cookie.
    SignedOut,
    /// The custody refused the site secret.
    Custody(custody::Error),
    /// The store declares a binding that the core refuses.
    Profile(store::Error),
    /// The driver refused, or it does not serve.
    Driver(driver::Error),
    /// A passkey ceremony refused.
    Passkey(passkey::Error),
    /// A session operation refused.
    Session(session::Error),
    /// An account check refused, such as a fresh user verification.
    Account(account::Error),
    /// An operation of the CLI authority refused.
    Local(crate::local::Error),
    /// The proposal refused.
    Transition(transition::Error),
    /// The commit did not accept the proposal: the recovery of its conflict, its refusal, or its unknown outcome.
    Outcome(Recovery),
    /// A read of the store failed. Nothing committed.
    Store(E),
}

impl<E> Recover for Error<E> {
    /// [`Recovery::Restart`] for an overload, an early sign-in, and a failed read, the recovery of the cause of each
    /// refusal of an operation, and [`Recovery::Refuse`] for a value of the host.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Overload | Self::Early(_) | Self::Store(_) => Recovery::Restart,
            Self::Clock
            | Self::Random
            | Self::Fork
            | Self::Secret
            | Self::Closed
            | Self::Invitations
            | Self::Cli
            | Self::SignedOut
            | Self::Custody(_)
            | Self::Profile(_) => Recovery::Refuse,
            Self::Driver(error) => error.recovery(),
            Self::Passkey(error) => error.recovery(),
            Self::Session(error) => error.recovery(),
            Self::Account(error) => error.recovery(),
            Self::Local(error) => error.recovery(),
            Self::Transition(error) => error.recovery(),
            Self::Outcome(recovery) => *recovery,
        }
    }
}

impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overload => f.write_str("no commit driver is free and the queue is full"),
            Self::Early(wait) => write!(f, "sign-in options wait {} ms for the replay floor", wait.as_millis()),
            Self::Clock => f.write_str("a reading of the clock has no bound"),
            Self::Random => f.write_str("this target has no random source of the operating system"),
            Self::Fork => f.write_str("this process is a copy that a fork made"),
            Self::Secret => f.write_str("the store holds the check value of another site secret"),
            Self::Closed => f.write_str("sign-up is closed"),
            Self::Invitations => f.write_str("the auth has no policy of invitations"),
            Self::Cli => f.write_str("the auth has no CLI approval"),
            Self::SignedOut => f.write_str("the session serves no request"),
            Self::Custody(error) => write!(f, "the custody refused the site secret: {error}"),
            Self::Profile(error) => write!(f, "the store declares a binding that the core refuses: {error}"),
            Self::Driver(error) => error.fmt(f),
            Self::Passkey(error) => error.fmt(f),
            Self::Session(error) => error.fmt(f),
            Self::Account(error) => error.fmt(f),
            Self::Local(error) => error.fmt(f),
            Self::Transition(error) => error.fmt(f),
            Self::Outcome(recovery) => write!(f, "the commit did not accept the proposal: {recovery:?}"),
            Self::Store(error) => write!(f, "a read of the store failed: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for Error<E> {}

impl<E> From<passkey::Error> for Error<E> {
    fn from(error: passkey::Error) -> Self {
        Self::Passkey(error)
    }
}

impl<E> From<session::Error> for Error<E> {
    fn from(error: session::Error) -> Self {
        Self::Session(error)
    }
}

impl<E> From<account::Error> for Error<E> {
    fn from(error: account::Error) -> Self {
        Self::Account(error)
    }
}

impl<E> From<crate::local::Error> for Error<E> {
    fn from(error: crate::local::Error) -> Self {
        Self::Local(error)
    }
}

impl<E> From<transition::Error> for Error<E> {
    fn from(error: transition::Error) -> Self {
        Self::Transition(error)
    }
}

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
