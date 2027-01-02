//! Passkeys ([WebAuthn Level 3]): registration and sign-in.
//!
//! A [`RelyingParty`] holds the relying party ID, the origin of the site, the authority that owns the records, and two
//! secret keys ([`Keys`]). A registration has two commits:
//!
//! 1. [`RelyingParty::start`] proposes the pending registration of an account: a record of the account and its user
//!    handle, whose key is a digest of the relying party and a new challenge of 32 bytes. The proposal reads each
//!    record of the decision of the application that the account can register. The record ends after
//!    [`REGISTRATION_LIFETIME`]. The options list each passkey of the account in `excludeCredentials`. Only the
//!    accepted commit releases them, as the artifact of the receipt. Give them to
//!    `PublicKeyCredential.parseCreationOptionsFromJSON()` in the browser.
//! 2. The browser gives the response of `navigator.credentials.create()` as `credential.toJSON()`. [`Response::parse`]
//!    reads it. [`RelyingParty::finish`] reads its pending record, checks the response against it, and gives a
//!    [`Registration`]: the account and the credential. The application decides again, with the current state, and
//!    [`Registration::propose`] gives one commit with the reads of that decision: it consumes the pending record and
//!    writes the credential record. Its plan names the passkey as a sign-in method of the account, so a restore
//!    completes a registration that a crash left in doubt.
//!
//! Each record key names the authority and the relying party ID, so a relying party finds no record of another
//! relying party of the same store. The key of a credential record starts with a digest of the user handle, so one
//! range read gives each passkey of an account.
//!
//! A sign-in has one commit. [`RelyingParty::sign_in_options`] gives the options with a challenge that holds the
//! earliest time of its reading under an HMAC-SHA256 tag, and it writes nothing. [`Assertion::parse`] reads the
//! response of `navigator.credentials.get()`. [`RelyingParty::sign_in_read`] reads its records from the store, and
//! [`SignInRecords::verify`] checks it with no store and no driver. [`SignIn::open`] then proposes the commit: the
//! replay record of the challenge, the counter of the credential when it advances, the new session, and the audit. Only
//! the accepted commit releases the [`Evidence`] and the session
//! ([`Opening::release`](crate::session::Opening::release)).
//!
//! The options offer ML-DSA-65 (-49), EdDSA (-8), ES256 (-7), and RS256 (-257), in this order, and the check also
//! takes Ed25519 (-19) and ESP256 (-9). They require a discoverable credential and user verification, and they ask for
//! no attestation. The check takes each attestation format and reads no attestation statement, so the credential is
//! one with no attestation: no attestation proves the model of an authenticator, and this crate trusts none
//! ([WebAuthn Level 3, section 7.1]). It checks `clientDataJSON` (the type, the challenge, the origin, and no
//! cross-origin frame), the relying party ID hash, the flags, and the credential public key. Thus the backup flags are
//! what the authenticator reports: they prove no binding of the key ([`Backup`]).
//!
//! The pending record never holds the challenge, and its key is a digest of it. The response is not signed, so the
//! challenge is the only proof that the response comes from the ceremony of the account.
//!
//! The example runs a start on the memory binding of `rsauthnz-conformance`. The decision of the application is an
//! open sign-up. The finish of a real response needs a browser and an authenticator, so the example sends a body that
//! is not a response, which refuses before a read.
//!
//! ```
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use core::time::Duration;
//!
//! use rsauthnz::account::Name;
//! use rsauthnz::id::{Human, Id};
//! use rsauthnz::limits::Limits;
//! use rsauthnz::passkey::{Decision, Error, Keys, RelyingParty, Response, User, UserHandle};
//! use rsauthnz::store::driver::{Answer, Driver, Plan};
//! use rsauthnz::store::{Profile, Store};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz::transition::{Dependency, Key, Outcome, Proposal};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//!
//! type Failure = Box<dyn core::error::Error>;
//!
//! /// The output of a future of the memory binding, which is ready at its first poll.
//! fn ready<T>(future: impl Future<Output = T>) -> T {
//!     let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
//!         unreachable!("the memory binding does no I/O");
//!     };
//!     output
//! }
//!
//! /// Gives each effect of the driver to the binding, until the driver has none.
//! fn run(memory: &mut Memory, driver: &mut Driver) -> Result<(), Failure> {
//!     ready(driver.run(memory))?;
//!     Ok(())
//! }
//!
//! /// The outcome of the commit of `proposal` with `plan`.
//! fn commit(memory: &mut Memory, driver: &mut Driver, proposal: Proposal, plan: Plan) -> Result<Outcome, Failure> {
//!     let ticket = driver.submit(proposal, plan)?;
//!     run(memory, driver)?;
//!     match driver.take(ticket) {
//!         Some(Answer::Outcome(outcome)) => Ok(outcome),
//!         answer => Err(format!("the commit gave {answer:?}").into()),
//!     }
//! }
//!
//! /// The reads of the decision of the application that `account` can register its first passkey: an open sign-up. The
//! /// sign-up is open while no record has the key `sign-up/closed`, so the decision reads that absence.
//! fn can_register(_account: &Id<Human>) -> Result<[Dependency; 1], Failure> {
//!     Ok([Dependency::Absent(Key::new(b"sign-up/closed")?)])
//! }
//!
//! /// The outcome of the finish of `body`: the JSON that the browser sent.
//! fn finish(rp: &RelyingParty, memory: &mut Memory, driver: &mut Driver, body: &[u8], now: Reading) -> Result<Outcome, Failure> {
//!     let response = Response::parse(body)?;
//!     let registration = ready(rp.finish(memory, &response, now, driver))?;
//!     // Decide again with the current state: the decision of the start can have changed.
//!     let decision = can_register(registration.account())?;
//!     let (proposal, plan) = registration.propose(Decision::SignUp(&decision))?;
//!     commit(memory, driver, proposal, plan)
//! }
//!
//! let now = Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let mut memory = Memory::new(Schedule::None);
//! let mut random = rsauthnz::random::system();
//! let mut driver = Driver::new(Profile::new(memory.declaration())?, Limits::default(), &mut random)?;
//! driver.start(now);
//! run(&mut memory, &mut driver)?;
//! // Seed the generator from the entropy of the host. Both keys are secrets of the host too.
//! let keys = Keys { challenges: [3; 32], names: [4; 32] };
//! let rp = RelyingParty::new(Id::new("acme", "auth")?, "app.example", "https://app.example", "Acme", keys, Limits::default())?;
//!
//! // 1. A new account draws its user handle, and keeps it for each later passkey.
//! let account = Id::new("acme", "alice")?;
//! let user = User {
//!     account: &account,
//!     handle: UserHandle::random(&mut random),
//!     name: &Name::new("alice@app.example")?,
//!     display_name: "Alice",
//! };
//! let decision = can_register(&account)?;
//! let (proposal, plan) = ready(rp.start(&mut memory, &user, Decision::SignUp(&decision), now, &mut random, &mut driver))?;
//! let Outcome::Accepted(receipt) = commit(&mut memory, &mut driver, proposal, plan)? else {
//!     return Err("the start did not commit".into());
//! };
//!
//! // 2. Only the accepted commit releases the options, for `PublicKeyCredential.parseCreationOptionsFromJSON()`.
//! let options = receipt.artifact().ok_or("no options")?;
//! assert!(options.starts_with(br#"{"rp":{"id":"app.example","name":"Acme"}"#));
//!
//! // 3. The browser sends `credential.toJSON()`. A body that is not a response refuses before a store read.
//! let error = finish(&rp, &mut memory, &mut driver, b"{}", now).unwrap_err();
//! assert_eq!(error.downcast_ref::<Error>(), Some(&Error::Malformed));
//!
//! // 4. A sign-in starts with options for `PublicKeyCredential.parseRequestOptionsFromJSON()`, and writes nothing.
//! let options = rp.sign_in_options(now, &mut random)?;
//! assert!(options.starts_with(br#"{"challenge":""#));
//! # Ok::<(), Failure>(())
//! ```
//!
//! [WebAuthn Level 3]: https://www.w3.org/TR/webauthn-3/
//! [WebAuthn Level 3, section 7.1]: https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::iter;
use core::num::NonZeroUsize;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscodec::json::{self, Profile::Rfc8259, Slot, Str};
use rscrypto::{ChaCha20Rng, SecretBytes};

use crate::account::{Fresh, Name, Recent, generation::Epoch};
use crate::authz;
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::client::Client;
use crate::cose::{self, Key, TrustedKey};
use crate::crypto::{self, Algorithm, Primitive};
use crate::evidence::{Backup, Evidence, Method};
use crate::id::{Authority, AuthorityVersion, Human, Id, Principal};
use crate::limits::{Limits, SignatureBudget};
use crate::retire::{self, Retired};
use crate::session::{self, Access, Opening, Sessions};
use crate::store::driver::{self, Driver, Plan, Stamp, record};
use crate::store::journal::Role;
use crate::store::{self, Kind, Record, Store};
use crate::text;
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Cause, Dependency, OperationId, Prepared, Proposal, Recover, Recovery};

pub use self::providers::{PROVIDERS, Provider};

mod providers;

/// The time from the start of a registration to the end of its pending record: 300 seconds, the timeout of the
/// options. WebAuthn Level 3 recommends 300 to 600 seconds when the ceremony requires user verification.
pub const REGISTRATION_LIFETIME: Duration = Duration::from_secs(300);

/// The time from the options of a sign-in to the end of its challenge: 300 seconds, the timeout of the options.
pub const SIGN_IN_LIFETIME: Duration = Duration::from_secs(300);

/// The bytes of a sign-in challenge: 32 random bytes, the time of its creation in nanoseconds since the Unix epoch,
/// and the HMAC-SHA256 tag of both under the key of the relying party.
const SIGN_IN_CHALLENGE_BYTES: usize = 72;

/// The bytes of an activation challenge ([`RelyingParty::bound_challenge`]): 32 random bytes, the time of its creation,
/// the digest in the key of its invitation, and the tag.
const ACTIVATION_CHALLENGE_BYTES: usize = 104;

/// The bytes of a recovery challenge ([`RelyingParty::bound_challenge`]): 32 random bytes, the time of its creation,
/// the digest in the key of the record of its recovery code, the stamp of the version of the record, and the tag.
const RECOVERY_CHALLENGE_BYTES: usize = 120;

/// The longest challenge of a ceremony, which bounds the challenge of a `clientDataJSON`. A longer one refuses.
const CHALLENGE_BYTES_MAX: usize = RECOVERY_CHALLENGE_BYTES;
const _: () = assert!(
    CHALLENGE_BYTES_MAX >= ACTIVATION_CHALLENGE_BYTES && CHALLENGE_BYTES_MAX >= SIGN_IN_CHALLENGE_BYTES,
    "the recovery challenge is the longest"
);

/// The most bytes of a credential ID. WebAuthn Level 3 asks a relying party to refuse a longer one.
pub const CREDENTIAL_ID_BYTES_MAX: usize = 1023;

/// The most bytes of the relying party name and of the name and the display name of a user.
pub const NAME_BYTES_MAX: usize = 256;

/// The most related origins of a relying party ([`RelyingParty::with_related`]). A browser takes the related origins of
/// at least five registrable domains, and WebAuthn Level 3 lets it ignore the others.
pub const RELATED_MAX: usize = 32;

/// The most passkeys of one account at one relying party. The options of a registration list each one, so a start at
/// this bound refuses. Concurrent registrations can pass it by their number, and the next start refuses then too.
pub const CREDENTIALS_MAX: usize = 32;

/// The records of one range read of the passkeys of an account.
pub(crate) const CREDENTIALS: NonZeroUsize = NonZeroUsize::new(CREDENTIALS_MAX).expect("the bound is not zero");

/// The transports that this crate knows, in the order of their bits.
const TRANSPORTS: [&str; 6] = ["usb", "nfc", "ble", "smart-card", "hybrid", "internal"];

/// The bit of the transport `internal`, which a passkey of the platform has.
const INTERNAL: u8 = 1 << 5;

/// The algorithms that the options offer, in the order of preference.
pub const ALGORITHMS: [Algorithm; 4] = [
    Algorithm::MlDsa65,
    Algorithm::Ed25519,
    Algorithm::Es256,
    Algorithm::Rs256,
];

/// The COSE identifiers of [`ALGORITHMS`] in the options: EdDSA (-8) for Ed25519, as WebAuthn Level 3 asks.
const OFFERED: [i64; 4] = [-49, -8, -7, -257];

/// The most bytes of the JSON text of a response.
const RESPONSE_BYTES_MAX: u32 = 64 * 1024;

/// The limits of a response. The strings are base64url; the attestation object is the longest.
const RESPONSE: json::Limits = json::Limits {
    input_bytes_max: RESPONSE_BYTES_MAX,
    depth_max: 4,
    string_bytes_max: 32 * 1024,
    members_max: 16,
    elements_max: 8,
    number_digits_max: 32,
};

/// The limits of a `clientDataJSON`. A browser can add members, so the check reads only its own.
const CLIENT_DATA: json::Limits = json::Limits {
    input_bytes_max: 8 * 1024,
    depth_max: 4,
    string_bytes_max: 4096,
    members_max: 16,
    elements_max: 16,
    number_digits_max: 32,
};

/// The slots of the reader: each open container, and each key of each open object.
const SLOTS: usize = 4 * (16 + 1);

/// The flags of the authenticator data.
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKUP_STATE: u8 = 0x10;
const ATTESTED: u8 = 0x40;
const EXTENSIONS: u8 = 0x80;

/// The record forms.
const PENDING_FORM: &str = "rsauthnz.passkey.registration.3";
const SIGN_IN_FORM: &str = "rsauthnz.passkey.sign-in.1";
/// The credential record form, and the domain of the key of its record ([`crate::account::generation`]).
pub(crate) const CREDENTIAL_FORM: &str = "rsauthnz.passkey.credential.3";
/// The seconds of one day: a sign-in writes the day of its last use only when the day changes.
const DAY_SECS: u64 = 24 * 60 * 60;

/// The audit actions.
const START: &str = "passkey.start";
const REGISTER: &str = "passkey.register";
const SIGN_IN: &str = "passkey.sign-in";
const SIGN_IN_CLONE: &str = "passkey.sign-in.possible-clone";

/// The secret keys of a [`RelyingParty`]: 32 random bytes each, the same on each node that serves the relying party.
pub struct Keys {
    /// The HMAC-SHA256 key of the sign-in, activation, and recovery challenges. A new key ends each open challenge.
    pub challenges: [u8; 32],
    /// The HMAC-SHA256 key of the account names and the provider identities in the keys of their records. A copy of the
    /// store with no key cannot test a guessed name. Never change it: another key finds no account by its name. Only the
    /// replacement of a lost site secret changes it, with each record
    /// ([`replace_lost_keys`](crate::auth::Builder::replace_lost_keys)).
    pub names: [u8; 32],
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys").finish_non_exhaustive()
    }
}

/// The relying party of a site.
#[derive(Debug)]
pub struct RelyingParty {
    pub(crate) authority: Id<Authority>,
    pub(crate) id: String,
    /// The SHA-256 digest of `id`, which the authenticator data of each response holds.
    id_hash: [u8; 32],
    origin: String,
    /// The other origins of the application that use the relying party ID ([`Self::with_related`]).
    related: Vec<String>,
    pub(crate) name: String,
    /// The key of the challenges ([`Keys::challenges`]).
    key: SecretBytes<32>,
    /// The key of the names ([`Keys::names`]).
    pub(crate) names: SecretBytes<32>,
    /// The key of the sealed records of a site ([`crate::auth`]).
    pub(crate) seal: Option<alloc::sync::Arc<crate::seal::SiteSeal>>,
    /// Only sites with provider API access read grants during full recovery.
    pub(crate) provider_api: bool,
    pub(crate) limits: Limits,
    /// The providers that name a passkey by its AAGUID ([`Self::with_providers`]).
    providers: &'static [Provider],
}

impl RelyingParty {
    /// The relying party `id` of the site at `origin`, whose records `authority` owns. `name` is the name that an
    /// authenticator shows. The host keeps `keys` secret. `limits` bound the CBOR of each response.
    ///
    /// `id` is a domain name in lowercase, such as `example.com`. `origin` is the origin in the form that a browser
    /// writes in `clientDataJSON`: `https://` and a host that is `id` or a subdomain of it, with a port only when it
    /// is not 443, or `http://localhost` with an optional port when `id` is `localhost`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::RelyingParty`] if `id` or `origin` is not in this form, and [`Error::Name`] if `name` is empty, longer
    /// than [`NAME_BYTES_MAX`], or fails the [text check](crate::text::check).
    pub fn new(
        authority: Id<Authority>,
        id: &str,
        origin: &str,
        name: &str,
        keys: Keys,
        limits: Limits,
    ) -> Result<Self, Error> {
        domain(id).ok_or(Error::RelyingParty)?;
        let host = origin_host(origin, id == "localhost").ok_or(Error::RelyingParty)?;
        let within = host == id
            || host
                .strip_suffix(id)
                .and_then(|sub| sub.strip_suffix('.'))
                .is_some_and(domain);
        within.ok_or(Error::RelyingParty)?;
        name_valid(name)?;
        Ok(Self {
            authority,
            id: id.into(),
            id_hash: crypto::sha256(id.as_bytes()),
            origin: origin.into(),
            related: Vec::new(),
            name: name.into(),
            key: SecretBytes::new(keys.challenges),
            names: SecretBytes::new(keys.names),
            seal: None,
            provider_api: false,
            limits,
            providers: PROVIDERS,
        })
    }

    /// The relying party that names the provider of a passkey from `providers` in place of [`PROVIDERS`], for example
    /// with a provider of the application. The account page shows each name, so each one passes the
    /// [text check](crate::text::check).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name that is empty, longer than [`NAME_BYTES_MAX`], or fails the text check.
    pub fn with_providers(mut self, providers: &'static [Provider]) -> Result<Self, Error> {
        providers.iter().try_for_each(|provider| name_valid(provider.name))?;
        self.providers = providers;
        Ok(self)
    }

    /// The name of the provider of a passkey whose registration gave `aaguid`, or `None` for an AAGUID of no provider
    /// of the table, such as the 16 zero bytes that some providers give. The account page then names the passkey by the
    /// client label and the creation time of its registration.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). A search of the table.
    #[must_use]
    pub fn provider(&self, aaguid: &[u8; 16]) -> Option<&'static str> {
        self.providers
            .iter()
            .find(|provider| provider.aaguid == *aaguid)
            .map(|provider| provider.name)
    }

    /// The relying party with the related origins `origins` ([WebAuthn Level 3, section 5.11]): other origins of the
    /// application that use the relying party ID, such as `https://app.example.de` for the ID `app.example`. A response
    /// from a related origin verifies as one from the origin of the site. Each one is `https://` and a domain name in
    /// lowercase, with a port only when it is not 443. The browser of a related origin accepts the relying party ID only
    /// when the document of related origins at `https://{id}/.well-known/webauthn` lists the origin, so serve it there
    /// from this list (`rsauthnz_http::related_origins`).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::RelyingParty`] for an origin that is not in this form, the origin of the site, an origin that is in
    /// `origins` twice, and more than [`RELATED_MAX`] origins.
    ///
    /// [WebAuthn Level 3, section 5.11]: https://www.w3.org/TR/webauthn-3/#sctn-related-origins
    pub fn with_related(mut self, origins: &[&str]) -> Result<Self, Error> {
        (origins.len() <= RELATED_MAX).ok_or(Error::RelyingParty)?;
        let mut related = Vec::with_capacity(origins.len());
        for (at, origin) in origins.iter().enumerate() {
            let fresh = *origin != self.origin && !origins[..at].contains(origin);
            (fresh && origin_host(origin, false).is_some()).ok_or(Error::RelyingParty)?;
            related.push(String::from(*origin));
        }
        self.related = related;
        Ok(self)
    }

    /// The related origins, in the order of [`Self::with_related`].
    #[must_use]
    pub fn related(&self) -> &[String] {
        &self.related
    }

    /// The relying party ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The origin of the site.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Proposes the start of the registration of a passkey for the account of `user`, with its user handle. The options
    /// hold the name and the display name of `user`. The pending record of a sign-up holds them too, so that its finish
    /// claims the name, also on another server. The proposal writes the pending record, and
    /// its commit releases the options as the artifact of the receipt. Submit it with the plan. Its operation identity
    /// is new: after a lost response, start again, because the receipt of a lookup has no artifact.
    ///
    /// The options list each passkey of the account in `excludeCredentials`, from one range read of `store`. An
    /// authenticator that holds one of them refuses to make another passkey for the account, so it cannot replace a
    /// passkey that the store counts as a sign-in method.
    ///
    /// `decision` is the decision of the application that the account can register: [`Decision::SignUp`] for a new account,
    /// [`Decision::First`] for an account with no passkey after a recent sign-in at a provider, and [`Decision::Add`] with a
    /// fresh user verification of the account. The proposal reads each read of the decision, so the start commits only while the
    /// decision holds. The finish does not keep it: decide again there ([`Registration::propose`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One account revision lookup and one range read of at most [`CREDENTIALS_MAX`] credential
    /// records.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] if the display name of `user` is empty or longer than [`NAME_BYTES_MAX`], or if the new display
    /// name of a [`Decision::SignUp`] fails the [text check](crate::text::check). An added passkey takes the stored display name, which only its
    /// length bounds. [`Error::Full`] if the
    /// account has [`CREDENTIALS_MAX`] passkeys, and [`Error::Record`] if one of them has no valid form. [`Error::Fresh`]
    /// for a [`Decision::SignUp`] or a [`Decision::First`] of an account with a passkey, or a decision whose sign-in is of
    /// another account. [`Error::Taken`] for a [`Decision::SignUp`] whose name another account holds: the finish claims it. [`Error::Time`] if the end of the record overflows. [`Error::Driver`] if the driver does not serve, and
    /// [`Error::Transition`] for the proposal, also for a `decision` that reads more records than the limits permit.
    /// [`Error::Dit`] if this build on this CPU cannot encode the challenge with data-independent timing.
    /// [`Failure::Store`] if the read fails.
    pub async fn start<S: Store>(
        &self,
        store: &mut S,
        user: &User<'_>,
        decision: Decision<'_>,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let (account, handle) = (user.account, &user.handle);
        let sign_up = matches!(decision, Decision::SignUp(_));
        // A sign-up gives a new display name. An added passkey takes the stored display name of the account.
        if sign_up {
            name_valid(user.display_name)?;
        } else {
            name_bounded(user.display_name)?;
        }
        let epoch = self.epoch(store, handle).await?;
        let records = store
            .range(&epoch.passkey_prefix(), None, CREDENTIALS)
            .await
            .map_err(Failure::Store)?;
        (records.len() < CREDENTIALS_MAX).ok_or(Error::Full)?;
        let retired = self.retired(store).await?;
        let mut excluded = Vec::with_capacity(records.len());
        for (_, record) in &records {
            let (_, _, credential) = credential_form(&record.data, self.limits)?;
            excluded.push(credential);
        }
        let mut challenge = [0; 32];
        random.fill_bytes(&mut challenge);
        let key = self.pending_key(&challenge);
        let end = now
            .estimate()
            .checked_add(REGISTRATION_LIFETIME)
            .ok_or(TimeError::Overflow)?;
        let request = Value::Array(vec![account.to_cbor(), Value::Bytes(&handle.0)]);
        let mut proposal = self.proposal(OperationId::random(random), account, START, &request, now)?;
        proposal.read(epoch.dependency())?;
        decision.apply(&mut proposal, account, &epoch, !records.is_empty())?;
        if sign_up && let Some(dead) = self.free(store, user.name).await? {
            driver.observe(&dead);
        }
        let version = self.version(driver.allocate()?);
        // A sign-up keeps the names until its finish claims the name, which can run on another server.
        let names = if sign_up {
            Value::Array(vec![Value::Text(user.name.as_str()), Value::Text(user.display_name)])
        } else {
            Value::Null
        };
        let form = cbor::form([
            Value::Text(PENDING_FORM),
            account.to_cbor(),
            Value::Bytes(&handle.0),
            epoch.form(),
            names,
        ]);
        proposal.write(key.clone(), None, version.clone(), Some(end), form)?;
        let options = self.options(user, &challenge, &excluded, &retired)?;
        proposal.prepare(Prepared::new(options, key, version))?;
        Ok((proposal, Plan::default()))
    }

    /// The options of `PublicKeyCredentialCreationOptionsJSON` for the challenge `challenge`, with the passkeys
    /// `excluded` of the account. The challenge is a bearer value during the ceremony, so it takes the secret class.
    ///
    /// # Errors
    ///
    /// [`Error::Dit`] if this build on this CPU cannot encode the challenge with data-independent timing.
    pub(crate) fn options(
        &self,
        user: &User<'_>,
        challenge: &[u8],
        excluded: &[Credential],
        retired: &Retired,
    ) -> Result<Vec<u8>, Error> {
        // Each name can grow six times by its escapes, and base64url makes each ID and the challenge less than twice as
        // long. Each passkey has less than 128 more bytes, and the rest is less than 1 KiB.
        let names = self.id.len() + self.name.len() + user.name.as_str().len() + user.display_name.len();
        let ids: usize = excluded.iter().map(|credential| 2 * credential.id.len() + 128).sum();
        let mut out = vec![0; 1024 + 6 * names + ids + 2 * challenge.len()];
        let len = rscodec::with_dit(|dit| {
            json::write(&mut out, |options| {
                options.object(|options| {
                    options.member("rp").object(|rp| {
                        rp.member("id").str(&self.id)?;
                        rp.member("name").str(&self.name)
                    })?;
                    options.member("user").object(|entity| {
                        entity.member("id").base64url(&user.handle.0)?;
                        entity.member("name").str(user.name.as_str())?;
                        entity.member("displayName").str(user.display_name)
                    })?;
                    options.member("challenge").base64url_secret(dit, challenge)?;
                    options.member("pubKeyCredParams").array(|params| {
                        // A retired algorithm is not offered, so a new passkey has an accepted one.
                        let offered = ALGORITHMS.iter().zip(OFFERED);
                        for (_, alg) in offered.filter(|(algorithm, _)| retired.accepts(**algorithm)) {
                            params.item().object(|param| {
                                param.member("type").str("public-key")?;
                                param.member("alg").i64(alg)
                            })?;
                        }
                        Ok(())
                    })?;
                    options.member("timeout").u64(1000 * REGISTRATION_LIFETIME.as_secs())?;
                    options.member("excludeCredentials").array(|list| {
                        for credential in excluded {
                            list.item().object(|descriptor| {
                                descriptor.member("type").str("public-key")?;
                                descriptor.member("id").base64url(&credential.id)?;
                                descriptor.member("transports").array(|transports| {
                                    for (at, name) in TRANSPORTS.iter().enumerate() {
                                        if credential.transports & (1 << at) != 0 {
                                            transports.item().str(name)?;
                                        }
                                    }
                                    Ok(())
                                })
                            })?;
                        }
                        Ok(())
                    })?;
                    options.member("attestation").str("none")?;
                    options.member("authenticatorSelection").object(|selection| {
                        selection.member("residentKey").str("required")?;
                        selection.member("requireResidentKey").bool(true)?;
                        selection.member("userVerification").str("required")
                    })?;
                    options
                        .member("extensions")
                        .object(|extensions| extensions.member("credProps").bool(true))
                })
            })
        })
        .map_err(|_| Error::Dit)?
        .expect("the options fit their buffer");
        out.truncate(len);
        Ok(out)
    }

    /// Checks the registration `response` of the ceremony whose challenge is `challenge`, and gives the credential.
    /// It checks no store: [`Self::finish`] calls it, and it gives the commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). A P-256 key checks its point, and an RSA key its modulus.
    ///
    /// # Errors
    ///
    /// - [`Error::Challenge`] if `clientDataJSON` has another challenge.
    /// - [`Error::Origin`] if it has another origin, and [`Error::CrossOrigin`] if the ceremony ran in a frame of
    ///   another origin.
    /// - [`Error::RelyingParty`] if the authenticator data has the hash of another relying party ID.
    /// - [`Error::UserPresence`] and [`Error::UserVerification`] if a flag is not set.
    /// - [`Error::Algorithm`] if the key has an algorithm outside the profile, and [`Error::Key`] if it is not a
    ///   valid key of its algorithm.
    /// - [`Error::CredentialId`] if the credential ID is longer than [`CREDENTIAL_ID_BYTES_MAX`] or differs between
    ///   the response and the authenticator data.
    /// - [`Error::NotDiscoverable`] if the `credProps` extension reports a credential that is not discoverable.
    /// - [`Error::Malformed`] for each other difference from the forms of WebAuthn Level 3.
    pub fn verify(&self, response: &Response, challenge: &[u8]) -> Result<Credential, Error> {
        (*response.client_data.challenge == *challenge).ok_or(Error::Challenge)?;
        response.client_data.check(self)?;
        let attestation = cbor::decode(&response.attestation, self.limits).map_err(|_| Error::Malformed)?;
        let Value::Map(entries) = &attestation else {
            return Err(Error::Malformed);
        };
        let member = |name: &str| {
            entries
                .iter()
                .find(|(key, _)| *key == Value::Text(name))
                .map(|(_, value)| value)
        };
        let (Some(Value::Text(_)), Some(Value::Map(_)), Some(Value::Bytes(data))) =
            (member("fmt"), member("attStmt"), member("authData"))
        else {
            return Err(Error::Malformed);
        };
        let (flags, backup, sign_count, rest) = Self::authenticator_data(&self.id_hash, data)?;
        (flags & USER_VERIFIED != 0).ok_or(Error::UserVerification)?;
        (flags & ATTESTED != 0).ok_or(Error::Malformed)?;
        let (aaguid, rest) = rest.split_first_chunk::<16>().ok_or(Error::Malformed)?;
        let (length, rest) = rest.split_first_chunk::<2>().ok_or(Error::Malformed)?;
        let (id, rest) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*length)))
            .ok_or(Error::Malformed)?;
        (id.len() <= CREDENTIAL_ID_BYTES_MAX && *id == *response.id).ok_or(Error::CredentialId)?;
        let (key, extensions) = cbor::decode_prefix(rest, self.limits).map_err(|_| Error::Malformed)?;
        Self::extensions(flags, extensions, self.limits)?;
        let key = Key::from_value(&key).map_err(|error| match error {
            cose::Error::Unsupported | cose::Error::KeyAlgorithm => Error::Algorithm,
            _ => Error::Key,
        })?;
        let algorithm = key.alg.ok_or(Error::Algorithm)?;
        ALGORITHMS.contains(&algorithm).ok_or(Error::Algorithm)?;
        TrustedKey::new(algorithm, &key).map_err(|_| Error::Key)?;
        // The record keeps only the checked public parameters, never another member of the key of the response.
        let public_key = cbor::encode(&key.public.to_cbor(), Limits::FORM)
            .expect("a COSE_Key has distinct labels and no simple value");
        (response.discoverable != Some(false)).ok_or(Error::NotDiscoverable)?;
        Ok(Credential {
            id: id.into(),
            algorithm,
            public_key: public_key.into_boxed_slice(),
            sign_count,
            backup,
            transports: response.transports,
            name: Box::default(),
            aaguid: *aaguid,
            client: response.client,
            created: Duration::ZERO,
            used: Duration::ZERO,
        })
    }

    /// The flags, the backup state, and the signature counter of the authenticator data `data`, and the bytes after the
    /// counter. It checks the hash `id_hash` of the relying party ID, the presence of the user, and a backup state only
    /// with backup eligibility.
    fn authenticator_data<'d>(id_hash: &[u8; 32], data: &'d [u8]) -> Result<(u8, Backup, u32, &'d [u8]), Error> {
        let (rp_id_hash, rest) = data.split_first_chunk::<32>().ok_or(Error::Malformed)?;
        (rp_id_hash == id_hash).ok_or(Error::RelyingParty)?;
        let (&[flags], rest) = rest.split_first_chunk::<1>().ok_or(Error::Malformed)?;
        (flags & USER_PRESENT != 0).ok_or(Error::UserPresence)?;
        let backup = backup(flags & BACKUP_ELIGIBLE != 0, flags & BACKUP_STATE != 0).ok_or(Error::Malformed)?;
        let (count, rest) = rest.split_first_chunk::<4>().ok_or(Error::Malformed)?;
        Ok((flags, backup, u32::from_be_bytes(*count), rest))
    }

    /// Checks the extension outputs `extensions` of the authenticator data with `flags`: none without the ED flag, and
    /// a CBOR map with it, within `limits`. The check reads no output, so an output that nobody asked for has no
    /// effect.
    fn extensions(flags: u8, extensions: &[u8], limits: Limits) -> Result<(), Error> {
        if flags & EXTENSIONS == 0 {
            extensions.is_empty().ok_or(Error::Malformed)
        } else {
            matches!(cbor::decode(extensions, limits), Ok(Value::Map(_))).ok_or(Error::Malformed)
        }
    }

    /// Checks the registration `response` against its pending record in `store`, and gives the [`Registration`]: the
    /// account of the ceremony, the credential, and the commit, which waits for the decision of the application
    /// ([`Registration::propose`]). The commit consumes the pending record and writes the credential record, at the
    /// key of [`Self::credential_key`]. Its plan names the passkey as a sign-in method of the account. One range read
    /// tells whether the account has a passkey, so that only a [`Decision::Add`] can add another one.
    ///
    /// The operation identity is the key of the pending record, so two concurrent finishes of one ceremony are one
    /// operation. Its request binds the credential record: the key, the algorithm, the counter, and the flags. Thus the
    /// same response again gets the receipt of the first commit, and each other response refuses with
    /// [`transition::Error::Reuse`], also one with the same credential ID and another key. After a lost response, look
    /// up the operation of the proposal. A finish after the commit refuses with [`Error::Challenge`]: the commit
    /// consumed the pending record. The deadline of the proposal is the end of the pending record.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Registration verification, the pending record, both account revisions,
    /// and one page of at most [`CREDENTIALS_MAX`] credentials.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::verify`]. [`Error::Challenge`] if the store has no pending record of the ceremony under
    /// this relying party, or the record ended at `now`. [`Error::Taken`] if another account claimed the name of a
    /// sign-up first. [`Error::Record`] if the record has no valid form, [`Error::Time`] if `now` has no bound,
    /// [`Error::Driver`] if the driver does not serve, and [`Error::Transition`] for the proposal. [`Failure::Store`]
    /// if a read fails.
    pub async fn finish<S: Store>(
        &self,
        store: &mut S,
        response: &Response,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<Registration, Failure<S::Error>> {
        let ceremony = self.pending_key(&response.client_data.challenge);
        let pending = read(store, &ceremony).await?.ok_or(Error::Challenge)?;
        let end = pending.end.ok_or(Error::Record)?;
        (now.latest()? < end).ok_or(Error::Challenge)?;
        let (account, handle, epoch, names) = pending_form(&pending.data, self.limits)?;
        if let Some((name, _)) = &names {
            // An early answer for a name that another sign-up claimed first. The commit reads its absence too.
            if let Some(dead) = self.free(store, name).await? {
                driver.observe(&dead);
            }
        }
        let mut credential = self.verify(response, &response.client_data.challenge)?;
        credential.made(now);
        let retired = self.retired(store).await?;
        (self.epoch(store, &handle).await? == epoch).ok_or(Error::Challenge)?;
        let enrollments = epoch.enrollments(store).await?;
        let records = store
            .range(&epoch.passkey_prefix(), None, CREDENTIALS)
            .await
            .map_err(Failure::Store)?;
        (records.len() < CREDENTIALS_MAX).ok_or(Error::Full)?;
        let existing = !records.is_empty();
        let key = epoch.credential(&credential.id);
        let data = credential.record(&account, &handle);
        let request = Value::Array(vec![Value::Bytes(ceremony.as_bytes()), Value::Bytes(&data)]);
        let operation = OperationId::new(ceremony.as_bytes())?;
        let mut proposal = self.proposal(operation, &account, REGISTER, &request, now)?;
        proposal.read(epoch.dependency())?;
        proposal.end(ceremony, pending.version)?;
        proposal.until(end);
        let mut plan = Plan::default();
        let passkey = (&account, &handle, &credential);
        let version = self.enroll(passkey, (key, data), &retired, &mut proposal, &mut plan, driver)?;
        if let Some((name, display_name)) = &names {
            let user = User {
                account: &account,
                handle,
                name,
                display_name,
            };
            self.claim(&user, &version, &mut proposal, &mut plan)?;
        }
        let role = Role::AccountState;
        enrollments.write(&account, role, version, Box::default(), &mut proposal, &mut plan)?;
        Ok(Registration {
            account,
            credential,
            existing,
            sign_up: names.is_some(),
            epoch,
            proposal,
            plan,
        })
    }

    /// The earliest challenge creation time that the current replay floor admits. An absent floor gives zero.
    /// A host can cache this value after the store starts or restores. Wait until the earliest clock reading reaches it before issuing sign-in options.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read per start or restore.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Record`] for an invalid or unbounded floor and [`Failure::Store`] for a failed read.
    pub async fn sign_in_not_before<S: Store>(&self, store: &mut S) -> Result<Duration, Failure<S::Error>> {
        let Some(floor) = store.read(&store::floor_key()).await.map_err(Failure::Store)? else {
            return Ok(Duration::ZERO);
        };
        Ok(record::floor_end(&floor.data)
            .and_then(|end| end.checked_add(Duration::from_nanos(1)))
            .ok_or(Error::Record)?)
    }

    /// The options of a sign-in: `PublicKeyCredentialRequestOptionsJSON` with a new challenge, for
    /// `PublicKeyCredential.parseRequestOptionsFromJSON()`. They ask for user verification when the authenticator can do
    /// it, and they name no credential, so the browser offers each passkey of the site, also in the autofill of
    /// conditional mediation. The start writes nothing: the challenge holds the time of its creation under an
    /// HMAC-SHA256 tag of the key. Thus a view of a login page costs no write and no audit record, and each node with the
    /// key and the store can finish the sign-in.
    ///
    /// The time of creation is the earliest time of `now`, which is never after the true time. Thus a challenge from
    /// before a restore is never later than the replay floor of the restore, also from a clock that runs fast within its
    /// bound. The challenge serves for [`SIGN_IN_LIFETIME`] from that time.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Time`] if `now` has no bound, or its earliest time is after the year 2554.
    pub fn sign_in_options(&self, now: Reading, random: &mut ChaCha20Rng) -> Result<Vec<u8>, Error> {
        let mut challenge = [0; SIGN_IN_CHALLENGE_BYTES];
        random.fill_bytes(&mut challenge[..32]);
        let earliest = now.earliest()?;
        let created = u64::try_from(earliest.as_nanos()).map_err(|_| Error::Time(TimeError::Overflow))?;
        challenge[32..40].copy_from_slice(&created.to_be_bytes());
        let tag = cleared(|| crypto::hmac_sha256(self.key.as_bytes(), &self.signed(SIGN_IN_FORM, &challenge[..40])));
        challenge[40..].copy_from_slice(&tag);
        // The ID can grow six times by its escapes. The rest is less than 512 bytes.
        let mut out = vec![0; 512 + 6 * self.id.len()];
        let len = json::write(&mut out, |options| {
            options.object(|options| {
                options.member("challenge").base64url(&challenge)?;
                options.member("timeout").u64(1000 * SIGN_IN_LIFETIME.as_secs())?;
                options.member("rpId").str(&self.id)?;
                options.member("userVerification").str("preferred")
            })
        })
        .expect("the options fit their buffer");
        out.truncate(len);
        Ok(out)
    }

    /// Reads the records of the sign-in of `assertion` from `store`, after its cheap refusals, and gives them to the
    /// verification ([`SignInRecords::verify`]). The read refuses a challenge that the key did not make or that is
    /// older than [`SIGN_IN_LIFETIME`] before any read, and a challenge that is not later than the replay floor or that
    /// served a sign-in after its read. A restore raises the floor, so a challenge from before a restore refuses after
    /// it.
    ///
    /// The read takes no driver, and the verification takes no store and no driver. Thus a host can read on the thread
    /// that owns the store, verify on another thread, and then propose the commit ([`SignIn::open`]). The proposal
    /// reads each record at the version of this read, so a commit between the read and the commit of the sign-in makes
    /// it conflict.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One HMAC-SHA256 tag, one account revision lookup, and
    /// three keyed lookups in two store calls. An absent credential needs one more lookup for its removal mark, then
    /// the sign-in refuses.
    ///
    /// # Errors
    ///
    /// - [`Error::Challenge`] if the challenge is not one of the key, has ended, is not later than the replay floor,
    ///   or served a sign-in already: start a new ceremony.
    /// - [`Error::Origin`] and [`Error::CrossOrigin`] as for a registration.
    /// - [`Error::Removed`] if a removal ended the passkey ([`RelyingParty::remove`]), or an erasure ended the account of
    ///   the user handle ([`Records::erase`](crate::account::Records::erase)): tell the provider to forget the passkey.
    /// - [`Error::Credential`] if the assertion has no user handle of 32 bytes, or the store has no record of the
    ///   credential and no removal mark.
    /// - [`Error::Record`] if a record has no valid form, and [`Error::Time`] if `now` has no bound.
    ///   [`Failure::Store`] if a read fails.
    pub async fn sign_in_read<S: Store>(
        &self,
        store: &mut S,
        assertion: Assertion,
        now: Reading,
    ) -> Result<SignInRecords, Failure<S::Error>> {
        let challenge = &assertion.client_data.challenge;
        let created = self.created(challenge)?;
        let expires = created.checked_add(SIGN_IN_LIFETIME).ok_or(TimeError::Overflow)?;
        let latest = now.latest()?;
        (created <= latest && latest < expires).ok_or(Error::Challenge)?;
        assertion.client_data.check(self)?;
        // The replay record stays past the end of the challenge by twice the bound of the reading, as the replay
        // contract requires.
        let bound = now.bound().ok_or(Error::Time(TimeError::UnknownBound))?;
        let replay_end = bound
            .checked_mul(2)
            .and_then(|margin| expires.checked_add(margin))
            .ok_or(TimeError::Overflow)?;

        let handle = assertion.user_handle.as_deref().ok_or(Error::Credential)?;
        let handle = UserHandle(<[u8; 32]>::try_from(handle).map_err(|_| Error::Credential)?);
        let epoch = self.epoch(store, &handle).await?;
        let key = epoch.credential(&assertion.id);
        let Some(record) = read(store, &key).await? else {
            // Only a removal mark proves that the server never accepts the passkey: a registration finish that comes
            // late can still commit a passkey that the store never held, and a provider can delete it at `Forget`.
            let removed = read(store, &self.removal_key(&handle, &assertion.id)).await?.is_some();
            return Err(Failure::Refused(if removed {
                Error::Removed
            } else {
                Error::Credential
            }));
        };
        let floor_key = store::floor_key();
        let replay = Kind::Replay.hash_key(&crypto::sha256_parts(&[SIGN_IN_FORM.as_bytes(), challenge]));
        let retired_key = retire::key(&self.authority);
        let [floor, used, retired] = store
            .read_keys([&floor_key, &replay, &retired_key])
            .await
            .map_err(Failure::Store)?;
        let retired = retire::read(retired.as_ref(), self.limits).map_err(|_| Error::Record)?;
        if let Some(floor) = &floor {
            let end = record::floor_end(&floor.data).ok_or(Error::Record)?;
            (created > end).ok_or(Error::Challenge)?;
        }
        let floor = Dependency::of(floor_key, floor.as_ref());
        used.is_none().ok_or(Error::Challenge)?;
        Ok(SignInRecords {
            authority: self.authority.clone(),
            id: self.id.clone(),
            id_hash: self.id_hash,
            limits: self.limits,
            assertion,
            now,
            expires,
            replay_end,
            handle,
            epoch,
            key,
            record,
            floor,
            replay,
            retired,
        })
    }

    /// Reads and verifies `assertion` for `challenge`, a challenge that the server keeps, such as the challenge of an
    /// approval instance. The one-use rule of the challenge is the duty of its owner: the commit consumes the record
    /// of the challenge. The checks and the reads are those of a sign-in, with no replay record and no floor: the
    /// challenge, the origin, the credential of the user handle, the retired set, and the signature.
    ///
    /// Errors: [`Error::Challenge`] for another challenge, and each error of [`Self::sign_in_read`] and of
    /// [`SignInRecords::verify`] for the same cause.
    pub(crate) async fn assert<S: Store>(
        &self,
        store: &mut S,
        assertion: &Assertion,
        challenge: &[u8],
        now: Reading,
    ) -> Result<Asserted, Failure<S::Error>> {
        (*assertion.client_data.challenge == *challenge).ok_or(Error::Challenge)?;
        assertion.client_data.check(self)?;
        let handle = assertion.user_handle.as_deref().ok_or(Error::Credential)?;
        let handle = UserHandle(<[u8; 32]>::try_from(handle).map_err(|_| Error::Credential)?);
        let epoch = self.epoch(store, &handle).await?;
        let key = epoch.credential(&assertion.id);
        let retired_key = retire::key(&self.authority);
        let [record, retired] = store.read_keys([&key, &retired_key]).await.map_err(Failure::Store)?;
        let Some(record) = record else {
            let removed = read(store, &self.removal_key(&handle, &assertion.id)).await?.is_some();
            return Err(Failure::Refused(if removed {
                Error::Removed
            } else {
                Error::Credential
            }));
        };
        let retired = retire::read(retired.as_ref(), self.limits).map_err(|_| Error::Record)?;
        let checked = Checked::verify(&self.id_hash, assertion, &record, &retired, now, self.limits)?;
        let evidence = checked.evidence(&retired, now)?;
        Ok(Asserted {
            checked,
            evidence,
            handle,
            epoch,
            key,
            record,
            retired,
            authority: self.authority.clone(),
        })
    }

    /// A registration challenge of `form` that writes nothing and serves the ceremony that consumes one record: 32 random
    /// bytes, the earliest time of `now` in nanoseconds since the Unix epoch, and `bound`, which names the record,
    /// under the HMAC-SHA256 tag of the key. The ceremony checks it with [`Self::bound_end`].
    pub(crate) fn bound_challenge(
        &self,
        form: &str,
        bound: &[u8],
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Vec<u8>, Error> {
        let earliest = now.earliest()?;
        let created = u64::try_from(earliest.as_nanos()).map_err(|_| Error::Time(TimeError::Overflow))?;
        let mut challenge = vec![0; 32];
        random.fill_bytes(&mut challenge);
        challenge.extend_from_slice(&created.to_be_bytes());
        challenge.extend_from_slice(bound);
        let tag = cleared(|| crypto::hmac_sha256(self.key.as_bytes(), &self.signed(form, &challenge)));
        challenge.extend_from_slice(&tag);
        Ok(challenge)
    }

    /// The `bound` part of the challenge `challenge` of [`Self::bound_challenge`], with `bound_bytes` bytes, and the end
    /// of the challenge, if the key made it for `form` and it did not end at `now`. It serves for
    /// [`REGISTRATION_LIFETIME`] from its time.
    pub(crate) fn bound_end<'c>(
        &self,
        form: &str,
        challenge: &'c [u8],
        bound_bytes: usize,
        now: Reading,
    ) -> Result<(&'c [u8], Duration), Error> {
        (challenge.len() == 40 + bound_bytes + 32).ok_or(Error::Challenge)?;
        let (body, tag) = challenge.split_at(40 + bound_bytes);
        let tag = <&[u8; 32]>::try_from(tag).map_err(|_| Error::Challenge)?;
        cleared(|| crypto::hmac_sha256_verify(self.key.as_bytes(), &self.signed(form, body), tag))
            .ok_or(Error::Challenge)?;
        let (head, bound) = body.split_at(40);
        let time = head.last_chunk::<8>().ok_or(Error::Challenge)?;
        let created = Duration::from_nanos(u64::from_be_bytes(*time));
        let expires = created.checked_add(REGISTRATION_LIFETIME).ok_or(TimeError::Overflow)?;
        let latest = now.latest()?;
        (created <= latest && latest < expires).ok_or(Error::Challenge)?;
        Ok((bound, expires))
    }

    /// The bytes that the tag of a challenge covers: the form of its ceremony, the relying party ID, and `body`: the
    /// random bytes, the time of the challenge, and the record of an activation or a recovery. The body of each form
    /// has a fixed length, so the bytes have one reading.
    pub(crate) fn signed(&self, form: &str, body: &[u8]) -> Vec<u8> {
        [form.as_bytes(), self.id.as_bytes(), body].concat()
    }

    /// The time of creation of the sign-in challenge `challenge`, if the key made it.
    fn created(&self, challenge: &[u8]) -> Result<Duration, Error> {
        let (body, tag) = challenge.split_at_checked(40).ok_or(Error::Challenge)?;
        let tag = <&[u8; 32]>::try_from(tag).map_err(|_| Error::Challenge)?;
        cleared(|| crypto::hmac_sha256_verify(self.key.as_bytes(), &self.signed(SIGN_IN_FORM, body), tag))
            .ok_or(Error::Challenge)?;
        let time = body.last_chunk::<8>().ok_or(Error::Challenge)?;
        Ok(Duration::from_nanos(u64::from_be_bytes(*time)))
    }

    /// A proposal of `account` for `action` on `request`. Its request is `[authority, relying party ID, request]`, so
    /// one operation identity under two relying parties of one store binds two requests.
    pub(crate) fn proposal(
        &self,
        operation: OperationId,
        account: &Id<Human>,
        action: &str,
        request: &Value<'_>,
        now: Reading,
    ) -> Result<Proposal, Error> {
        self.proposal_by(operation, Principal::Human(account.clone()), action, request, now)
    }

    /// A proposal of `actor` for `action` on `request`, as [`Self::proposal`] makes it.
    pub(crate) fn proposal_by(
        &self,
        operation: OperationId,
        actor: Principal,
        action: &str,
        request: &Value<'_>,
        now: Reading,
    ) -> Result<Proposal, Error> {
        self.owner().proposal_by(operation, actor, action, request, now)
    }

    /// The version of a write: the authority and `stamp`, a new stamp of the driver.
    pub(crate) fn version(&self, stamp: Stamp) -> AuthorityVersion {
        self.owner().version(stamp)
    }

    fn owner(&self) -> Owner<'_> {
        Owner {
            authority: &self.authority,
            id: &self.id,
            limits: self.limits,
        }
    }

    /// Finds the storage key of `id` in the account's current passkey generation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One bounded generation read.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for an invalid generation, or [`Failure::Store`] for a failed read.
    pub async fn credential_key<S: Store>(
        &self,
        store: &mut S,
        handle: &UserHandle,
        id: &[u8],
    ) -> Result<transition::Key, Failure<S::Error>> {
        Ok(self.epoch(store, handle).await?.credential(id))
    }

    /// A removal mark keeps its identity across recoveries.
    pub(crate) fn removal_key(&self, handle: &UserHandle, id: &[u8]) -> transition::Key {
        Kind::Removal
            .key(&[self.scope(handle), crypto::sha256(id)].concat())
            .expect("a removal key has 65 bytes")
    }

    /// The current retired set of the authority ([`crate::retire`]).
    pub(crate) async fn retired<S: Store>(&self, store: &mut S) -> Result<Retired, Failure<S::Error>> {
        let record = read(store, &retire::key(&self.authority)).await?;
        Ok(retire::read(record.as_ref(), self.limits).map_err(|_| Error::Record)?)
    }

    /// Refuses a new passkey of `algorithm` that `retired` refuses, and adds the read of the set to `proposal`, so a
    /// retirement before the commit makes it conflict.
    pub(crate) fn accept(&self, retired: &Retired, algorithm: Algorithm, proposal: &mut Proposal) -> Result<(), Error> {
        retired
            .accepts(algorithm)
            .ok_or(Error::Retired(algorithm.primitives()[0]))?;
        proposal.read(retired.dependency(retire::key(&self.authority)))?;
        Ok(())
    }

    /// Adds a new passkey to `proposal`: the credential of the account with the user handle, as the record `data` at
    /// `key`. The commit reads that no record has the key, that no removal ended the passkey, and that `retired` is the
    /// current set. The passkey is a sign-in method of `plan`. Gives the version of the record.
    pub(crate) fn enroll(
        &self,
        (account, handle, credential): (&Id<Human>, &UserHandle, &Credential),
        (key, data): (transition::Key, Box<[u8]>),
        retired: &Retired,
        proposal: &mut Proposal,
        plan: &mut Plan,
        driver: &mut Driver,
    ) -> Result<AuthorityVersion, Error> {
        self.accept(retired, credential.algorithm, proposal)?;
        proposal.read(Dependency::Absent(self.removal_key(handle, &credential.id)))?;
        let version = self.version(driver.allocate()?);
        proposal.write(key.clone(), None, version.clone(), None, data)?;
        proposal.credential(("user", account), credential.kind(), "create");
        proposal.client = Some(credential.client());
        plan.anchors.push((key, Role::SignIn(account.clone())));
        Ok(version)
    }

    /// The key of the pending record of the registration challenge `challenge`: [`Kind::Registration`] with the
    /// SHA-256 digest of the CBOR form `["rsauthnz.passkey.registration.3", authority, relying party ID, challenge]`.
    fn pending_key(&self, challenge: &[u8]) -> transition::Key {
        Kind::Registration.hash_key(&self.digest(PENDING_FORM, challenge))
    }

    /// The SHA-256 digest of the CBOR form `[form, authority, relying party ID, value]`.
    pub(crate) fn digest(&self, form: &str, value: &[u8]) -> [u8; 32] {
        crypto::sha256(&self.form(form, value))
    }

    /// The HMAC-SHA256 tag of the form of [`Self::digest`] under the key of the names, for a `value` that a person can
    /// guess.
    pub(crate) fn tag(&self, form: &str, value: &[u8]) -> [u8; 32] {
        let form = self.form(form, value);
        cleared(|| crypto::hmac_sha256(self.names.as_bytes(), &form))
    }

    fn form(&self, form: &str, value: &[u8]) -> Box<[u8]> {
        cbor::form([
            Value::Text(form),
            self.authority.to_cbor(),
            Value::Text(&self.id),
            Value::Bytes(value),
        ])
    }
}

/// The user of a registration: the account, its user handle, and the name and the display name that the
/// authenticator shows. Each name has 1 to [`NAME_BYTES_MAX`] bytes.
#[derive(Clone, Copy, Debug)]
pub struct User<'a> {
    /// The account.
    pub account: &'a Id<Human>,
    /// The user handle of the account.
    pub handle: UserHandle,
    /// The name, such as an email address or a username, which finds the account.
    pub name: &'a Name,
    /// The display name, such as a full name.
    pub display_name: &'a str,
}

/// The user handle of an account: 32 random bytes, with no personal data. Each passkey of an account has the same
/// handle, so the authenticator keeps one passkey for each account. Draw one for a new account, and keep it with the
/// account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UserHandle([u8; 32]);

impl UserHandle {
    /// A new user handle from `random`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn random(random: &mut ChaCha20Rng) -> Self {
        let mut bytes = [0; 32];
        random.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// The user handle with the bytes `bytes`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes of the user handle.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// The bytes of the user handle, for a record form that borrows them.
    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A registration response of a browser: `RegistrationResponseJSON`, the result of `credential.toJSON()`.
pub struct Response {
    id: Box<[u8]>,
    client_data: ClientData,
    attestation: Box<[u8]>,
    transports: u8,
    /// The `rk` of the `credProps` extension, if the browser gave it.
    discoverable: Option<bool>,
    /// The client label of the request ([`Self::with_client`]).
    client: Client,
}

impl Response {
    /// The response with the client label `client` of its request, which the HTTP binding derives
    /// ([`Client::from_user_agent`]). The credential record of the passkey keeps it, and so does the session that a
    /// recovery opens. A response with no label has [`Client::UNKNOWN`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn with_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    /// The challenge of `clientDataJSON`.
    pub(crate) fn challenge(&self) -> &[u8] {
        &self.client_data.challenge
    }

    /// Reads the JSON text `json`. It reads `id`, `rawId`, `type`, `response.clientDataJSON`,
    /// `response.attestationObject`, `response.transports`, and `clientExtensionResults.credProps.rk`, and it skips
    /// each other member.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The work is linear in `json`, which has at most 64 KiB.
    ///
    /// # Errors
    ///
    /// [`Error::CredentialId`] if `id` and `rawId` differ, and [`Error::Malformed`] for each other difference from
    /// the form, such as a `type` other than `public-key`, a member that is not base64url, or a `clientDataJSON` that is
    /// not JSON of the type `webauthn.create` with the challenge of a registration (32 bytes), of an activation
    /// ([`RelyingParty::activate`]), or of a recovery ([`RelyingParty::recover`]). [`Error::Dit`] if this build on this
    /// CPU cannot decode the challenge with data-independent timing.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        cleared(|| Self::read(json))
    }

    /// The reader of [`Self::parse`], in the frames that [`cleared`] zeroes.
    fn read(json: &[u8]) -> Result<Self, Error> {
        let mut fields = Fields::read(json)?;
        let id = fields.credential()?;
        let client_data = ClientData::parse(&fields.client_data()?, "webauthn.create")?;
        [32, ACTIVATION_CHALLENGE_BYTES, RECOVERY_CHALLENGE_BYTES]
            .contains(&client_data.challenge.len())
            .ok_or(Error::Malformed)?;
        Ok(Self {
            id,
            client_data,
            attestation: base64url(fields.attestation.ok_or(Error::Malformed)?)?.into(),
            transports: fields.transports,
            discoverable: fields.discoverable,
            client: Client::UNKNOWN,
        })
    }
}

// The challenge of `clientDataJSON` can complete the registration of its ceremony, so the output shows only lengths.
impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("id", &self.id.len())
            .field("attestation", &self.attestation.len())
            .finish_non_exhaustive()
    }
}

/// A sign-in response of a browser: `AuthenticationResponseJSON`, the result of `credential.toJSON()`.
#[derive(Clone)]
pub struct Assertion {
    id: Box<[u8]>,
    client_data: ClientData,
    /// The exact bytes of `clientDataJSON`, which the signature covers through their digest.
    client_data_json: Box<[u8]>,
    authenticator_data: Box<[u8]>,
    signature: Box<[u8]>,
    user_handle: Option<Box<[u8]>>,
    /// The client label of the request ([`Self::with_client`]).
    client: Client,
}

impl Assertion {
    /// The assertion with the client label `client` of its request, which the HTTP binding derives
    /// ([`Client::from_user_agent`]). The session that the sign-in opens keeps it. An assertion with no label has
    /// [`Client::UNKNOWN`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn with_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    /// Reads the JSON text `json`. It reads `id`, `rawId`, `type`, `response.clientDataJSON`,
    /// `response.authenticatorData`, `response.signature`, and `response.userHandle`, and it skips each other member.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The work is linear in `json`, which has at most 64 KiB.
    ///
    /// # Errors
    ///
    /// [`Error::CredentialId`] if `id` and `rawId` differ, and [`Error::Malformed`] for each other difference from
    /// the form, such as a `clientDataJSON` that is not JSON of the type `webauthn.get`. [`Error::Dit`] if this build on
    /// this CPU cannot decode the challenge with data-independent timing.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        cleared(|| Self::read(json))
    }

    /// The reader of [`Self::parse`], in the frames that [`cleared`] zeroes.
    fn read(json: &[u8]) -> Result<Self, Error> {
        let mut fields = Fields::read(json)?;
        let id = fields.credential()?;
        let client_data_json = fields.client_data()?;
        Ok(Self {
            id,
            client_data: ClientData::parse(&client_data_json, "webauthn.get")?,
            client_data_json,
            authenticator_data: base64url(fields.authenticator_data.ok_or(Error::Malformed)?)?.into(),
            signature: base64url(fields.signature.ok_or(Error::Malformed)?)?.into(),
            user_handle: fields
                .user_handle
                .map(base64url)
                .transpose()?
                .map(Vec::into_boxed_slice),
            client: Client::UNKNOWN,
        })
    }

    /// The credential ID of the assertion. A host reads it before it admits the sign-in, for example to bound the
    /// waiting sign-ins of one credential. It is input of the peer: only [`RelyingParty::sign_in_read`] and
    /// [`SignInRecords::verify`] check it.
    #[must_use]
    pub fn id(&self) -> &[u8] {
        &self.id
    }
}

// The challenge and the signature can repeat the sign-in while the challenge is open, so the output shows only lengths.
impl fmt::Debug for Assertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Assertion")
            .field("id", &self.id.len())
            .field("signature", &self.signature.len())
            .finish_non_exhaustive()
    }
}

/// The members of a response that a check reads, as the reader gives them.
#[derive(Default)]
struct Fields<'a> {
    id: Option<Str<'a>>,
    raw_id: Option<Str<'a>>,
    kind: Option<Str<'a>>,
    /// The decoded bytes of `clientDataJSON`.
    client_data: Option<Box<[u8]>>,
    attestation: Option<Str<'a>>,
    authenticator_data: Option<Str<'a>>,
    signature: Option<Str<'a>>,
    user_handle: Option<Str<'a>>,
    transports: u8,
    discoverable: Option<bool>,
}

impl<'a> Fields<'a> {
    /// Reads the members of the response `json` of either ceremony. `clientDataJSON` holds the challenge, a bearer
    /// value, so the read takes the classifiers of rscodec that keep data-independent timing, and decodes
    /// `clientDataJSON` with the secret kernels. The other members are public.
    fn read(json: &'a [u8]) -> Result<Self, Error> {
        let mut scratch = [Slot::EMPTY; SLOTS];
        rscodec::with_dit(|dit| {
            json::read_secret(dit, json, &RESPONSE, Rfc8259, &mut scratch, |reader| {
                let mut fields = Self::default();
                let mut members = reader.value().members()?;
                while let Some((name, value)) = members.next()? {
                    if name == "id" {
                        fields.id = Some(value.str()?);
                    } else if name == "rawId" {
                        fields.raw_id = Some(value.str()?);
                    } else if name == "type" {
                        fields.kind = Some(value.str()?);
                    } else if name == "response" {
                        let mut members = value.members()?;
                        while let Some((name, mut value)) = members.next()? {
                            if name == "clientDataJSON" {
                                let mut bytes = vec![0; CLIENT_DATA.input_bytes_max as usize];
                                let length = value.base64url_secret(dit, &mut bytes)?.len();
                                bytes.truncate(length);
                                fields.client_data = Some(bytes.into());
                            } else if name == "attestationObject" {
                                fields.attestation = Some(value.str()?);
                            } else if name == "authenticatorData" {
                                fields.authenticator_data = Some(value.str()?);
                            } else if name == "signature" {
                                fields.signature = Some(value.str()?);
                            } else if name == "userHandle" && value.kind()? != json::Kind::Null {
                                fields.user_handle = Some(value.str()?);
                            } else if name == "transports" {
                                let mut items = value.elements()?;
                                while let Some(item) = items.next()? {
                                    fields.transports |= transport(item.str()?);
                                }
                            }
                        }
                    } else if name == "clientExtensionResults" {
                        let mut members = value.members()?;
                        while let Some((name, value)) = members.next()? {
                            if name == "credProps" {
                                let mut members = value.members()?;
                                while let Some((name, value)) = members.next()? {
                                    if name == "rk" {
                                        fields.discoverable = Some(value.bool()?);
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(fields)
            })
        })
        .map_err(|_| Error::Dit)?
        .map_err(|_| Error::Malformed)
    }

    /// The credential ID, after the checks of the type of the response and of its two IDs.
    fn credential(&self) -> Result<Box<[u8]>, Error> {
        let (Some(id), Some(raw_id), Some(response)) = (self.id, self.raw_id, self.kind) else {
            return Err(Error::Malformed);
        };
        (response == "public-key").ok_or(Error::Malformed)?;
        let id = base64url(id)?;
        (id == base64url(raw_id)?).ok_or(Error::CredentialId)?;
        Ok(id.into())
    }

    /// The decoded bytes of `clientDataJSON`.
    fn client_data(&mut self) -> Result<Box<[u8]>, Error> {
        self.client_data.take().ok_or(Error::Malformed)
    }
}

/// The members of `clientDataJSON` that a check reads.
#[derive(Clone)]
struct ClientData {
    challenge: Box<[u8]>,
    origin: String,
    /// Whether the ceremony ran in a frame of another origin: `crossOrigin` is true, or `topOrigin` is present.
    cross_origin: bool,
}

impl ClientData {
    /// Reads the `clientDataJSON` text `json` of the type `kind`. The text holds the challenge, a bearer value, so the
    /// read takes the classifiers of rscodec that keep data-independent timing, and the secret decode of the challenge.
    fn parse(json: &[u8], kind: &str) -> Result<Self, Error> {
        let mut scratch = [Slot::EMPTY; SLOTS];
        let mut challenge = [0; CHALLENGE_BYTES_MAX];
        let (found, length, origin, cross_origin) = rscodec::with_dit(|dit| {
            json::read_secret(dit, json, &CLIENT_DATA, Rfc8259, &mut scratch, |reader| {
                let (mut found, mut length, mut origin, mut cross_origin) = (None, None, None, false);
                let mut members = reader.value().members()?;
                while let Some((name, value)) = members.next()? {
                    if name == "type" {
                        found = Some(value.str()?);
                    } else if name == "challenge" {
                        length = Some(value.base64url_secret(dit, &mut challenge)?.len());
                    } else if name == "origin" {
                        origin = Some(value.str()?);
                    } else if name == "crossOrigin" {
                        cross_origin |= value.bool()?;
                    } else if name == "topOrigin" {
                        value.skip()?;
                        cross_origin = true;
                    }
                }
                Ok((found, length, origin, cross_origin))
            })
        })
        .map_err(|_| Error::Dit)?
        .map_err(|_| Error::Malformed)?;
        let (Some(found), Some(length), Some(origin)) = (found, length, origin) else {
            return Err(Error::Malformed);
        };
        (found == kind).ok_or(Error::Malformed)?;
        let mut text = vec![0; origin.len()];
        Ok(Self {
            challenge: challenge.get(..length).ok_or(Error::Malformed)?.into(),
            origin: origin.decode(&mut text).map_err(|_| Error::Malformed)?.into(),
            cross_origin,
        })
    }

    /// Checks the origin of the site of `rp`, or one of its related origins, and no frame of another origin.
    fn check(&self, rp: &RelyingParty) -> Result<(), Error> {
        let origin = self.origin.as_str();
        (rp.origin == origin || rp.related.iter().any(|related| related == origin)).ok_or(Error::Origin)?;
        (!self.cross_origin).ok_or(Error::CrossOrigin)
    }
}

/// A registered passkey: what the check of a registration proved, and the record of the credential.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    id: Box<[u8]>,
    algorithm: Algorithm,
    /// The checked public key, as the deterministic CBOR of its `COSE_Key` with only `kty`, `alg`, and the public
    /// parameters.
    public_key: Box<[u8]>,
    sign_count: u32,
    backup: Backup,
    /// The transports of the response, one bit for each one that [`transport`] knows.
    transports: u8,
    /// The name that the user gave the passkey, or the empty name of a new one
    /// ([`RelyingParty::rename`]).
    pub(crate) name: Box<str>,
    /// The AAGUID of the authenticator at the registration, which names its provider ([`RelyingParty::provider`]).
    aaguid: [u8; 16],
    /// The client label of the registration.
    client: Client,
    /// The time of the registration, in whole seconds since the Unix epoch.
    created: Duration,
    /// The start of the day of the last sign-in, or of the registration, since the Unix epoch.
    used: Duration,
}

impl Credential {
    /// The credential ID.
    #[must_use]
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    /// The algorithm of the credential key.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The signature counter of the registration. Zero when the authenticator has no counter, as a synchronized
    /// passkey has none.
    #[must_use]
    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// The backup state that the authenticator reports: the BE and BS flags. It proves no binding of the key.
    #[must_use]
    pub const fn backup(&self) -> Backup {
        self.backup
    }

    /// The name that the user gave the passkey, such as "Work laptop". A new passkey has the empty name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The AAGUID of the authenticator at the registration. Many providers give their own, and some give 16 zero
    /// bytes. [`RelyingParty::provider`] names the provider of a known AAGUID.
    #[must_use]
    pub const fn aaguid(&self) -> &[u8; 16] {
        &self.aaguid
    }

    /// The client label of the registration, [`Client::UNKNOWN`] when the request had none.
    #[must_use]
    pub const fn client(&self) -> Client {
        self.client
    }

    /// The time of the registration, in whole seconds since the Unix epoch. Zero until the commit of the registration.
    #[must_use]
    pub const fn created(&self) -> Duration {
        self.created
    }

    /// The start of the day (UTC) of the last sign-in with the passkey, or of its registration, since the Unix epoch.
    #[must_use]
    pub const fn used(&self) -> Duration {
        self.used
    }

    /// Its type in a security event (CAEP 1.0, `credential_type`).
    pub(crate) const fn kind(&self) -> &'static str {
        if self.transports & INTERNAL == 0 {
            "fido2-roaming"
        } else {
            "fido2-platform"
        }
    }

    /// The credential registered at `now`: its creation time and the day of its use.
    pub(crate) fn made(&mut self, now: Reading) {
        let secs = now.estimate().as_secs();
        self.created = Duration::from_secs(secs);
        self.used = Duration::from_secs(secs - secs % DAY_SECS);
    }

    /// The record form: `["rsauthnz.passkey.credential.3", account, user handle, credential ID, COSE key, COSE
    /// algorithm, signature counter, backup eligible, backup state, transports, name, AAGUID, created, used, client]`,
    /// with each time in seconds since the Unix epoch.
    pub(crate) fn record(&self, account: &Id<Human>, handle: &UserHandle) -> Box<[u8]> {
        let algorithm = self
            .algorithm
            .report()
            .cose
            .expect("each algorithm of the profile has a COSE identifier");
        cbor::form([
            Value::Text(CREDENTIAL_FORM),
            account.to_cbor(),
            Value::Bytes(&handle.0),
            Value::Bytes(&self.id),
            Value::Bytes(&self.public_key),
            int(algorithm),
            Value::Unsigned(u64::from(self.sign_count)),
            Value::Bool(self.backup != Backup::SingleDevice),
            Value::Bool(self.backup == Backup::BackedUp),
            Value::Unsigned(u64::from(self.transports)),
            Value::Text(&self.name),
            Value::Bytes(&self.aaguid),
            Value::Unsigned(self.created.as_secs()),
            Value::Unsigned(self.used.as_secs()),
            Value::Unsigned(self.client.number()),
        ])
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id.len())
            .field("algorithm", &self.algorithm)
            .field("sign_count", &self.sign_count)
            .field("backup", &self.backup)
            .field("name", &self.name)
            .field("client", &self.client)
            .field("created", &self.created)
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}

/// A checked registration that waits for the decision of the application: the account of its ceremony, the
/// credential, and the commit that [`RelyingParty::finish`] made.
pub struct Registration {
    account: Id<Human>,
    credential: Credential,
    /// Whether the account had a passkey at the finish.
    existing: bool,
    /// Whether the start was a sign-up, whose commit claims the name of the account.
    sign_up: bool,
    epoch: Epoch,
    proposal: Proposal,
    plan: Plan,
}

impl Registration {
    /// The account of the ceremony, from its pending record.
    #[must_use]
    pub const fn account(&self) -> &Id<Human> {
        &self.account
    }

    /// The credential that the check proved.
    #[must_use]
    pub const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// The commit of the registration, with `decision`. Submit the proposal with the plan, and give the browser the
    /// response of the outcome.
    ///
    /// `decision` is the decision of the application that [`Self::account`] can register this passkey now, of the kind of the
    /// start ([`RelyingParty::start`]). Decide again with
    /// the current state, not with the decision of the start: a session or a permission can end during the ceremony.
    /// The commit that writes the credential reads each read of the decision, so a change after the decision makes it
    /// conflict. A conflict commits nothing, and the pending record stays: finish again with a new decision, or start
    /// a new ceremony. The sign-in of an addition must hold at the commit: after [`Error::Fresh`] or
    /// an expired commit, verify the user again and finish again.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Fresh`] for a [`Decision::SignUp`] or a [`Decision::First`] of an account that has a passkey, and for a
    /// decision whose sign-in is of another account. [`Error::Transition`] if `decision` reads a record of the registration with
    /// another result, or reads more records than the limits permit.
    pub fn propose(mut self, decision: Decision<'_>) -> Result<(Proposal, Plan), Error> {
        (self.sign_up == matches!(decision, Decision::SignUp(_))).ok_or(Error::Fresh)?;
        decision.apply(&mut self.proposal, &self.account, &self.epoch, self.existing)?;
        Ok((self.proposal, self.plan))
    }
}

impl fmt::Debug for Registration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registration")
            .field("account", &self.account)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// The decision of the application that an account can register a passkey: the reads of the decision, which the
/// commit reads. An additional passkey of an account is a sensitive change, so it needs a fresh user verification.
#[derive(Clone, Copy, Debug)]
pub enum Decision<'a> {
    /// The first passkey of an account, such as at an open sign-up. It refuses for an account that has a passkey.
    SignUp(&'a [Dependency]),
    /// The first passkey of the signed-in account of a recent sign-in at a provider. It refuses for an account that has a
    /// passkey. The commit reads its session as for [`Self::Add`].
    First(&'a Recent, &'a [Dependency]),
    /// An additional passkey of the signed-in account of the fresh user verification. The commit reads its session at
    /// its version, and its deadline is the end of the verification.
    Add(&'a Fresh, &'a [Dependency]),
}

impl Decision<'_> {
    /// Adds the decision for `account` to `proposal`. `existing` tells whether the account has a passkey.
    fn apply(self, proposal: &mut Proposal, account: &Id<Human>, epoch: &Epoch, existing: bool) -> Result<(), Error> {
        (!existing || matches!(self, Self::Add(..))).ok_or(Error::Fresh)?;
        let (session, reads) = match self {
            Self::SignUp(reads) => (None, reads),
            Self::First(Recent(session), reads) | Self::Add(session, reads) => (Some(session), reads),
        };
        if let Some(session) = session {
            (session.account() == account && &session.epoch == epoch).ok_or(Error::Fresh)?;
            session.gate(proposal)?;
        }
        decide(proposal, reads)?;
        Ok(())
    }
}

/// The owner of the records of a relying party: its authority, its relying party ID, and its limits. Each proposal
/// names them.
#[derive(Clone, Copy)]
struct Owner<'a> {
    authority: &'a Id<Authority>,
    id: &'a str,
    limits: Limits,
}

impl Owner<'_> {
    /// A proposal of `actor` for `action` on `request`. Its request is `[authority, relying party ID, request]`, so
    /// one operation identity under two relying parties of one store binds two requests.
    fn proposal_by(
        self,
        operation: OperationId,
        actor: Principal,
        action: &str,
        request: &Value<'_>,
        now: Reading,
    ) -> Result<Proposal, Error> {
        let audit = Audit::of(actor, action, now);
        let request = Value::Array(vec![self.authority.to_cbor(), Value::Text(self.id), request.clone()]);
        Ok(Proposal::new(operation, audit, &request, self.limits)?)
    }

    /// The version of a write: the authority and `stamp`, a new stamp of the driver.
    fn version(self, stamp: Stamp) -> AuthorityVersion {
        stamp.version(self.authority.clone())
    }
}

/// The records of a sign-in, which [`RelyingParty::sign_in_read`] read for an assertion. They own the assertion and the
/// names of the relying party, and they hold no secret, so a host can move them to another thread.
#[derive(Debug)]
pub struct SignInRecords {
    authority: Id<Authority>,
    /// The relying party ID, and its SHA-256 digest.
    id: String,
    id_hash: [u8; 32],
    limits: Limits,
    assertion: Assertion,
    now: Reading,
    /// The end of the challenge, and the end of its replay record.
    expires: Duration,
    replay_end: Duration,
    handle: UserHandle,
    epoch: Epoch,
    /// The key of the credential record, and the record.
    key: transition::Key,
    record: Record,
    /// The read of the replay floor, and the key of the replay record of the challenge.
    floor: Dependency,
    replay: transition::Key,
    /// The retired set of the authority, which the read gives with the replay floor.
    retired: Retired,
}

impl SignInRecords {
    /// Verifies the assertion against the records, and gives the sign-in that waits for its commit
    /// ([`SignIn::open`]). It takes no store and no driver, so a host can run it on another thread.
    ///
    /// The verification checks the authenticator data (the hash of the relying party ID, the presence of the user, the
    /// flags, and the extensions), the backup eligibility of the registration, and the signature with the stored key. A
    /// counter that does not advance, with a nonzero counter on either side, is a possible clone: the stored value
    /// stays, and the evidence and the audit action record the signal.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check and one SHA-256 digest of
    /// `clientDataJSON`.
    ///
    /// # Errors
    ///
    /// [`Error::RelyingParty`] and [`Error::UserPresence`] for the authenticator data. [`Error::Signature`] if the
    /// signature does not verify with the stored key. [`Error::Malformed`] if the backup eligibility differs from the
    /// registration, and for each other difference from the forms of WebAuthn Level 3. [`Error::Record`] if the
    /// credential record has no valid form.
    pub fn verify(self) -> Result<SignIn, Error> {
        let checked = Checked::verify(
            &self.id_hash,
            &self.assertion,
            &self.record,
            &self.retired,
            self.now,
            self.limits,
        )?;
        Ok(SignIn { records: self, checked })
    }
}

/// The checks of an assertion against its credential record: the account and the algorithm of the passkey, the flags
/// and the backup state of the assertion, the possible-clone signal, and the credential record that a commit writes
/// when the counter advances or the backup state changes.
#[derive(Debug)]
struct Checked {
    account: Id<Human>,
    algorithm: Algorithm,
    flags: u8,
    reported: Backup,
    possible_clone: bool,
    update: Option<Credential>,
}

impl Checked {
    /// Verifies `assertion` against the credential `record` of a relying party with the ID digest `id_hash`: the
    /// authenticator data, the backup eligibility of the registration, the extensions, and the signature with the stored
    /// key. A retired algorithm of `retired` refuses before the signature work.
    fn verify(
        id_hash: &[u8; 32],
        assertion: &Assertion,
        record: &Record,
        retired: &Retired,
        now: Reading,
        limits: Limits,
    ) -> Result<Self, Error> {
        // The key binds the user handle, so the record is of the account of the assertion.
        let stored = Form::read(&record.data, limits)?;
        retired.check(stored.algorithm, None).map_err(Error::Retired)?;
        let (flags, reported, count, rest) = RelyingParty::authenticator_data(id_hash, &assertion.authenticator_data)?;
        let single = |backup| backup == Backup::SingleDevice;
        (single(reported) == single(stored.backup) && flags & ATTESTED == 0).ok_or(Error::Malformed)?;
        RelyingParty::extensions(flags, rest, limits)?;
        let public = Key::decode(stored.public_key, limits).map_err(|_| Error::Record)?;
        let signed = [
            &assertion.authenticator_data[..],
            &assertion.client_data_json,
            &assertion.signature,
        ];
        signed_by(stored.algorithm, &public, signed, limits)?;
        let advances = count > stored.sign_count;
        let secs = now.estimate().as_secs();
        let today = Duration::from_secs(secs - secs % DAY_SECS);
        // The record keeps the counter that advanced and the backup state of this assertion (WebAuthn Level 3, section
        // 7.2, step 24), and the day of its last use. The counter never decreases. A sign-in on the day of the last use
        // writes nothing for the day.
        let update = (advances || reported != stored.backup || today > stored.used).then(|| Credential {
            sign_count: count.max(stored.sign_count),
            backup: reported,
            used: today.max(stored.used),
            ..stored.credential()
        });
        Ok(Self {
            account: stored.account,
            algorithm: stored.algorithm,
            flags,
            reported,
            possible_clone: !advances && (count | stored.sign_count) != 0,
            update,
        })
    }

    /// The evidence of the assertion at `now`, narrowed by `retired`. No attestation proves where the key lives, so the
    /// evidence has no binding, and only the reported flags.
    fn evidence(&self, retired: &Retired, now: Reading) -> Result<Evidence, Error> {
        let mut evidence = Evidence::new(
            Principal::Human(self.account.clone()),
            Method::Passkey,
            now,
            self.flags & USER_VERIFIED != 0,
            true,
            None,
            Some(self.algorithm),
        );
        evidence.retirement(retired, None).map_err(Error::Retired)?;
        evidence.backup = Some(self.reported);
        evidence.possible_clone = self.possible_clone;
        Ok(evidence)
    }

    /// Adds to `proposal` the write of the credential record at `key` after `previous` when the counter advanced or the
    /// backup state changed.
    fn record(
        self,
        owner: Owner<'_>,
        key: transition::Key,
        previous: &AuthorityVersion,
        handle: &UserHandle,
        proposal: &mut Proposal,
        driver: &mut Driver,
    ) -> Result<(), Error> {
        if let Some(credential) = self.update {
            let version = owner.version(driver.allocate_after(Some(previous))?);
            let data = credential.record(&self.account, handle);
            proposal.write(key, Some(previous), version, None, data)?;
        }
        Ok(())
    }
}

/// An assertion for a challenge that the server keeps, such as the challenge of an approval instance
/// ([`crate::approval`]), which [`RelyingParty::assert`] read and verified. Its proposal reads the account revision, the
/// credential record, and the retired set ([`Self::propose`]).
#[derive(Debug)]
pub(crate) struct Asserted {
    checked: Checked,
    evidence: Evidence,
    handle: UserHandle,
    epoch: Epoch,
    key: transition::Key,
    record: Record,
    retired: Retired,
    authority: Id<Authority>,
}

impl Asserted {
    /// The account of the passkey.
    pub(crate) const fn account(&self) -> &Id<Human> {
        &self.checked.account
    }

    /// The algorithm of the passkey.
    pub(crate) const fn algorithm(&self) -> Algorithm {
        self.checked.algorithm
    }

    /// The evidence of the assertion.
    pub(crate) const fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// The signature of `assertion`, which this evidence verified, with the public key of its passkey.
    pub(crate) fn signature(&self, assertion: &Assertion, limits: Limits) -> Result<Signature, Error> {
        Ok(Signature {
            public_key: Form::read(&self.record.data, limits)?.public_key.into(),
            authenticator_data: assertion.authenticator_data.clone(),
            client_data_json: assertion.client_data_json.clone(),
            signature: assertion.signature.clone(),
        })
    }

    /// Adds to `proposal` the reads of the account revision, of the credential record at its version, and of the
    /// retired set, so a recovery, a removal, or a retirement before the commit makes it conflict. It writes the
    /// credential record when the counter advanced or the backup state changed.
    pub(crate) fn propose(self, rp: &RelyingParty, proposal: &mut Proposal, driver: &mut Driver) -> Result<(), Error> {
        proposal.read(self.epoch.dependency())?;
        proposal.read(Dependency::Version(self.key.clone(), self.record.version.clone()))?;
        proposal.read(self.retired.dependency(retire::key(&self.authority)))?;
        let (handle, previous) = (self.handle, self.record.version);
        self.checked
            .record(rp.owner(), self.key, &previous, &handle, proposal, driver)
    }
}

/// A signature of a passkey with its public key: the evidence that the site keeps of an approval
/// ([`approval::Answer`](crate::approval::Answer)). Anybody can check it again
/// ([`Verifier::proof`](crate::receipt::Verifier::proof)).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    public_key: Box<[u8]>,
    authenticator_data: Box<[u8]>,
    client_data_json: Box<[u8]>,
    signature: Box<[u8]>,
}

impl Signature {
    /// The public key of the passkey: the deterministic CBOR of its `COSE_Key`. Each signature of one passkey has the same
    /// one.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The form `[public key, authenticator data, clientDataJSON, signature]`.
    pub(crate) fn to_cbor(&self) -> Value<'_> {
        Value::Array(vec![
            Value::Bytes(&self.public_key),
            Value::Bytes(&self.authenticator_data),
            Value::Bytes(&self.client_data_json),
            Value::Bytes(&self.signature),
        ])
    }

    /// The signature of the form `value` ([`Self::to_cbor`]), or `None` for another form.
    pub(crate) fn from_cbor(value: &Value<'_>) -> Option<Self> {
        let Value::Array(items) = value else { return None };
        let [
            Value::Bytes(public_key),
            Value::Bytes(authenticator_data),
            Value::Bytes(client_data_json),
            Value::Bytes(signature),
        ] = *items.as_slice()
        else {
            return None;
        };
        Some(Self {
            public_key: public_key.into(),
            authenticator_data: authenticator_data.into(),
            client_data_json: client_data_json.into(),
            signature: signature.into(),
        })
    }

    /// Checks that the passkey signed `challenge` for a domain of the site at `origin`, after it verified its user. The
    /// site checked the page before it kept the signature: only the site knows its related origins, and a browser gives a
    /// relying party ID only to them.
    pub(crate) fn check(&self, origin: &str, challenge: &[u8; 32], limits: Limits) -> Result<(), Error> {
        let client_data = ClientData::parse(&self.client_data_json, "webauthn.get")?;
        (*client_data.challenge == *challenge).ok_or(Error::Challenge)?;
        // The relying party ID is the host of the site, or a domain above it.
        let host = origin_host(origin, true);
        let mut domains = iter::successors(host, |domain| Some(domain.split_once('.')?.1));
        let id_hash = domains.find_map(|domain| {
            let id_hash = crypto::sha256(domain.as_bytes());
            self.authenticator_data.starts_with(&id_hash).then_some(id_hash)
        });
        let id_hash = id_hash.ok_or(Error::RelyingParty)?;
        let (flags, ..) = RelyingParty::authenticator_data(&id_hash, &self.authenticator_data)?;
        (flags & USER_VERIFIED != 0).ok_or(Error::UserVerification)?;
        let public = Key::decode(&self.public_key, limits).map_err(|_| Error::Key)?;
        let algorithm = public.alg.filter(|algorithm| ALGORITHMS.contains(algorithm));
        let signed = [&self.authenticator_data[..], &self.client_data_json, &self.signature];
        signed_by(algorithm.ok_or(Error::Algorithm)?, &public, signed, limits)
    }
}

// The parts are long, and no person reads them.
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature").finish_non_exhaustive()
    }
}

/// Checks the signature of the passkey with the key `public` of `algorithm` over `authenticator_data` and the digest of
/// `client_data_json`.
fn signed_by(
    algorithm: Algorithm,
    public: &Key<'_>,
    [authenticator_data, client_data_json, signature]: [&[u8]; 3],
    limits: Limits,
) -> Result<(), Error> {
    let message = [authenticator_data, &crypto::sha256(client_data_json)].concat();
    let verifier = cose::verifier(algorithm, public).map_err(|_| Error::Record)?;
    let budget = &mut SignatureBudget::new(&limits);
    matches!(verifier.verify_der(&message, signature, budget), Ok(true)).ok_or(Error::Signature)
}

/// A verified sign-in that waits for its commit ([`SignInRecords::verify`]): its records, the account, the algorithm of
/// the passkey, the flags and the backup state of the assertion, the possible-clone signal, and the credential record
/// that the commit writes when the counter advances or the backup state changes.
#[derive(Debug)]
pub struct SignIn {
    records: SignInRecords,
    checked: Checked,
}

impl SignIn {
    /// The commit of the sign-in with a new session of `sessions`, and the [`Opening`] that only its accepted commit
    /// releases. `replaces` is the current session of the browser, if it has one: the commit ends that family, so a
    /// sign-in, also a fresh user verification of a signed-in account, always gives a new identifier and the old one
    /// refuses. Submit the proposal with the plan, and give its outcome to [`Opening::release`].
    ///
    /// After a lost response, keep the opening, and look up the operation of the proposal when the driver serves again.
    /// Give the receipt of the lookup as [`Outcome::Accepted`](crate::transition::Outcome::Accepted). No second sign-in
    /// runs by itself.
    ///
    /// The proposal reads the credential record at its version, and it writes the record only when the signature
    /// counter advances or the backup state changes. It inserts the replay record of the challenge, so the challenge
    /// serves once. Its operation identity is new, so the same assertion again is a new operation that finds the replay
    /// record.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The encoding of the proposal, one SHA-256 digest, and one
    /// HMAC-SHA256 tag.
    ///
    /// # Errors
    ///
    /// [`Error::Driver`] if the driver does not serve, and [`Error::Transition`] for the proposal. [`Error::Session`]
    /// if `replaces` is a session of another audience, and for the errors of the session: the time of the proposal has
    /// no bound, the driver does not serve, or the proposal refuses.
    pub fn open(
        self,
        sessions: &Sessions,
        replaces: Option<&Access>,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Opening), Error> {
        let Self { records, checked } = self;
        let account = checked.account.clone();
        let owner = Owner {
            authority: &records.authority,
            id: &records.id,
            limits: records.limits,
        };
        let assertion = &records.assertion;
        let request = Value::Array(vec![
            Value::Bytes(&assertion.id),
            Value::Bytes(&assertion.client_data.challenge),
        ]);
        let action = if checked.possible_clone { SIGN_IN_CLONE } else { SIGN_IN };
        let actor = Principal::Human(account);
        let mut proposal = owner.proposal_by(OperationId::random(random), actor, action, &request, records.now)?;
        proposal.read(records.epoch.dependency())?;
        let previous = records.record.version;
        proposal.read(Dependency::Version(records.key.clone(), previous.clone()))?;
        let evidence = checked.evidence(&records.retired, records.now)?;
        proposal.read(records.retired.dependency(retire::key(&records.authority)))?;
        checked.record(owner, records.key, &previous, &records.handle, &mut proposal, driver)?;
        proposal.read(records.floor)?;
        let version = owner.version(driver.allocate()?);
        proposal.write(
            records.replay,
            None,
            version,
            Some(records.replay_end),
            cbor::encoded(&Value::Text(SIGN_IN_FORM)),
        )?;
        proposal.until(records.expires);
        let opening = sessions.open(
            &mut proposal,
            evidence,
            assertion.client,
            None,
            &records.epoch,
            replaces,
            random,
            driver,
        )?;
        Ok((proposal, Plan::default(), opening))
    }
}

/// The account, the user handle, and the credential of the credential record form `data`.
pub(crate) fn credential_form(data: &[u8], limits: Limits) -> Result<(Id<Human>, UserHandle, Credential), Error> {
    let form = Form::read(data, limits)?;
    let credential = form.credential();
    Ok((form.account, form.handle, credential))
}

/// A credential record form, whose bytes stay in the record. A sign-in copies them only when it writes the record.
struct Form<'a> {
    account: Id<Human>,
    handle: UserHandle,
    id: &'a [u8],
    public_key: &'a [u8],
    algorithm: Algorithm,
    sign_count: u32,
    backup: Backup,
    transports: u8,
    name: &'a str,
    aaguid: [u8; 16],
    created: Duration,
    used: Duration,
    client: Client,
}

impl<'a> Form<'a> {
    /// The form of the credential record `data`.
    fn read(data: &'a [u8], limits: Limits) -> Result<Self, Error> {
        let form = cbor::decode(data, limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = &form else {
            return Err(Error::Record);
        };
        let [
            Value::Text(CREDENTIAL_FORM),
            account,
            Value::Bytes(handle),
            Value::Bytes(id),
            Value::Bytes(public_key),
            alg,
            Value::Unsigned(count),
            Value::Bool(backup_eligible),
            Value::Bool(backup_state),
            Value::Unsigned(transports),
            Value::Text(name),
            Value::Bytes(aaguid),
            Value::Unsigned(created),
            Value::Unsigned(used),
            Value::Unsigned(client),
        ] = items.as_slice()
        else {
            return Err(Error::Record);
        };
        name_length(name)?;
        Ok(Self {
            account: Id::from_cbor(account).map_err(|_| Error::Record)?,
            handle: UserHandle(<[u8; 32]>::try_from(*handle).map_err(|_| Error::Record)?),
            id,
            public_key,
            algorithm: ALGORITHMS
                .into_iter()
                .find(|algorithm| algorithm.report().cose.map(int).as_ref() == Some(alg))
                .ok_or(Error::Record)?,
            sign_count: u32::try_from(*count).map_err(|_| Error::Record)?,
            backup: backup(*backup_eligible, *backup_state).ok_or(Error::Record)?,
            transports: u8::try_from(*transports).map_err(|_| Error::Record)?,
            name,
            aaguid: <[u8; 16]>::try_from(*aaguid).map_err(|_| Error::Record)?,
            created: Duration::from_secs(*created),
            used: Duration::from_secs(*used),
            client: Client::from_number(*client),
        })
    }

    /// The credential of the form, with copies of its bytes.
    fn credential(&self) -> Credential {
        Credential {
            id: self.id.into(),
            algorithm: self.algorithm,
            public_key: self.public_key.into(),
            sign_count: self.sign_count,
            backup: self.backup,
            transports: self.transports,
            name: self.name.into(),
            aaguid: self.aaguid,
            client: self.client,
            created: self.created,
            used: self.used,
        }
    }
}

/// The record at `key`.
pub(crate) async fn read<S: Store>(store: &mut S, key: &transition::Key) -> Result<Option<Record>, Failure<S::Error>> {
    store.read(key).await.map_err(Failure::Store)
}

/// The account, the user handle, the account revision, and for a sign-up the name and the display name of a pending
/// record.
type Pending = (Id<Human>, UserHandle, Epoch, Option<(Name, String)>);

fn pending_form(data: &[u8], limits: Limits) -> Result<Pending, Error> {
    let form = cbor::decode(data, limits).map_err(|_| Error::Record)?;
    let Value::Array(items) = &form else {
        return Err(Error::Record);
    };
    let [Value::Text(PENDING_FORM), account, Value::Bytes(handle), epoch, names] = items.as_slice() else {
        return Err(Error::Record);
    };
    let account = Id::from_cbor(account).map_err(|_| Error::Record)?;
    let handle = <[u8; 32]>::try_from(*handle).map_err(|_| Error::Record)?;
    let names = match names {
        Value::Null => None,
        Value::Array(names) => {
            let [Value::Text(name), Value::Text(display_name)] = names.as_slice() else {
                return Err(Error::Record);
            };
            let name = Name::new(name).map_err(|_| Error::Record)?;
            name_bounded(display_name).map_err(|_| Error::Record)?;
            Some((name, (*display_name).into()))
        }
        _ => return Err(Error::Record),
    };
    Ok((
        account,
        UserHandle(handle),
        Epoch::parse(epoch).ok_or(Error::Record)?,
        names,
    ))
}

/// The reads of `decision`, the decision of the application, in `proposal`.
pub(crate) fn decide(proposal: &mut Proposal, decision: &[Dependency]) -> Result<(), transition::Error> {
    decision.iter().try_for_each(|read| proposal.read(read.clone()))
}

/// The backup state of the flags BE (`eligible`) and BS (`state`), or `None` for a backup state with no backup
/// eligibility.
const fn backup(eligible: bool, state: bool) -> Option<Backup> {
    match (eligible, state) {
        (false, false) => Some(Backup::SingleDevice),
        (true, false) => Some(Backup::Eligible),
        (true, true) => Some(Backup::BackedUp),
        (false, true) => None,
    }
}

/// The bit of the transport `name`, or zero for a transport that this crate does not know.
fn transport(name: Str<'_>) -> u8 {
    TRANSPORTS
        .iter()
        .position(|known| name == *known)
        .map_or(0, |at| 1 << at)
}

/// The bytes of the base64url text `text`, with no padding.
fn base64url(text: Str<'_>) -> Result<Vec<u8>, Error> {
    let mut unescaped = Vec::new();
    let text = match text.borrowed() {
        Some(text) => text.as_bytes(),
        None => {
            unescaped.resize(text.len(), 0);
            text.decode(&mut unescaped).map_err(|_| Error::Malformed)?.as_bytes()
        }
    };
    let mut out = vec![0; Url.decoded_len(text).map_err(|_| Error::Malformed)?];
    Url.decode(text, &mut out).map_err(|_| Error::Malformed)?;
    Ok(out)
}

/// The host of `origin` in the form that a browser writes in `clientDataJSON`: `https://` and a domain name in lowercase,
/// with a port only when it is not 443, or, when `localhost` is true, `http://` and a domain name with an optional port.
/// A browser writes a port with no leading zero, and no default port.
pub(crate) fn origin_host(origin: &str, localhost: bool) -> Option<&str> {
    let (rest, default) = match origin.strip_prefix("https://") {
        Some(rest) => (rest, 443),
        None if localhost => (origin.strip_prefix("http://")?, 80),
        None => return None,
    };
    let (host, port) = rest
        .split_once(':')
        .map_or((rest, None), |(host, port)| (host, Some(port)));
    let port_valid = port.is_none_or(|port| {
        port.bytes().all(|byte| byte.is_ascii_digit())
            && !port.starts_with('0')
            && port.parse::<u16>().is_ok_and(|port| port != default)
    });
    (port_valid && domain(host)).then_some(host)
}

/// Whether `text` is a domain name in lowercase ASCII: labels of 1 to 63 letters, digits, and hyphens, with no hyphen
/// at an end, and at most 253 bytes.
pub(crate) fn domain(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Refuses a new display name or passkey name: one that is empty, longer than [`NAME_BYTES_MAX`], or that fails the
/// [text check](crate::text::check).
pub(crate) fn name_valid(name: &str) -> Result<(), Error> {
    name_bounded(name)?;
    text::check(name).map_err(|_| Error::Name)
}

/// Refuses a stored display name that is empty or longer than [`NAME_BYTES_MAX`]. The text check ran before the write.
/// A server with earlier Unicode tables can refuse a character of the name, and the account still recovers there.
pub(crate) fn name_bounded(name: &str) -> Result<(), Error> {
    (1..=NAME_BYTES_MAX).contains(&name.len()).ok_or(Error::Name)
}

/// Refuses the stored name of a passkey that is longer than [`NAME_BYTES_MAX`]. A new passkey has the empty name.
fn name_length(name: &str) -> Result<(), Error> {
    (name.len() <= NAME_BYTES_MAX).ok_or(Error::Record)
}

/// The CBOR value of the integer `value`.
const fn int(value: i64) -> Value<'static> {
    if value >= 0 {
        Value::Unsigned(value.unsigned_abs())
    } else {
        Value::Negative(value.unsigned_abs() - 1)
    }
}

/// The cause of a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The relying party ID or the origin of [`RelyingParty::new`] is not valid, or the authenticator data has the
    /// hash of another relying party ID.
    RelyingParty,
    /// A name is empty or longer than its limit, [`NAME_BYTES_MAX`] or
    /// [`ACCOUNT_NAME_BYTES_MAX`](crate::account::ACCOUNT_NAME_BYTES_MAX), an account name has a byte outside its form
    /// ([`Name`]), or a new display name or passkey name fails the [text check](crate::text::check).
    Name,
    /// Another account holds the account name. Choose another one.
    Taken,
    /// The account has no account record in the directory ([`crate::account::Account`]).
    Account,
    /// The response is not in the forms of WebAuthn Level 3.
    Malformed,
    /// The challenge is not the challenge of the ceremony, or the pending record ended.
    Challenge,
    /// The origin of `clientDataJSON` is not the origin of the site or one of its related origins.
    Origin,
    /// The ceremony ran in a frame of another origin.
    CrossOrigin,
    /// The authenticator did not report the presence of the user.
    UserPresence,
    /// The authenticator did not verify the user.
    UserVerification,
    /// The credential key has an algorithm outside the profile ([`ALGORITHMS`], Ed25519, and ESP256).
    Algorithm,
    /// The authority retired the primitive of the algorithm of the passkey ([`crate::retire`]). Sign in with a passkey
    /// of an accepted algorithm, or recover with the recovery code, which installs one.
    Retired(Primitive),
    /// The credential key is not a valid key of its algorithm.
    Key,
    /// The credential ID is too long, or the response and the authenticator data have two IDs.
    CredentialId,
    /// The `credProps` extension reports a credential that is not discoverable.
    NotDiscoverable,
    /// The account has [`CREDENTIALS_MAX`] passkeys, or [`LINKS_MAX`](crate::account::LINKS_MAX) provider links.
    Full,
    /// The store has no record of the credential of an assertion, or the assertion names another user handle.
    Credential,
    /// A removal ended the passkey of an assertion ([`RelyingParty::remove`]), or an erasure ended its account
    /// ([`Records::erase`](crate::account::Records::erase)), so the server never accepts it again. Tell the provider to
    /// forget it.
    Removed,
    /// The signature of an assertion does not verify with the key of its credential.
    Signature,
    /// A record has no valid form.
    Record,
    /// The time reading has no bound, or a time overflows.
    Time(TimeError),
    /// The commit driver gave no value.
    Driver(driver::Error),
    /// The proposal refuses.
    Transition(transition::Error),
    /// The session of the sign-in refuses.
    Session(session::Error),
    /// The change needs a fresh user verification of the account ([`Fresh`]): a [`Decision::SignUp`] or a
    /// [`Decision::First`] of an account that has a passkey, or a sign-in of another account.
    Fresh,
    /// No open invitation has the value or the challenge: the invitation ended, or an activation consumed it.
    Invitation,
    /// The recipient of the invitation has a passkey, so the invitation activates nothing.
    Activated,
    /// The current policy does not permit the action of the issuer of the invitation.
    Issuer,
    /// The lifetime of an invitation is zero or longer than
    /// [`INVITATION_LIFETIME_MAX`](crate::account::INVITATION_LIFETIME_MAX).
    Lifetime,
    /// The policy refuses the issue of an invitation.
    Authorization(authz::Refusal),
    /// The text is not a recovery code, or the account has no recovery code with the value: a recovery or a new code
    /// ended it, or it is the code of another account.
    Code,
    /// This build on this CPU cannot encode or decode a recovery code or a challenge with data-independent timing, as on
    /// an AArch64 target where rscodec cannot detect DIT. Build with `-C target-feature=+dit` for a CPU with DIT.
    Dit,
    /// No account links the provider identity of a sign-in. Offer a sign-up or a link: start again with that intent.
    Unlinked,
    /// An account links the provider identity, also the account of the link.
    Linked,
    /// The login transaction is for another purpose: a link given to a sign-in, or a sign-in given to a link. Start
    /// again with the intent of the request.
    Purpose,
}

crate::store::converts! {
    Error:
        Time(TimeError),
        Driver(driver::Error),
        Transition(transition::Error),
        Session(session::Error),
        Authorization(authz::Undecided),
}

impl Recover for Error {
    /// The recovery of the caller: start a new ceremony after [`Error::Challenge`], [`Error::Unlinked`], and
    /// [`Error::Purpose`], verify the user again after
    /// [`Error::Fresh`], forget the passkey after [`Error::Removed`], and the recovery of the proposal after
    /// [`Error::Transition`] and [`Error::Session`]. Refuse each other request.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Challenge | Self::Unlinked | Self::Purpose => Recovery::Restart,
            Self::Fresh => Recovery::Verify,
            Self::Removed => Recovery::Forget,
            Self::Transition(error) => error.recovery(),
            Self::Session(error) => error.recovery(),
            _ => Recovery::Refuse,
        }
    }

    fn cause(&self) -> Option<Cause> {
        match self {
            Self::Taken => Some(Cause::NameTaken),
            Self::Unlinked => Some(Cause::NoAccount),
            Self::Transition(error) => error.cause(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RelyingParty => f.write_str("the relying party ID or the origin is not valid"),
            Self::Name => f.write_str("a name is empty, too long, or not in its form"),
            Self::Taken => f.write_str("another account holds the name"),
            Self::Account => f.write_str("the account has no account record"),
            Self::Malformed => f.write_str("the response is not in the forms of WebAuthn Level 3"),
            Self::Challenge => f.write_str("the challenge is not the challenge of a pending ceremony"),
            Self::Origin => f.write_str("the origin of the response is not an origin of the site"),
            Self::CrossOrigin => f.write_str("the ceremony ran in a frame of another origin"),
            Self::UserPresence => f.write_str("the authenticator did not report the presence of the user"),
            Self::UserVerification => f.write_str("the authenticator did not verify the user"),
            Self::Algorithm => f.write_str("the credential key has an algorithm outside the profile"),
            Self::Retired(primitive) => write!(f, "the authority retired {primitive:?}, the algorithm of the passkey"),
            Self::Key => f.write_str("the credential key is not valid"),
            Self::CredentialId => f.write_str("the credential ID is too long or not consistent"),
            Self::NotDiscoverable => f.write_str("the credential is not discoverable"),
            Self::Full => f.write_str("the account has the most passkeys"),
            Self::Credential => f.write_str("the credential is not a passkey of the account"),
            Self::Removed => f.write_str("a removal or an erasure ended the passkey"),
            Self::Signature => f.write_str("the signature of the assertion does not verify"),
            Self::Record => f.write_str("a record has no valid form"),
            Self::Time(error) => write!(f, "the time reading gave no value: {error}"),
            Self::Driver(error) => write!(f, "the commit driver gave no value: {error}"),
            Self::Transition(error) => write!(f, "the proposal refuses: {error}"),
            Self::Session(error) => write!(f, "the session refuses: {error}"),
            Self::Fresh => f.write_str("the change needs a fresh user verification of the account"),
            Self::Invitation => f.write_str("no open invitation has the value"),
            Self::Activated => f.write_str("the recipient of the invitation has a passkey"),
            Self::Issuer => f.write_str("the policy does not permit the action of the issuer of the invitation"),
            Self::Lifetime => f.write_str("the lifetime of the invitation is not valid"),
            Self::Authorization(refusal) => write!(f, "the policy refuses the invitation: {refusal}"),
            Self::Code => f.write_str("the account has no recovery code with the value"),
            Self::Dit => {
                f.write_str("this CPU cannot handle a recovery code or a challenge with data-independent timing")
            }
            Self::Unlinked => f.write_str("no account links the provider identity"),
            Self::Linked => f.write_str("an account links the provider identity"),
            Self::Purpose => f.write_str("the login transaction is for another purpose"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

#[cfg(test)]
mod tests;
