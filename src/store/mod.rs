//! The storage contract: the primitives that a storage binding of the application implements, and its declaration.
//!
//! rsauthnz ships no storage backend. A binding implements [`Store`]: keyed reads of the current state, bounded reads
//! of one key prefix ([`Kind::prefix_bytes`]), one conditional atomic commit of a [`Proposal`], the store instance
//! number, and incremental expiry: a read of candidates that an index can serve, and a removal that checks each one
//! again. The outcome lookup [`Store::outcome`] reads the outcome record of the commit with a keyed read. The current
//! policy version of an owner is a record too ([`policy_key`]), so the commit checks it in the same atomic step. A
//! binding that supports restore also implements [`Journal`]: a durable append, a sync, and a read of the restore
//! journal. A binding that takes an authority export ([`crate::export`]) also implements [`Import`]: two writes into a
//! store that no start opened. The commit driver of the core orders the primitives. A binding executes them and decides
//! no step of the protocol.
//!
//! A [`Declaration`] states the isolation, what a crash can lose, the outcome retention, crash injection, restore
//! support, and the key, record, and commit bounds of a binding. [`Profile::new`] refuses a binding without an atomic
//! conditional commit over the complete dependency set, and the commit driver ([`driver::Driver::new`]) takes only a
//! [`Profile`].
//!
//! The commit takes a proposal, and no primitive writes state, audit, or an outcome record in another way. Thus
//! state changes cannot commit without their audit and their outcome record:
//!
//! ```
//! use rsauthnz::store::{Commit, Instance, Store};
//! use rsauthnz::transition::Proposal;
//!
//! async fn accept<S: Store>(store: &mut S, proposal: &Proposal, instance: Instance) -> Result<Commit, S::Error> {
//!     store.commit(proposal, instance).await
//! }
//! ```
//!
//! State changes alone do not make a commit:
//!
//! ```compile_fail,E0308
//! use rsauthnz::store::{Commit, Instance, Store};
//! use rsauthnz::transition::Change;
//!
//! async fn write<S: Store>(store: &mut S, changes: &[Change], instance: Instance) -> Result<Commit, S::Error> {
//!     store.commit(changes, instance).await
//! }
//! ```

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroUsize;
use core::time::Duration;

use crate::cbor::{self, Value};
use crate::crypto;
use crate::event::Event;
use crate::id::{Action, Authority, AuthorityVersion, Id, cost_to_cbor, permissions_to_cbor};
use crate::limits::Limits;
use crate::time::{Reading, ReadingSource, TimeError};
use crate::transition::{self, Cause, Change, Key, Operation, OperationId, Proposal, Recover, Recovery};

pub mod driver;
pub(crate) mod earlier;
pub mod journal;

/// The failure of an operation that reads the store: a refusal `R` of the module of the operation, or a failed read with
/// the error `S` of the binding. Each module names it `Failure<E>` with its own refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure<R, S> {
    /// The operation refused.
    Refused(R),
    /// A read failed. It is a crash of the binding: start the driver again.
    Store(S),
}

impl<R: Recover, S> Recover for Failure<R, S> {
    /// The recovery of the refusal, and [`Recovery::Wait`] after a failed read: nothing committed.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Refused(error) => error.recovery(),
            Self::Store(_) => Recovery::Wait,
        }
    }

    fn cause(&self) -> Option<Cause> {
        match self {
            Self::Refused(error) => error.cause(),
            Self::Store(_) => None,
        }
    }
}

impl<R, S> From<R> for Failure<R, S> {
    fn from(error: R) -> Self {
        Self::Refused(error)
    }
}

/// For each variant of an error that holds its cause, the conversion of the cause into the error and into its
/// [`Failure`], and of the [`Failure`] of the cause, so `?` converts each one.
macro_rules! converts {
    ($error:ident<E>: $($variant:ident($cause:ty)),+ $(,)?) => {$(
        impl<E> From<$cause> for $error<E> {
            fn from(cause: $cause) -> Self {
                Self::$variant(cause)
            }
        }
    )+};
    ($error:ident: $($variant:ident($cause:ty)),+ $(,)?) => {$(
        impl From<$cause> for $error {
            fn from(cause: $cause) -> Self {
                Self::$variant(cause.into())
            }
        }

        #[doc(hidden)]
        impl<S> From<$cause> for $crate::store::Failure<$error, S> {
            fn from(cause: $cause) -> Self {
                Self::Refused(cause.into())
            }
        }

        #[doc(hidden)]
        impl<S> From<$crate::store::Failure<$cause, S>> for $crate::store::Failure<$error, S> {
            fn from(failure: $crate::store::Failure<$cause, S>) -> Self {
                match failure {
                    $crate::store::Failure::Refused(cause) => Self::Refused(cause.into()),
                    $crate::store::Failure::Store(error) => Self::Store(error),
                }
            }
        }
    )+};
}
pub(crate) use converts;

impl<R: fmt::Display, S: fmt::Display> fmt::Display for Failure<R, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(error) => error.fmt(f),
            Self::Store(error) => write!(f, "the store failed: {error}"),
        }
    }
}

impl<R: core::error::Error, S: core::error::Error> core::error::Error for Failure<R, S> {}

/// The first item of the CBOR form of an audit record. Its number changes with the form.
const AUDIT_FORM: &str = "rsauthnz.store.audit.7";

/// The kind of a record in the store. The first byte of the key of a record names its kind ([`Kind::key`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Kind {
    /// A credential: a passkey, a CLI credential, or the credential of a workload or an agent.
    Credential = 1,
    /// The record of an issuer-subject pair of an external identity provider: the account that links it, and its user
    /// handle ([`crate::account::Link`]). Its key holds a tag of the relying party, the issuer, and the subject under
    /// [`Keys::names`](crate::passkey::Keys::names), so one pair names one account. The pair is the owner of its turn, so
    /// two accounts never link one pair at one time, and a pair can name another account after an unlink.
    ProviderLink = 2,
    /// A pending passkey registration ceremony. Its consumption pays for an anchor.
    Registration = 3,
    /// A pending sign-in challenge, or the challenge of the next call of a CLI ([`crate::cli`]). Its consumption pays
    /// for no anchor.
    SignIn = 4,
    /// A pending login transaction of an external identity provider. Its consumption pays for an anchor.
    Login = 5,
    /// A pending enrollment request of a CLI. Its consumption pays for an anchor.
    CliEnrollment = 6,
    /// An invitation value. Its consumption pays for an anchor.
    Invitation = 7,
    /// A session family and its current generation. A restore ends each family, so no journal entry records its renewals
    /// or its end.
    Session = 8,
    /// A recovery value. Its consumption pays for an anchor.
    Recovery = 9,
    /// A bootstrap value of an authority. Its consumption pays for an anchor.
    Bootstrap = 10,
    /// An administrator binding of an authority. It ends with its CLI credential, so expiry removes it.
    Administrator = 11,
    /// An agent identity. The identity of a child ends with its grant, and each other one has no end.
    Agent = 12,
    /// A grant and its current revision. The last use of the grant and the entry of its agent under the owner follow
    /// the key of the grant, so one range read gives the agents of an owner ([`crate::grant::Grants::list`]).
    Grant = 13,
    /// A pending approval instance, a one-use approval of an operation, or a slot of the pending instances of an agent
    /// ([`crate::approval`]). Its consumption pays for no anchor, so a restore ends each record of the kind.
    Approval = 14,
    /// The replay record of a passkey sign-in challenge or a completed provider logout.
    Replay = 15,
    /// The replay floor of the store. Each replay insert reads it.
    ReplayFloor = 16,
    /// The outcome record of a commit ([`outcome_record`]). Its key is the operation identity.
    Outcome = 18,
    /// An effect intent that the application did not end yet ([`intent_records`]).
    Intent = 19,
    /// The current policy version of an owner ([`policy_key`]). A policy change is a commit that writes it.
    Policy = 20,
    /// The journal mark of the store: the low-water mark of its state, whether a restore made the state, the number
    /// of its write, and the completions that a restore still owes. The commit driver writes it, and it has no end.
    Mark = 21,
    /// The record of a local authority ([`crate::local`]): its host grant, its issuer key, and the log of its bootstrap
    /// values. Only an issue of a bootstrap value writes it, and it has no end.
    Local = 22,
    /// An issuer of workload credentials: its authority, its current key and its previous key, its audiences, and its
    /// ceiling ([`workload::Issuer`](crate::workload::Issuer)).
    Issuer = 23,
    /// The registration of a workload: its identifier, its registered proof key, and its generation
    /// ([`workload::Registration`](crate::workload::Registration)).
    Workload = 24,
    /// The removal mark of a passkey: a removal ended it, so a sign-in with it answers
    /// [`Recovery::Forget`]. Its key holds the identifier of the credential key,
    /// and it ends after [`REMOVAL_MARK_LIFETIME`](crate::account::REMOVAL_MARK_LIFETIME).
    Removal = 25,
    /// A durable recovery or enrollment revision of an account, whose last one an erasure writes, or a pending deletion
    /// of the records of an ended revision ([`crate::account::Records`]).
    AccountState = 26,
    /// A pending enrollment request of an agent, or a pairing offer of an owner ([`crate::agent`]). Its consumption pays
    /// for no anchor.
    AgentEnrollment = 27,
    /// The replay record of one accepted HTTP message signature of an agent ([`crate::httpsig`]). Its key is
    /// [`Insert::key`], and [`Declaration::signatures`] bounds the records of this kind.
    Signature = 28,
    /// The turn of one owner of anchors, an account or an authority: the anchor change that holds it, and the phase of
    /// that change. The commit driver writes it, so the anchor changes of one owner run one at a time across servers.
    Turn = 29,
    /// The dead version of a key that can name a record again, such as the grant of one agent or a passkey
    /// ([`ended_key`]). The commit that ends the key writes it, and the commit that creates the key again compares
    /// it, so no new record of the key is at or below a dead version that journal replay ends.
    Ended = 30,
    /// An authorization code of the bearer bridge ([`crate::bridge`]), and after its exchange the mark of its use until
    /// its end. Its consumption pays for no anchor.
    BridgeCode = 31,
    /// The name record of an account in the directory ([`crate::account::Name`]): the account that its name finds. Its
    /// key holds a tag of the relying party and the name under [`Keys::names`](crate::passkey::Keys::names), so it can
    /// name a record again, for another account after a rename. It is an anchor of the account, and a rename consumes it:
    /// its consumption pays for the new name.
    Name = 32,
    /// The account record of an account in the directory ([`crate::account::Account`]): its user handle, its name, and
    /// its display name. It is an
    /// anchor of the account, and its absence shows that the account has no name.
    Account = 33,
    /// A record of a site ([`crate::auth`]). The check record has a value that the site secret derives, and the issuer
    /// record names each issuer key ([`crate::auth::issuer`]). A server whose secret or issuer key differs refuses to
    /// start. After a move whose site secret stayed behind, another record keeps the sealed key of the names
    /// ([`names_key`](crate::auth::names_key)). The stream record of a receiver of security events ([`crate::event`]) has
    /// its configuration and its place in the audit log. The head of the log of receipts ([`crate::receipt`]) has the
    /// place of the last append in the audit log, the hashes of the tiles that are not complete, and the last checkpoint.
    Site = 34,
    /// The retired set of an authority ([`crate::retire`]): each retired signature primitive and its time of
    /// compromise. It is an anchor of the authority, so a restore keeps it, and it has no end.
    Retired = 35,
    /// The refresh family of a client agent of the bearer bridge ([`crate::bridge`]): the generation of its current
    /// refresh token. It ends at the grant deadline. Each refresh consumes the current token, and the
    /// consumption pays for no anchor, so a restore ends each family.
    BridgeRefresh = 36,
    /// A reference access token of the bearer bridge ([`crate::bridge::Format::Reference`]): the claims of the token at the
    /// digest of its handle, until its end. It is not one-use, so a restore keeps it, and introspection reads the current
    /// grant.
    BridgeToken = 37,
    /// The sum of the charges of one window of the budget of one permission of a grant ([`crate::grant::Budget`]). Each
    /// commit that charges the budget reads it at its version, or its absence, and writes the new sum. It ends with its
    /// window, and it is not an anchor, so a restore can give a lower sum: the replay floor then refuses each window
    /// that started before it.
    Budget = 38,
    /// A provider link in the sign-in methods of an account ([`crate::account::Link`]): the issuer and the subject. Its
    /// key starts with the prefix of the method generation of the account, as a passkey does, so a full recovery ends
    /// it. It is an anchor of the account, and it has no end.
    AccountLink = 39,
    /// The hold of the budget of one operation whose effect commits in a store of the application
    /// ([`crate::grant::hold`]): its facts, the record of the window that it counts in, and its settlement. Its key holds
    /// a digest of the operation identity. An open hold has no end, and a settled one ends after the outcome retention. It
    /// is not an anchor, so a restore can lose it or give an earlier settlement: the replay floor then refuses each charge
    /// of its window.
    Hold = 40,
    /// The entry of one open hold under the grant of its agent ([`crate::grant::hold`]), with the data of its
    /// [`Kind::Hold`] record. Its key holds the 32 bytes of the key of the grant and the 32 bytes of the key of the hold,
    /// so one range gives the open holds of an agent, of an owner, or of the site. It has no end: the settlement of the
    /// hold removes it. It is not an anchor.
    OpenHold = 41,
    /// The sealed credentials of one provider link. A refresh reservation has no credentials.
    ProviderTokens = 42,
    /// A provider session entry has the version and deadline of its family. Its key ends in the family key bytes.
    /// A logout in progress has no family suffix. Its record holds the token digest until completion or expiry. A restore
    /// ends each record of the kind, with the sessions.
    ProviderSession = 43,
    /// A record of a stored policy, such as a relation tuple of `rsauthnz-policy`: a relation of one principal to one
    /// resource, or the resources that one resource names under one relation. A decision reads it by its key
    /// ([`Policy::step`](crate::authz::Policy::step)). Its key can name a record again after a removal. It is not an
    /// anchor, so a restore keeps no record of the kind from after its snapshot, and brings back no removed one.
    Tuple = 44,
    /// The audit record of a commit ([`audit_record`]). Its key is the position of the commit in the audit log: the
    /// store instance number and a number, eight big-endian bytes each, then the operation identity ([`audit_key`]).
    Audit = 45,
    /// A complete tile of the log of receipts ([`crate::receipt`]): 256 hashes of its tree side by side. Its key holds
    /// the level and the index of the tile, four and eight big-endian bytes. An append writes it once, and it ends
    /// after each audit record that it covers. The head of the log is a [`Kind::Site`] record.
    Tile = 46,
    /// One committed change of the access of an account ([`crate::account::Activity`]), until
    /// [`ACTIVITY_LIFETIME`](crate::account::ACTIVITY_LIFETIME) or the erasure of the account. Its key holds the digest
    /// of the account and the complement of the time, so one range gives the newest change of an account first. It is not
    /// an anchor.
    Activity = 47,
    /// A short secret of an enrolled agent ([`crate::grant::SECRET_CHARS`]): the evidence that it gives, until its end.
    /// Its key holds the digest of the secret. It is not one-use, and a restore ends each record of the kind.
    AgentSecret = 48,
}

/// What the consumption of a one-use record pays for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pays {
    /// An anchor, such as the passkey of an enrollment. The restore journal records the consumption, and a restore
    /// completes it when it is in doubt.
    Anchor,
    /// No anchor. The consumption has no journal entry, and a restore ends each pending record of the kind.
    Nothing,
}

impl Kind {
    /// Each kind, in the order of its number.
    pub const ALL: [Self; 47] = [
        Self::Credential,
        Self::ProviderLink,
        Self::Registration,
        Self::SignIn,
        Self::Login,
        Self::CliEnrollment,
        Self::Invitation,
        Self::Session,
        Self::Recovery,
        Self::Bootstrap,
        Self::Administrator,
        Self::Agent,
        Self::Grant,
        Self::Approval,
        Self::Replay,
        Self::ReplayFloor,
        Self::Outcome,
        Self::Intent,
        Self::Policy,
        Self::Mark,
        Self::Local,
        Self::Issuer,
        Self::Workload,
        Self::Removal,
        Self::AccountState,
        Self::AgentEnrollment,
        Self::Signature,
        Self::Turn,
        Self::Ended,
        Self::BridgeCode,
        Self::Name,
        Self::Account,
        Self::Site,
        Self::Retired,
        Self::BridgeRefresh,
        Self::BridgeToken,
        Self::Budget,
        Self::AccountLink,
        Self::Hold,
        Self::OpenHold,
        Self::ProviderTokens,
        Self::ProviderSession,
        Self::Tuple,
        Self::Audit,
        Self::Tile,
        Self::Activity,
        Self::AgentSecret,
    ];

    /// What the consumption of a record of this kind pays for, or `None` for a kind that is not one-use.
    #[must_use]
    pub const fn consumption(&self) -> Option<Pays> {
        match self {
            Self::Registration
            | Self::Login
            | Self::CliEnrollment
            | Self::Invitation
            | Self::Recovery
            | Self::Bootstrap
            | Self::Name => Some(Pays::Anchor),
            Self::SignIn | Self::Approval | Self::AgentEnrollment | Self::BridgeCode | Self::BridgeRefresh => {
                Some(Pays::Nothing)
            }
            Self::Credential
            | Self::ProviderLink
            | Self::Session
            | Self::Administrator
            | Self::Agent
            | Self::Grant
            | Self::Replay
            | Self::ReplayFloor
            | Self::Outcome
            | Self::Intent
            | Self::Policy
            | Self::Mark
            | Self::Local
            | Self::Issuer
            | Self::Workload
            | Self::Removal
            | Self::AccountState
            | Self::Signature
            | Self::Turn
            | Self::Ended
            | Self::Account
            | Self::Site
            | Self::Retired
            | Self::BridgeToken
            | Self::Budget
            | Self::AccountLink
            | Self::Hold
            | Self::OpenHold
            | Self::ProviderTokens
            | Self::ProviderSession
            | Self::Tuple
            | Self::Audit
            | Self::Tile
            | Self::Activity
            | Self::AgentSecret => None,
        }
    }

    /// Whether a restore ends each record of this kind: a pending one-use value that pays for no anchor, a browser
    /// session, and a short secret of an agent. So no commit writes a journal entry for its end. The restore finds each
    /// record by its end ([`Store::candidates`]), so each write of such a kind has one. An import
    /// ([`driver::Driver::import`]) has each commit of its source, and it keeps each session.
    #[must_use]
    pub const fn lapses(&self) -> bool {
        matches!(self.consumption(), Some(Pays::Nothing))
            || matches!(self, Self::Session | Self::ProviderSession | Self::AgentSecret)
    }

    /// Whether a key of this kind can name a record again after a commit ended it, such as the grant of one agent by
    /// one owner. Journal replay ends each version of a key at or below its dead version, so the commit driver checks a
    /// new record of such a kind, and of each anchor, against the dead-version record of its key ([`Kind::Ended`]).
    /// The keys of the other kinds hold fresh random bytes or a fresh counter value, or a restore ends each record of the
    /// kind with no journal entry ([`Self::lapses`]).
    #[must_use]
    pub const fn repeats(&self) -> bool {
        matches!(
            self,
            Self::Grant | Self::Agent | Self::Name | Self::Account | Self::ProviderTokens | Self::Tuple
        )
    }

    /// Whether the end of a record of this kind writes the dead-version record of its key ([`Kind::Ended`]): a kind
    /// that [`Kind::repeats`], or a kind of an anchor.
    #[must_use]
    pub const fn marks(&self) -> bool {
        self.repeats()
            || matches!(
                self,
                Self::Credential
                    | Self::ProviderLink
                    | Self::AccountLink
                    | Self::Recovery
                    | Self::Administrator
                    | Self::AccountState
                    | Self::Retired
            )
    }

    /// Whether a record of this kind can have an end, so that expiry can remove it. An expiry pass makes no call for
    /// the other kinds, and a write of a record of another kind has no end.
    #[must_use]
    pub const fn ends(&self) -> bool {
        !matches!(
            self,
            Self::ProviderLink
                | Self::AccountLink
                | Self::ProviderTokens
                | Self::ReplayFloor
                | Self::Intent
                | Self::Policy
                | Self::Mark
                | Self::Local
                | Self::Issuer
                | Self::Workload
                | Self::AccountState
                | Self::Turn
                | Self::Ended
                | Self::Name
                | Self::Account
                | Self::Site
                | Self::Retired
                | Self::OpenHold
        )
    }

    /// The bytes of the shortest key prefix of this kind that the core reads with [`Store::range`], the byte of the kind
    /// included, or `None` for a kind that the core reads with no range. No range of the core reads a shorter prefix, so
    /// a binding that keeps the records of each prefix of this length together, such as in one partition, serves each
    /// range from one place:
    ///
    /// - 33 bytes: the passkeys and the CLI devices of an account ([`Kind::Credential`]), the provider links of an
    ///   account ([`Kind::AccountLink`]), its provider grants ([`Kind::ProviderTokens`]), the sessions of a provider
    ///   subject or session ID ([`Kind::ProviderSession`]), the revisions of an account and the pending deletions of a
    ///   site ([`Kind::AccountState`]), the administrator bindings of an authority ([`Kind::Administrator`]), and the
    ///   activity of an account ([`Kind::Activity`]).
    /// - 17 bytes: the agents and the grants of an owner ([`Kind::Grant`]) and the sessions of an account
    ///   ([`Kind::Session`]).
    /// - 1 byte, the whole kind: the effect intents at a start ([`Kind::Intent`]), the owner turns at a move of the mark
    ///   ([`Kind::Turn`]), and the issuers and workloads of a trust snapshot ([`Kind::Issuer`], [`Kind::Workload`]).
    ///   These reads are rare, so a binding can also serve them from each place in turn. The open holds of the site
    ///   ([`Kind::OpenHold`]) at a policy lookup: the application settles each hold, so the kind is small, and a
    ///   revocation reads the longer prefix of an owner (17 bytes) or a grant (33 bytes).
    ///   The audit log ([`Kind::Audit`]), in the order of its commits ([`settled`], [`expire`]). A receipt
    ///   ([`crate::receipt`]) reads the longer prefix of one position (17 bytes).
    ///
    /// A longer prefix of a kind starts with its shortest one, such as the bindings of one administrator (65 bytes) or
    /// the intents of one operation. Three rare operations read a kind whole, with the prefix of its byte alone: an authority
    /// export ([`crate::export::Exporter`]), the replacement of a lost site secret
    /// ([`replace_lost_keys`](crate::auth::Builder::replace_lost_keys)), and an upgrade ([`driver::Driver::upgrade`]). Only
    /// the upgrade runs while the servers serve.
    #[must_use]
    pub const fn prefix_bytes(&self) -> Option<usize> {
        match self {
            Self::Credential
            | Self::AccountLink
            | Self::AccountState
            | Self::Administrator
            | Self::ProviderTokens
            | Self::ProviderSession
            | Self::Activity => Some(33),
            Self::Grant | Self::Session => Some(17),
            Self::Intent | Self::Turn | Self::Issuer | Self::Workload | Self::OpenHold | Self::Audit => Some(1),
            Self::ProviderLink
            | Self::Registration
            | Self::SignIn
            | Self::Login
            | Self::CliEnrollment
            | Self::Invitation
            | Self::Recovery
            | Self::Bootstrap
            | Self::Agent
            | Self::Approval
            | Self::Replay
            | Self::ReplayFloor
            | Self::Outcome
            | Self::Policy
            | Self::Mark
            | Self::Local
            | Self::Removal
            | Self::AgentEnrollment
            | Self::Signature
            | Self::Ended
            | Self::BridgeCode
            | Self::BridgeRefresh
            | Self::BridgeToken
            | Self::Budget
            | Self::Name
            | Self::Account
            | Self::Site
            | Self::Retired
            | Self::Hold
            | Self::Tuple
            | Self::Tile
            | Self::AgentSecret => None,
        }
    }

    /// The key of the record `id` of this kind: the number of the kind, then `id`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`transition::Error::Key`] if `id` is longer than [`Key::BYTES_MAX`] minus one bytes.
    pub fn key(self, id: &[u8]) -> Result<Key, transition::Error> {
        // The kind is the first byte of the key. The check comes before the copy.
        (id.len() < Key::BYTES_MAX).ok_or(transition::Error::Key)?;
        let mut bytes = Vec::with_capacity(id.len() + 1);
        bytes.push(self as u8);
        bytes.extend_from_slice(id);
        Key::new(&bytes)
    }

    /// The key of this kind with the SHA-256 digest of the canonical CBOR form of the array `form`: 33 bytes. The
    /// digest keeps the key short, because a part of the form, such as an identifier, can be longer than a key. Start
    /// `form` with the name of the record form, so the records of two forms never share a key.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One encode and one SHA-256 digest.
    ///
    /// # Errors
    ///
    /// The error of the encoder for a form with no encoding: a map with two equal keys, or a simple value with none.
    pub fn digest(self, form: &[Value<'_>]) -> Result<Key, cbor::Error> {
        let form = cbor::encode(&Value::Array(form.to_vec()), Limits::FORM)?;
        Ok(self.hash_key(&crypto::sha256(&form)))
    }

    /// The key of [`Self::digest`] for a record form of this crate, which holds typed values only.
    pub(crate) fn form_key<'a>(self, form: impl Into<Vec<Value<'a>>>) -> Key {
        self.hash_key(&crypto::sha256(&cbor::form(form)))
    }

    /// The key of this kind with `hash`, a digest or a random value: 33 bytes.
    pub(crate) fn hash_key(self, hash: &[u8; 32]) -> Key {
        self.key(hash).expect("a key of 33 bytes is valid")
    }

    /// The kind of the record `key`, or `None` for a key that [`Kind::key`] did not make.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn of(key: &Key) -> Option<Self> {
        let tag = *key.as_bytes().first()?;
        Self::ALL.into_iter().find(|kind| *kind as u8 == tag)
    }
}

/// The prefix `id` of `kind` for a range read ([`Store::range`]). Each range of the core reads a prefix that this
/// function makes, so no range reads a prefix shorter than [`Kind::prefix_bytes`] publishes.
pub(crate) fn prefix(kind: Kind, id: &[u8]) -> Key {
    assert!(
        kind.prefix_bytes()
            .is_some_and(|bytes| id.len().saturating_add(1) >= bytes),
        "the core reads a range only of a published prefix"
    );
    kind.key(id).expect("a prefix of at most 65 bytes is a valid key")
}

/// The store instance number. Each start writes a new one, and each commit compares it, so a commit from an earlier
/// instance refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instance(pub u64);

/// The sequence of a journal entry. The first entry has sequence 1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sequence(pub u64);

/// A durable entry of the restore journal.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// The sequence.
    pub sequence: Sequence,
    /// The bytes of the entry. They hold record forms, which can hold a credential, so `Debug` shows only their length.
    pub data: Box<[u8]>,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("sequence", &self.sequence)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// The current state of one record.
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    /// The version.
    pub version: AuthorityVersion,
    /// The end of the record, from [`Change::Write`].
    pub end: Option<Duration>,
    /// The record form. It can hold a secret, so `Debug` shows only its length.
    pub data: Box<[u8]>,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("version", &self.version)
            .field("end", &self.end)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// The declared capacity of the replay records of HTTP message signatures ([`Kind::Signature`]). When a new record of
/// an insert or a commit does not fit, the atomic step first removes one ended record of its share, or of its shard
/// ([`reclaim`]). An insert or a commit that still does not fit refuses ([`Inserted::Full`], [`Commit::Full`]), and the
/// binding never removes a live record to make space. The share bounds the records of one agent key in one audience, so
/// one agent cannot fill the capacity.
///
/// The count has `shards` parts. Each shard admits up to [`Capacity::shard_max`] records.
/// All records of one share fall in one shard ([`Capacity::shard`]). A shard can refuse an insert while another has room.
/// A snapshot from a larger capacity can exceed a limit after restore. New records must fit both limits of their destination.
/// A store that serializes its writes can declare one shard for the whole store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Capacity {
    /// The most records of the kind in the store.
    pub records_max: usize,
    /// The most records of one share ([`share`]). At least one, and at most [`Capacity::shard_max`].
    pub share_max: usize,
    /// The parts of the count.
    pub shards: NonZeroUsize,
}

impl Default for Capacity {
    /// 1,048,576 records in 64 shards, with at most 4,096 for one share.
    fn default() -> Self {
        Self {
            records_max: 1 << 20,
            share_max: 4_096,
            shards: const { NonZeroUsize::new(64).expect("not zero") },
        }
    }
}

impl Capacity {
    /// The most records of one shard: `records_max` divided by `shards`, rounded down.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn shard_max(&self) -> usize {
        self.records_max / self.shards.get()
    }

    /// The shard of the share of `key`, a key of [`Kind::Signature`]: the first eight bytes of the digest of its share,
    /// as a big-endian number, modulo `shards`. `None` for a key of another kind.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn shard(&self, key: &Key) -> Option<usize> {
        let digest: [u8; 8] = share(key)?.get(1..9)?.try_into().ok()?;
        let shards = u64::try_from(self.shards.get()).ok()?;
        usize::try_from(u64::from_be_bytes(digest) % shards).ok()
    }

    /// Whether one more record fits a shard that holds `records` records of the kind, `share` of them in the share of
    /// the new record.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn admits(&self, records: usize, share: usize) -> bool {
        records < self.shard_max() && share < self.share_max
    }
}

/// The bytes of the share of a key of [`Kind::Signature`]: the number of the kind and the digest of the share.
const SHARE_BYTES: usize = 33;

/// The share of `key`, a key of [`Kind::Signature`]: its first 33 bytes, the same for each signature of one agent key in
/// one audience. `None` for a key of another kind.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn share(key: &Key) -> Option<&[u8]> {
    (Kind::of(key) == Some(Kind::Signature))
        .then(|| key.as_bytes().get(..SHARE_BYTES))
        .flatten()
}

/// Where the atomic step of an insert or a commit reclaims room for a new record of [`Kind::Signature`] that does not
/// fit ([`Capacity::admits`]), when the count of its shard is `records` and the count of its share is `share`: in its
/// share when the share is full, else in its shard, or `None` when the record fits. The step removes one ended record
/// there, the one with the earliest end, and counts again. A record has ended when its end is before the clock of the
/// binding in that step: the earliest time of its reading with [`Clock::Step`], or its clock record with
/// [`Clock::Record`]. A reading with no bound ends no record. The step checks [`Capacity::admits`] with the counts
/// after the proposed removal. If one removal cannot make room, the step refuses and keeps every record.
/// A binding with a finite transaction size reserves room for the removal.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub const fn reclaim(capacity: &Capacity, records: usize, share: usize) -> Option<Reclaim> {
    if share >= capacity.share_max {
        Some(Reclaim::Share)
    } else if records >= capacity.shard_max() {
        Some(Reclaim::Shard)
    } else {
        None
    }
}

/// The records from which a step removes one ended record to make room ([`reclaim`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reclaim {
    /// The share of the new record is full: an ended record of the share.
    Share,
    /// The shard of the new record is full: an ended record of the shard, of any share.
    Shard,
}

/// The key of the replay floor record ([`Kind::ReplayFloor`]), which the commit driver writes at each start and each
/// restore. [`Store::insert_replay`] reads it.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn floor_key() -> Key {
    Kind::ReplayFloor.key(&[]).expect("a key of one byte is valid")
}

/// The insert of the replay record of one HTTP message signature or one DPoP proof ([`Store::insert_replay`]). Its key
/// is the replay identity: the digest of the share, which names the replay scope and the key of the agent or the
/// client, and the digest of the nonce or the `jti`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insert {
    key: Key,
    end: Duration,
    deadline: Duration,
    origin: Duration,
}

impl Insert {
    /// The insert of the replay identity of `share` and `nonce`, two SHA-256 digests. Its record ends at `end`, and it
    /// inserts only before `deadline`. `origin` is the earliest time at which the signature can have been created: its
    /// `created` less the skew of an agent. [`crate::httpsig`] makes each insert of a verifier.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn new(share: &[u8; 32], nonce: &[u8; 32], end: Duration, deadline: Duration, origin: Duration) -> Self {
        let key = Kind::Signature
            .key(&[&share[..], nonce].concat())
            .expect("a key of 65 bytes is valid");
        Self {
            key,
            end,
            deadline,
            origin,
        }
    }

    /// The key of the record: a key of [`Kind::Signature`].
    #[must_use]
    pub const fn key(&self) -> &Key {
        &self.key
    }

    /// The share of the key ([`share`]).
    #[must_use]
    pub fn share(&self) -> &[u8] {
        share(&self.key).expect("the key of an insert is a key of a signature")
    }

    /// The earliest time at which the signature can have been created: its `created` less the skew of an agent.
    #[must_use]
    pub const fn origin(&self) -> Duration {
        self.origin
    }

    /// The time before which the reading of the clock of the binding must be: the `expires` of the signature plus the
    /// skew of an agent.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// The record that the insert writes: no data, and the end of its retention.
    #[must_use]
    pub fn record(&self) -> Record {
        Record {
            version: written_once("signature"),
            end: Some(self.end),
            data: Box::default(),
        }
    }

    /// Whether the replay floor record `floor` admits the signature at the store instance number `instance`: the floor
    /// names `instance`, and the signature was created after the time of the floor. A floor of an earlier instance admits
    /// no signature, so no insert lands between a start and the write of its floor. An upgrade names the next instance
    /// before its start, so the floor also admits a signature in the instance before it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One decode of the floor record.
    #[must_use]
    pub fn admits(&self, floor: Option<&Record>, instance: Instance) -> bool {
        floor
            .and_then(|record| driver::record::Floor::read(&record.data))
            .filter(|floor| floor.serves(instance))
            .and_then(|floor| floor.end())
            .is_some_and(|end| self.origin > end)
    }
}

/// The result of a replay insert ([`Store::insert_replay`]). Each result except `Accepted` writes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Inserted {
    /// The binding wrote the record.
    Accepted,
    /// The store confirmed that contention aborted this attempt before it wrote anything. The binding can keep serving.
    Conflict,
    /// The store has no replay floor of its current instance, or the signature was created before the time of the
    /// floor ([`Insert::admits`]).
    Floor,
    /// A record has the key: the signature is a repetition.
    Present,
    /// The record does not fit [`Capacity::admits`], and one ended record cannot make room ([`reclaim`]).
    Full,
    /// The reading of the clock of the binding can be at or after the deadline, or has no bound ([`expired`]).
    Expired,
}

/// Whether a commit with the deadline `deadline` refuses at the reading `now` of the clock of the binding: `now` can be
/// at or after the deadline, or it has no bound. A commit with no deadline never expires. A binding calls it in the
/// atomic step of its commit ([`Store::commit`]).
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn expired(deadline: Option<Duration>, now: Reading) -> bool {
    deadline.is_some_and(|deadline| !now.latest().is_ok_and(|latest| latest < deadline))
}

/// The result of a conditional commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Commit {
    /// Each dependency held, and the commit wrote the changes, the audit, the intents, and the outcome record.
    Accepted,
    /// A dependency changed. The commit wrote nothing.
    Conflict,
    /// A newer instance owns the store. This request wrote nothing. Stop this writer.
    Superseded,
    /// A new record of [`Kind::Signature`] does not fit [`Declaration::signatures`], and one ended record cannot make
    /// room ([`reclaim`]). The commit makes no changes.
    Full,
    /// The proposal has a deadline, and the reading of the clock of the binding at the commit can be at or after it, or
    /// has no bound ([`expired`]). The commit wrote nothing.
    Expired,
    /// The store has an outcome record of the operation identity ([`outcome_of`]), so the commit wrote nothing. The
    /// commit driver answers the proposal from the record: the receipt of the first commit for the same request, and
    /// [`Error::Reuse`](crate::transition::Error::Reuse) for another one.
    Recorded(Operation),
}

/// The primitives of a storage binding. Each one executes one bounded effect. An error of a primitive is a crash: the
/// binding stops serving, does not retry it, and serves again only after a start. The commit driver orders the
/// primitives.
///
/// A method returns a future, and the core runs no executor. A binding that does no I/O gives futures that are ready
/// at once. A binding with asynchronous I/O awaits it in its futures. A caller that is generic over `Store` and needs
/// `Send` futures names its concrete binding: return-type notation (`S: Store<commit(..): Send>`) is not stable on
/// the pinned toolchain.
pub trait Store {
    /// The cause of a failed primitive.
    type Error: core::error::Error + Send + Sync + 'static;

    /// The declaration of the binding.
    fn declaration(&self) -> Declaration;

    /// Writes the next store instance number durably, before reconciliation, and gives it: one more than the installed
    /// number, and than `after`. An import gives the number of its source in `after`, so each position of the source in
    /// the audit log stays before each later one. Each other start gives `Instance(0)`. Keep the number where a
    /// restore cannot lower it, for example in the failure domain of the journal: a restored lower number lets a
    /// delayed commit of the abandoned history land.
    fn start(&mut self, after: Instance) -> impl Future<Output = Result<Instance, Self::Error>>;

    /// Gives the instance number that the latest start installed, with no write. A driver that joins the store reads
    /// it, and serves in that instance when the replay floor names the same number.
    fn instance(&mut self) -> impl Future<Output = Result<Instance, Self::Error>>;

    /// Reads the current state of the record `key`, or `None` when no record has the key. It is a keyed read: it
    /// never scans other records. The proposal lists the result as a dependency: a version, or an absence.
    fn read(&mut self, key: &Key) -> impl Future<Output = Result<Option<Record>, Self::Error>>;

    /// Reads each of the `N` keys from one store state. Each result occupies the position of its key, including an
    /// absent or repeated key. Use one indexed query, such as one `IN` list or one batch read, or hold one read lock
    /// across the lookups. The core reads at most [`READ_KEYS_MAX`] keys at once: the records of a check, the retired
    /// set of its authority ([`crate::retire`]), the records of the decision of its policy ([`crate::authz`]), and the
    /// records that a start of the driver compares with the journal.
    fn read_keys<const N: usize>(
        &mut self,
        keys: [&Key; N],
    ) -> impl Future<Output = Result<[Option<Record>; N], Self::Error>>;

    /// The atomic insert of the replay record of one HTTP message signature, in one step, with no audit record and no
    /// outcome record. In that step, in this order:
    ///
    /// 1. Read the replay floor record ([`floor_key`]). When [`Insert::admits`] does not hold for it and the current
    ///    store instance number, give [`Inserted::Floor`].
    /// 2. When a record has [`Insert::key`], give [`Inserted::Present`].
    /// 3. Count the records of [`Kind::Signature`] in the shard of the key ([`Capacity::shard`]) and the records of
    ///    [`Insert::share`]. When [`Capacity::admits`] is false, select the earliest ended record from the group
    ///    that [`reclaim`] gives. Give [`Inserted::Full`] if no eligible record exists or its removal cannot make room.
    /// 4. Read the clock of the binding. When [`expired`] holds for [`Insert::deadline`] and the reading, give
    ///    [`Inserted::Expired`]. A binding with [`Clock::Record`] gives it when its clock record is at or after
    ///    [`Insert::deadline`].
    /// 5. Remove the selected record, if any. Write [`Insert::record`] at [`Insert::key`].
    ///    Make both changes durable together and give [`Inserted::Accepted`].
    ///
    /// Return [`Inserted::Conflict`] when the store confirms that contention aborted the transaction with no write.
    /// A lost reply leaves the outcome unknown. Return an error and stop the binding.
    fn insert_replay(&mut self, insert: &Insert) -> impl Future<Output = Result<Inserted, Self::Error>>;

    /// The conditional atomic commit of `proposal`, in one serializable step, or in one equivalent atomic step that
    /// checks the complete dependency set.
    ///
    /// The commit checks that `instance` is the current store instance number, that each dependency holds, and that
    /// no outcome record has the operation identity. A [`Dependency::Version`](transition::Dependency::Version) holds
    /// when its record is at its version, a [`Dependency::Policy`](transition::Dependency::Policy) when the policy
    /// record of its owner ([`policy_key`]) is at its version, and a
    /// [`Dependency::Absent`](transition::Dependency::Absent) when no record has its key. Then the commit writes each
    /// change, each intent record of [`intent_records`], and the audit and the outcome record of [`retained`] together.
    /// Otherwise it writes nothing. A commit is durable when it returns `Accepted`. An error is a crash, with an
    /// unknown outcome.
    ///
    /// Write each change, also one at the version that the record has: an upgrade gives a record a new form and keeps its
    /// version ([`driver::Driver::upgrade`]).
    ///
    /// The step reads the last key of the audit log ([`Kind::Audit`]) for the position of its audit record
    /// ([`audit_key`]). It reads the key after it takes its locks, or after the number that [`Store::settle`] raises. Two
    /// steps that run at one time can read the same last key: they never wait for each other or refuse for it.
    ///
    /// An outcome record of the operation identity gives [`Commit::Recorded`], also when a dependency does not hold: a
    /// second submission of a commit never finds its own dependencies.
    ///
    /// A write of a record of [`Kind::Signature`] that no record has yet takes room. When [`Capacity::admits`] does not
    /// hold for the count of these records in its shard ([`Capacity::shard`]) and the count of its share ([`share`]),
    /// the commit removes one ended record where [`reclaim`] gives, after the checks of the outcome record and of the
    /// dependencies, and counts again. When it still does not hold, the commit gives [`Commit::Full`] and writes nothing,
    /// so it removes nothing either.
    ///
    /// For a proposal with a deadline ([`Proposal::deadline`]), the commit also reads the clock of the binding in the
    /// same step, after the checks of the outcome record and of the dependencies. It gives [`Commit::Expired`] when
    /// [`expired`] holds for that reading. A reading before the step does not do this: the time from that reading to the commit has no bound.
    /// A binding with [`Clock::Record`] reads its clock record in the step, and gives [`Commit::Expired`] when the
    /// record is at or after the deadline.
    fn commit(&mut self, proposal: &Proposal, instance: Instance) -> impl Future<Output = Result<Commit, Self::Error>>;

    /// Gives the settled mark of the audit log: the last key of [`Kind::Audit`], after no commit can land at or before
    /// it any more. First read the last key. When it is not after `after`, give it at once. Otherwise make each commit
    /// step that is in flight then end: wait for the lock of each one, or raise a number that each step reads first and
    /// compares in its write. A binding that runs one step at a time gives the last key. Give `None` for an empty log,
    /// and when the store confirms that contention stopped the call: the reader then asks again later.
    ///
    /// [`settled`] reads the log to this mark. A mark with no barrier loses a record: a commit that is in flight lands
    /// before a record that a reader already read (`models/audit-order`).
    fn settle(&mut self, after: Option<&Key>) -> impl Future<Output = Result<Option<Key>, Self::Error>>;

    /// Raises the clock record of a binding with [`Clock::Record`] to at least `latest`, with writes that never lower
    /// it. Keep the record where a restore cannot lower it, as the instance number, and in the same record: each commit
    /// reads that record anyway. A binding that keeps copies of the record raises each copy, and gives [`Raise::Done`]
    /// only when each copy is at or after `latest`. Give [`Raise::Conflict`] when the store confirms that contention
    /// aborted the write of a copy. A binding with [`Clock::Step`] has no clock record: it gives [`Raise::Done`], and the
    /// driver never calls it.
    fn raise_clock(&mut self, latest: Duration) -> impl Future<Output = Result<Raise, Self::Error>>;

    /// The outcome record of the operation identity `id`, or `None` when the store has none. It reads the record of
    /// [`outcome_record`] with [`Store::read`], so a binding implements no other primitive for it. A record in another
    /// form gives `None`.
    fn outcome(&mut self, id: &OperationId) -> impl Future<Output = Result<Option<Operation>, Self::Error>> {
        async move {
            let record = self.read(&outcome_key(id)).await?;
            Ok(record.and_then(|record| outcome_of(id, &record)))
        }
    }

    /// Reads the keys of at most `limit` records of `kind` whose end is before `before`, in any order. An index of the
    /// ends can serve it. The index can lag the commits, so it can give the key of a record that a commit extended or
    /// removed: [`Store::remove`] checks each record again. It gives each such record that the store held at its latest
    /// start, unless it gives `limit` keys, because a restore removes each record of some kinds ([`Kind::lapses`]) with
    /// this read.
    fn candidates(
        &mut self,
        kind: Kind,
        before: Duration,
        limit: NonZeroUsize,
    ) -> impl Future<Output = Result<Vec<Key>, Self::Error>>;

    /// Removes each record of `keys` whose current end is before `before`, and keeps each other one. Compare `instance`
    /// and the current end of each record in the step that deletes it, so a record that a commit extended after
    /// [`Store::candidates`] selected it stays. Gives the number of removed records. A stale instance gives
    /// [`Expiry::Superseded`], and the deletions before it can have committed.
    fn remove(
        &mut self,
        keys: &[Key],
        before: Duration,
        instance: Instance,
    ) -> impl Future<Output = Result<Expiry, Self::Error>>;

    /// Reads the first `limit` records whose key starts with `prefix` and comes after `after`, in key order. With
    /// `None`, it starts at the first key of the prefix. It gives fewer only when no more remain, and never a record of
    /// another prefix. A prefix is the key of a kind alone, such as the prefix of the intent records ([`Kind::Intent`])
    /// that a worker reads after a crash. It can also be a kind and a 32-byte digest of an owner, such as the prefix of
    /// the administrator bindings of one local authority. The core reads no prefix shorter than
    /// [`Kind::prefix_bytes`] of its kind, except the three operations that it names.
    fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> impl Future<Output = Result<Vec<(Key, Record)>, Self::Error>>;
}

/// The result of a conditional write at the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalWrite {
    /// The journal performed the requested append or sync.
    Accepted,
    /// The instance changed, or the append had a different predecessor. This call changed nothing.
    Conflict,
}

/// The restore journal of a binding that supports restore: a durable log in its own failure domain.
pub trait Journal: Store<Error = <Self as Journal>::Error> {
    /// The cause of a failed primitive: the type that the store of the binding gives.
    type Error: core::error::Error + Send + Sync + 'static;

    /// In one journal write, compare `instance` and the complete current head with [`journal::Append::after`].
    /// Include accepted entries that still await sync. On success, store the entry and its new head together.
    /// Return [`JournalWrite::Conflict`] if either comparison fails.
    fn append(
        &mut self,
        append: &journal::Append,
        instance: Instance,
    ) -> impl Future<Output = Result<JournalWrite, <Self as Journal>::Error>>;

    /// Makes each earlier append durable in the same instance. A different instance gives [`JournalWrite::Conflict`].
    /// A failed I/O sync stops the binding. A later successful sync cannot establish the durability of the lost write.
    fn sync(&mut self, instance: Instance) -> impl Future<Output = Result<JournalWrite, <Self as Journal>::Error>>;

    /// Reads at most `limit` durable entries after `after`, in the order of their sequences.
    fn read(
        &mut self,
        after: Sequence,
        limit: NonZeroUsize,
    ) -> impl Future<Output = Result<Vec<Entry>, <Self as Journal>::Error>>;
}

/// The result of a write of an import ([`Import`]). Each result except `Accepted` writes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Installed {
    /// The binding made each write durable.
    Accepted,
    /// A record has a key of the write, or the journal has another head: the store holds another import.
    Occupied,
    /// A start opened the store: [`Store::instance`] gives an instance other than `Instance(0)`.
    Open,
}

/// The writes of a binding that takes an authority export ([`crate::export`]), into a store that no start opened. The
/// importer ([`crate::export::Importer`]) orders them, and only [`driver::Driver::import`] activates the store, after
/// the importer checked the whole stream. A store that an import wrote refuses each start until that activation
/// finishes, because its mark record is closed.
pub trait Import: Store + Journal {
    /// Writes each record of `records` at its key, in one atomic step, and makes the writes durable before it returns.
    /// Give [`Installed::Occupied`] when a record has a key of `records`, and [`Installed::Open`] when a start opened the
    /// store.
    fn install(&mut self, records: &[(Key, Record)])
    -> impl Future<Output = Result<Installed, <Self as Store>::Error>>;

    /// Appends `entries`, at least one, to the journal after `after`, in the order of their sequences, and makes them
    /// durable before it returns. A journal with no entry takes `after` as its head first, so the first entry follows
    /// the low-water mark of the stream. Give [`Installed::Occupied`] when the journal has another head, and
    /// [`Installed::Open`] when a start opened the store.
    fn install_journal(
        &mut self,
        after: journal::Mark,
        entries: &[Entry],
    ) -> impl Future<Output = Result<Installed, <Self as Store>::Error>>;
}

/// The least time after the audit time of its proposal for which a binding keeps each record of a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    /// The time of an audit record: the security history of the store.
    pub audit: Duration,
    /// The time of an outcome record, for the lookup of a lost response. After it, a lookup gives
    /// [`driver::Lookup::Unknown`].
    pub outcome: Duration,
}

/// The declaration of a storage binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    /// The isolation of the commit.
    pub isolation: Isolation,
    /// What a crash can lose.
    pub crash_loss: CrashLoss,
    /// How long the binding keeps the audit and the outcome record of a commit ([`retained`]).
    pub retention: Retention,
    /// Whether the binding can inject a crash at each commit point for the conformance suite.
    pub crash_injection: CrashInjection,
    /// Restore support.
    pub restore: Restore,
    /// The most bytes in a key that the binding stores. It must be at least [`Key::BYTES_MAX`].
    pub key_bytes_max: usize,
    /// The clock of the deadlines of commits and replay inserts.
    pub clock: Clock,
    /// The capacity of the replay records of HTTP message signatures ([`Kind::Signature`]).
    pub signatures: Capacity,
    /// The most bytes in one record that the binding stores: the record form of a write, an intent record, an audit
    /// record, or an outcome record. A proposal with a larger one refuses before the commit ([`Profile::admit`]):
    /// [`driver::Driver::submit`] refuses it, so the binding never gets it.
    ///
    /// The least bound is [`driver::record_bytes_min`] of the limits of the driver, because the driver writes records
    /// of its own. [`driver::Driver::new`] refuses a smaller bound with [`driver::Error::RecordBound`].
    pub record_bytes_max: usize,
    /// The most records that one atomic commit checks or writes ([`commit_size`]), after the records of the binding
    /// itself, such as its instance number or its count of signature records. [`driver::Driver::new`] refuses a bound
    /// below [`driver::commit_items_min`] of its limits with [`driver::Error::CommitItems`], so a commit never splits.
    pub commit_items_max: usize,
    /// The most bytes of one atomic commit ([`commit_size`]), after the bytes of the binding itself. The driver
    /// refuses a bound below [`driver::commit_bytes_min`] with [`driver::Error::CommitBytes`].
    pub commit_bytes_max: usize,
}

/// The clock that the commits and the replay inserts of a binding read in their atomic step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Clock {
    /// The step reads a clock with its bound, such as `clock_timestamp()` in a SQL transaction or the system clock under
    /// the lock of one writer. A deadline holds with no other writer.
    Step,
    /// The store reads no clock in a conditional write, as DynamoDB and etcd do. Its clock is one record that only
    /// [`Store::raise_clock`] changes. Each driver raises it to the latest time of its reading plus [`CLOCK_LEASE`]
    /// ([`driver::Driver::raise_clock`]). A deadline holds while some driver raises the record at least once in each
    /// [`CLOCK_PERIOD`]. When every driver stops, a request in flight can land after its deadline, and a replay insert
    /// still accepts each signature once (`models/store-clock`).
    Record,
}

/// The result of a raise of a clock record ([`Store::raise_clock`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Raise {
    /// The clock record, and each copy of it, is at or after the time of the raise.
    Done,
    /// The store confirmed that contention aborted the write of a copy, so a copy can be below the time. The driver
    /// keeps its earlier raise, and the next raise writes again.
    Conflict,
}

/// The most keys that the core reads at once with [`Store::read_keys`]: the four records of the check of an agent, with
/// the retired set of its authority, and each record of the decision of its policy
/// ([`authz::STEPS_MAX`](crate::authz::STEPS_MAX) × [`authz::STEP_KEYS_MAX`](crate::authz::STEP_KEYS_MAX)).
pub const READ_KEYS_MAX: usize = 4 + crate::authz::STEPS_MAX * crate::authz::STEP_KEYS_MAX;

/// The records of `keys`, at most [`READ_KEYS_MAX`], from one store state in one call of the binding: a read of the
/// next multiple of four keys, which reads the first key again in each free place. No key reads nothing.
pub(crate) async fn read_many<S: Store>(store: &mut S, keys: &[&Key]) -> Result<Vec<Option<Record>>, S::Error> {
    assert!(
        keys.len() <= READ_KEYS_MAX,
        "the core reads at most READ_KEYS_MAX keys at once"
    );
    match keys.len() {
        0 => Ok(Vec::new()),
        1..=4 => padded::<S, 4>(store, keys).await,
        5..=8 => padded::<S, 8>(store, keys).await,
        9..=12 => padded::<S, 12>(store, keys).await,
        13..=16 => padded::<S, 16>(store, keys).await,
        _ => padded::<S, READ_KEYS_MAX>(store, keys).await,
    }
}

/// The records of `keys`, from one call of [`read_many`] for each [`READ_KEYS_MAX`] keys.
pub(crate) async fn read_all<S: Store>(store: &mut S, keys: &[Key]) -> Result<Vec<Option<Record>>, S::Error> {
    let mut records = Vec::with_capacity(keys.len());
    for chunk in keys.chunks(READ_KEYS_MAX) {
        records.extend(read_many(store, &chunk.iter().collect::<Vec<_>>()).await?);
    }
    Ok(records)
}

/// The records of the 1 to `N` keys of `keys` from one read of `N` keys.
async fn padded<S: Store, const N: usize>(store: &mut S, keys: &[&Key]) -> Result<Vec<Option<Record>>, S::Error> {
    let padded = core::array::from_fn(|at| {
        keys.get(at)
            .or_else(|| keys.first())
            .copied()
            .expect("a read names a key")
    });
    let mut read = Vec::from(store.read_keys::<N>(padded).await?);
    read.truncate(keys.len());
    Ok(read)
}

/// The time after the latest time of a reading that a raise of a clock record ([`Clock::Record`]) covers. A commit with
/// a deadline at a binding with a clock record refuses from this long before its deadline.
pub const CLOCK_LEASE: Duration = Duration::from_secs(5);

/// The most time between two raises of a clock record ([`Clock::Record`]) of a host that keeps the deadlines of its
/// commits. The lease covers it, the travel of a raise, and a late raise.
pub const CLOCK_PERIOD: Duration = Duration::from_secs(1);

/// The value of a raise of a clock record at the reading `now`: its latest time plus [`CLOCK_LEASE`].
pub(crate) fn raised(now: Reading) -> Result<Duration, TimeError> {
    Ok(now.latest()?.saturating_add(CLOCK_LEASE))
}

/// The isolation of a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Isolation {
    /// Serializable isolation.
    Serializable,
    /// An atomic conditional commit that checks the complete dependency set, absences included, in one step.
    AtomicConditional,
    /// Snapshot isolation or weaker. It permits write skew on an absence, so a profile refuses it.
    Weaker,
}

/// What a crash can lose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CrashLoss {
    /// Only the writes whose commit or sync did not return.
    Unsynced,
    /// All state: the store is in the memory of the process.
    Everything,
}

/// Whether a binding can inject crashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CrashInjection {
    /// The binding injects a crash at each commit point.
    Supported,
    /// The binding carries its own durability evidence.
    Unsupported,
}

/// Restore support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Restore {
    /// The binding has no journal, and its restore refuses.
    Unsupported,
    /// The binding implements [`Journal`].
    Journal {
        /// Where the journal is, for example a bucket or a host.
        location: Box<str>,
        /// The failure domain of the journal, outside the failure domain of the snapshots that it protects.
        failure_domain: Box<str>,
    },
}

/// The declaration of a binding that the core accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile(Declaration);

impl Profile {
    /// Accepts the declaration of a binding.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Isolation`] for [`Isolation::Weaker`], [`Error::KeyBound`] for a key bound below [`Key::BYTES_MAX`],
    /// and [`Error::Capacity`] for a share of no record or of more records than a shard of the capacity.
    pub fn new(declaration: Declaration) -> Result<Self, Error> {
        if declaration.isolation == Isolation::Weaker {
            return Err(Error::Isolation);
        }
        (declaration.key_bytes_max >= Key::BYTES_MAX).ok_or(Error::KeyBound)?;
        let capacity = declaration.signatures;
        (capacity.share_max > 0 && capacity.share_max <= capacity.shard_max()).ok_or(Error::Capacity)?;
        Ok(Self(declaration))
    }

    /// The declaration.
    #[must_use]
    pub const fn declaration(&self) -> &Declaration {
        &self.0
    }

    /// Checks that the binding stores each record that the commit of `proposal` writes, before its commit: the record
    /// form of each write, each record of [`intent_records`], and the records of [`audit_record`] and
    /// [`outcome_record`]. The audit record holds the key of each change, so it grows with the changes.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::RecordBytes`] for a record longer than [`Declaration::record_bytes_max`].
    pub fn admit(&self, proposal: &Proposal) -> Result<(), Error> {
        let fits = |data: &[u8]| data.len() <= self.0.record_bytes_max;
        let writes = proposal.changes().iter().all(|change| match change {
            Change::Write { data, .. } => fits(data),
            Change::End(_) => true,
        });
        let intents = intent_records(proposal).expect("an intent has a CBOR form and a key of at most 73 bytes");
        let stored = intents.iter().all(|(_, record)| fits(&record.data));
        (writes && stored && fits(&audit_record(proposal)) && fits(&outcome_record(proposal).1.data))
            .ok_or(Error::RecordBytes)
    }
}

/// The cause of a refused declaration or proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The commit of the binding is not atomic over the complete dependency set. Use a binding with serializable
    /// isolation or an atomic conditional commit.
    Isolation,
    /// The binding stores no key of [`Key::BYTES_MAX`] bytes. Use a binding with a larger key bound.
    KeyBound,
    /// A record that the commit of the proposal writes is longer than the record bound of the binding. Refuse the
    /// request.
    RecordBytes,
    /// The capacity of the replay records of signatures has a share of no record, or of more records than a shard.
    Capacity,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Isolation => "the commit of the binding is not atomic over its dependencies",
            Self::KeyBound => "the binding cannot store each key of the core",
            Self::RecordBytes => "a record is larger than the record bound of the binding",
            Self::Capacity => "the share of the capacity of signature records is empty or larger than a shard",
        })
    }
}

impl core::error::Error for Error {}

/// The result of one checked removal at the primary store ([`Store::remove`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    /// The store removed this many records in the supplied instance.
    Removed(usize),
    /// A newer instance owns the store. This call removed nothing.
    Superseded,
}

/// The progress of an expiry pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Progress {
    /// No kind has an ended record left.
    Done,
    /// A kind can have more ended records. Run another pass.
    More,
}

/// The cause of a failed expiry pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryError<E> {
    /// The reading has no known bound, so no record expires.
    Time(TimeError),
    /// The store changed instance during the pass. Stop this pass. Earlier deletions can have committed.
    Superseded,
    /// The binding failed.
    Store(E),
}

/// The key of the dead-version record of `key` ([`Kind::Ended`]): the kind and the SHA-256 digest of `key`. The digest
/// keeps the key short, because the key that it names can have [`Key::BYTES_MAX`] bytes.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn ended_key(key: &Key) -> Key {
    Kind::Ended.hash_key(&crypto::sha256(key.as_bytes()))
}

/// The key of the policy record of `owner`, which holds the current policy version of the owner: [`Kind::Policy`] with
/// the SHA-256 digest of the canonical CBOR form of `owner`. The digest keeps the key short, because an owner can be
/// longer than a key. A commit checks each [`Dependency::Policy`](transition::Dependency::Policy) against this record.
/// A policy change is a commit whose proposal reads this record and writes it at the new version.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn policy_key(owner: &Id<Authority>) -> Key {
    Kind::Policy.hash_key(&crypto::sha256(&cbor::encoded(&owner.to_cbor())))
}

/// The version of each record of `owner` that only the commit writes: an audit or an outcome record. The commit
/// writes such a record one time, so its version is always the same.
pub(crate) fn written_once(owner: &str) -> AuthorityVersion {
    let owner = Id::new("rsauthnz", owner).expect("the owner of a record version is a valid identifier");
    AuthorityVersion::new(owner, &[1]).expect("a one-byte coordinate is valid")
}

/// The key of the outcome record of `operation`: [`Kind::Outcome`] with the operation identity.
pub(crate) fn outcome_key(operation: &OperationId) -> Key {
    Kind::Outcome
        .key(operation.as_bytes())
        .expect("an operation identity of at most 64 bytes makes a valid key")
}

/// The outcome record of `proposal`, which its commit writes. Its key is [`Kind::Outcome`] with the operation identity,
/// and its record form is the request binding of [`Proposal::operation`]: 32 bytes. [`Store::outcome`] reads it. The
/// record has no end: [`retained`] sets it.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn outcome_record(proposal: &Proposal) -> (Key, Record) {
    let operation = proposal.operation();
    let record = Record {
        version: written_once("outcome"),
        end: None,
        data: operation.binding.into(),
    };
    (outcome_key(&operation.id), record)
}

/// The operation of the outcome record `record` of the operation identity `id`, or `None` when `record` does not have
/// the form of [`outcome_record`]. A binding gives it in [`Commit::Recorded`].
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn outcome_of(id: &OperationId, record: &Record) -> Option<Operation> {
    Some(Operation {
        id: id.clone(),
        binding: (*record.data).try_into().ok()?,
    })
}

/// The audit record of `proposal`, which its commit writes ([`retained`]): the CBOR array `["rsauthnz.store.audit.7",
/// actor, owner, action, time, keys, cost, state, events, secret, permissions]`:
///
/// - `actor` and `action` are the canonical forms of [`Audit::actor`](transition::Audit::actor) and
///   [`Audit::action`](transition::Audit::action).
/// - `owner` is the canonical form of the human owner of an agent actor ([`Proposal::owner`]), or null for a human, a
///   workload, or the enrollment request of an agent that has no owner yet.
/// - `time` is `[estimate, bound, source]` of the reading. The estimate and the bound are `[seconds, nanoseconds]`,
///   and the bound is null when it is unknown. The source is 1 for the system clock, 2 for the caller, and 0 for
///   another source.
/// - `keys` is the key of each change of the proposal, in order.
/// - `cost` is `[unit, cost]` of an operation that states its cost ([`Proposal::cost`]), or null.
/// - `state` is the changed authority of the proposal, in order: `[key, version, data]` for each write of a
///   [`Kind::Grant`], [`Kind::Policy`], or [`Kind::Tuple`] record, `[key, version, null]` for each write of a
///   [`Kind::Agent`] record, whose data can name a person, and `[key, null, null]` for each end of one. [`audit_state`] reads it back, so a replay of the audit log gives the
///   authority at each time ([`crate::grant::History`]).
/// - `events` is each security event of the proposal ([`crate::event`]): the number of its type, then the name and the
///   text of each member.
/// - `secret` is the key of the record of the short secret that authenticated the agent ([`Kind::AgentSecret`]), or
///   null. The commit that issued the secret names the same key in its `keys`.
/// - `permissions` is `[resource, action]` for each permission that the operation of an agent uses
///   ([`Granted::permissions`](crate::authz::Granted::permissions)), and empty for each other commit.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn audit_record(proposal: &Proposal) -> Vec<u8> {
    let duration = |duration: Duration| {
        Value::Array(vec![
            Value::Unsigned(duration.as_secs()),
            Value::Unsigned(u64::from(duration.subsec_nanos())),
        ])
    };
    let audit = proposal.audit();
    let time = audit.time;
    let source = match time.source() {
        ReadingSource::SystemClock => 1,
        ReadingSource::Caller => 2,
        _ => 0,
    };
    cbor::form([
        Value::Text(AUDIT_FORM),
        audit.actor.to_cbor(),
        proposal.owner().map_or(Value::Null, Id::to_cbor),
        audit.action.to_cbor(),
        Value::Array(vec![
            duration(time.estimate()),
            time.bound().map_or(Value::Null, duration),
            Value::Unsigned(source),
        ]),
        Value::Array(
            proposal
                .changes()
                .iter()
                .map(|change| Value::Bytes(change.key().as_bytes()))
                .collect(),
        ),
        cost_to_cbor(proposal.cost()),
        Value::Array(
            proposal
                .changes()
                .iter()
                .filter_map(|change| {
                    let kind = Kind::of(change.key())?;
                    let (version, data) = match change {
                        Change::Write { version, data, .. } if kind != Kind::Agent => {
                            (version.to_cbor(), Value::Bytes(data))
                        }
                        Change::Write { version, .. } => (version.to_cbor(), Value::Null),
                        Change::End(_) => (Value::Null, Value::Null),
                    };
                    matches!(kind, Kind::Grant | Kind::Policy | Kind::Agent | Kind::Tuple)
                        .then(|| Value::Array(vec![Value::Bytes(change.key().as_bytes()), version, data]))
                })
                .collect(),
        ),
        Value::Array(proposal.events.iter().map(Event::to_cbor).collect()),
        proposal
            .secret
            .as_ref()
            .map_or(Value::Null, |secret| Value::Bytes(secret.as_bytes())),
        permissions_to_cbor(&proposal.permissions),
    ])
    .into_vec()
}

/// The key of the audit record of the operation `id`: its position in the audit log ([`Kind::Audit`]). `last` is the
/// last key of the log that the commit step sees, and `instance` its store instance number. The number of the position
/// is one more than the number of `last`, or 1 for the first record of the instance. Two steps that run at one time can
/// take one number, and `id` then orders them.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn audit_key(last: Option<&Key>, instance: Instance, id: &OperationId) -> Key {
    let instance = instance.0.to_be_bytes();
    let number = last
        .and_then(|last| {
            let position = last.as_bytes().strip_prefix(&[Kind::Audit as u8])?;
            position.strip_prefix(&instance)?.first_chunk()
        })
        .map_or(0, |number| u64::from_be_bytes(*number))
        .saturating_add(1);
    Kind::Audit
        .key(&[&instance[..], &number.to_be_bytes(), id.as_bytes()].concat())
        .expect("a key of at most 81 bytes is valid")
}

/// The audit record of `proposal`, whose key [`audit_key`] gives in the commit step, and the outcome record with its
/// key. The commit writes both. Each has its end from `retention`: the estimate of the audit time plus its retention, or
/// `Duration::MAX` past it.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn retained(proposal: &Proposal, retention: Retention) -> (Record, (Key, Record)) {
    let time = proposal.audit().time.estimate();
    let audit = Record {
        version: written_once("audit"),
        end: Some(time.saturating_add(retention.audit)),
        data: audit_record(proposal).into(),
    };
    let (key, mut outcome) = outcome_record(proposal);
    outcome.end = Some(time.saturating_add(retention.outcome));
    (audit, (key, outcome))
}

/// A read of the audit log after a cursor ([`settled`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// The store holds the record of the cursor no more: its retention ended, or a restore lost it. Records after it
    /// can be lost too.
    pub gap: bool,
    /// The records after the cursor, in the order of the log.
    pub records: Vec<(Key, Record)>,
}

/// Reads at most `limit` records of the audit log ([`Kind::Audit`]) after the record of `cursor`, up to the settled mark
/// of the store ([`Store::settle`]). A later call from the last record of the result skips no record: each commit that
/// lands later comes after the mark. Keep that key as the next cursor, in the store or outside it. Take the first cursor
/// from [`Store::settle`], or read from the first record with `None`.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). One settled mark, and for a new record one range read and one
/// point read.
///
/// # Errors
///
/// The error of the binding.
pub async fn settled<S: Store>(store: &mut S, cursor: Option<&Key>, limit: NonZeroUsize) -> Result<Settled, S::Error> {
    let Some(mark) = store.settle(cursor).await?.filter(|mark| Some(mark) > cursor) else {
        return Ok(Settled::default());
    };
    let mut records = store.range(&prefix(Kind::Audit, &[]), cursor, limit).await?;
    records.retain(|(key, _)| *key <= mark);
    // Expiry removes the log in its order. A record of the cursor that is there after the range read thus shows that no
    // record of the read was gone.
    let gap = match cursor {
        Some(cursor) => store.read(cursor).await?.is_none(),
        None => false,
    };
    Ok(Settled { gap, records })
}

/// A change of authority in an audit record: the record that the commit wrote at the key, with no data for a
/// [`Kind::Agent`] record, or `None` for its end.
pub type Changed = (Key, Option<Record>);

/// The audit time and each item of an audit record of [`audit_record`], or `None` for a record of another form.
fn audit_items(record: &Record, limits: Limits) -> Option<(Duration, [Value<'_>; 11])> {
    let Ok(Value::Array(items)) = cbor::decode(&record.data, limits) else {
        return None;
    };
    let items: [Value<'_>; 11] = items.try_into().ok()?;
    let [Value::Text(AUDIT_FORM), _, _, _, Value::Array(time), ..] = &items else {
        return None;
    };
    let [Value::Array(estimate), ..] = time.as_slice() else {
        return None;
    };
    let [Value::Unsigned(secs), Value::Unsigned(nanos)] = estimate.as_slice() else {
        return None;
    };
    Some((Duration::new(*secs, u32::try_from(*nanos).ok()?), items))
}

/// The audit time, the action, and the security events of an audit record, or `None` for a record of another form.
pub(crate) fn audit_events(record: &Record, limits: Limits) -> Option<(Duration, Id<Action>, Vec<Event>)> {
    let (time, [_, _, _, action, _, _, _, _, Value::Array(events), _, _]) = audit_items(record, limits)? else {
        return None;
    };
    let events = events.iter().map(Event::from_cbor).collect::<Option<_>>()?;
    Some((time, Id::from_cbor(&action).ok()?, events))
}

/// The audit time of an audit record of [`audit_record`] and its changed authority. `None` for a record of another
/// form.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn audit_state(record: &Record, limits: Limits) -> Option<(Duration, Vec<Changed>)> {
    let (time, [_, _, _, _, _, _, _, Value::Array(state), ..]) = audit_items(record, limits)? else {
        return None;
    };
    let changes = state.iter().map(|change| {
        let Value::Array(change) = change else { return None };
        match change.as_slice() {
            [Value::Bytes(key), Value::Null, Value::Null] => Some((Key::new(key).ok()?, None)),
            [Value::Bytes(key), version, data] => Some((
                Key::new(key).ok()?,
                Some(Record {
                    version: AuthorityVersion::from_cbor(version).ok()?,
                    end: None,
                    data: match data {
                        Value::Bytes(data) => (*data).into(),
                        Value::Null => Box::default(),
                        _ => return None,
                    },
                }),
            )),
            _ => None,
        }
    });
    Some((time, changes.collect::<Option<_>>()?))
}

/// The intent records of `proposal`, which its commit writes: the key of each intent is its operation identity and its
/// index, and its record has the version and the CBOR form of the intent. A worker that changes the state of an
/// intent reads this key at [`Intent::version`](transition::Intent::version), and writes it at the version of the new
/// state, or ends it after it observes the end of the call.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
///
/// # Errors
///
/// [`transition::Error::Intent`] if an intent has no CBOR encoding.
pub fn intent_records(proposal: &Proposal) -> Result<Vec<(Key, Record)>, transition::Error> {
    let id = proposal.operation().id.as_bytes();
    let mut records = Vec::with_capacity(proposal.intents().len());
    for (index, intent) in (0_u64..).zip(proposal.intents()) {
        let key = Kind::Intent.key(&[id, &index.to_be_bytes()].concat())?;
        let data = cbor::encode(&intent.to_cbor(), Limits::FORM).map_err(|_| transition::Error::Intent)?;
        records.push((
            key,
            Record {
                version: intent.version(),
                end: None,
                data: data.into_boxed_slice(),
            },
        ));
    }
    Ok(records)
}

/// The size of one atomic commit ([`commit_size`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Size {
    /// The records that the commit checks or writes, counted once for each key.
    pub items: usize,
    /// The bytes of the key of each of these records, and of the data of each record that the commit writes.
    pub bytes: usize,
}

/// The size of the commit of `proposal` ([`Store::commit`]): each record of a dependency, a change, an intent record of
/// [`intent_records`], the audit record of [`audit_record`], and the outcome record of [`outcome_record`]. The policy
/// version of a [`Dependency::Policy`](transition::Dependency::Policy) is the record of [`policy_key`]. The records of
/// the binding itself, such as its instance number, are not in it. The bounds of the declaration
/// ([`Declaration::commit_items_max`], [`Declaration::commit_bytes_max`]) count in this size.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One encode of the audit record and of each intent record.
#[must_use]
pub fn commit_size(proposal: &Proposal) -> Size {
    let records = intent_records(proposal).expect("an intent has a CBOR form and a key of at most 73 bytes");
    let mut keys: Vec<Key> = proposal
        .dependencies()
        .iter()
        .map(|dependency| match dependency {
            transition::Dependency::Policy(version) => policy_key(version.owner()),
            transition::Dependency::Version(key, _) | transition::Dependency::Absent(key) => key.clone(),
        })
        .collect();
    let mut data: usize = 0;
    for change in proposal.changes() {
        keys.push(change.key().clone());
        if let Change::Write { data: written, .. } = change {
            data = data.saturating_add(written.len());
        }
    }
    keys.push(audit_key(None, Instance(0), &proposal.operation().id));
    data = data.saturating_add(audit_record(proposal).len());
    for (key, record) in records.into_iter().chain([outcome_record(proposal)]) {
        keys.push(key);
        data = data.saturating_add(record.data.len());
    }
    keys.sort_unstable();
    keys.dedup();
    let bytes = keys
        .iter()
        .fold(data, |bytes, key| bytes.saturating_add(key.as_bytes().len()));
    Size {
        items: keys.len(),
        bytes,
    }
}

/// One bounded expiry pass. For each kind that can end, it reads at most `limit` candidates whose end is before the
/// earliest time of `now` ([`Store::candidates`]), and removes them in one checked call ([`Store::remove`]). A record
/// that a check can still accept at `now` stays, and so does a candidate that a commit extended after its selection.
///
/// The audit log ([`Kind::Audit`]) ends in its order: the pass removes a record at its start when that record and the
/// next one ended. Thus a cursor whose record is there missed none, and a reader has the whole retention of the next
/// record to move its cursor. The newest record always stays, so the next commit takes the next number.
///
/// A binding with a clock record ([`Clock::Record`]) gets a raise of the record to `now` first
/// ([`Store::raise_clock`]).
///
/// Cost class: [`Mutate`](crate::limits::Class::Mutate). A pass makes two calls for each kind that can end, so the host
/// bounds its work with `limit`. It gives [`Progress::More`] only when a kind gave `limit` candidates and the removal
/// removed at least one of them, so a stale index cannot keep a host in a loop of passes.
///
/// # Errors
///
/// [`ExpiryError::Time`] if `now` has no known bound. [`ExpiryError::Superseded`] if the store replaced `instance`.
/// [`ExpiryError::Store`] if a call fails. Earlier deletions in the pass can have committed.
///
/// ```
/// use core::num::NonZeroUsize;
///
/// use rsauthnz::store::{self, ExpiryError, Instance, Progress, Store};
/// use rsauthnz::time::Reading;
///
/// /// At most 100 records of each kind in one pass.
/// const LIMIT: NonZeroUsize = NonZeroUsize::new(100).unwrap();
///
/// /// Removes each ended record, one bounded pass after the other.
/// async fn expire_all<S: Store>(binding: &mut S, now: Reading, instance: Instance) -> Result<(), ExpiryError<S::Error>> {
///     while store::expire(binding, now, LIMIT, instance).await? == Progress::More {}
///     Ok(())
/// }
/// ```
pub async fn expire<S: Store>(
    store: &mut S,
    now: Reading,
    limit: NonZeroUsize,
    instance: Instance,
) -> Result<Progress, ExpiryError<S::Error>> {
    let before = now.earliest().map_err(ExpiryError::Time)?;
    // A late replay insert refuses at a clock record at or after its deadline. A removal at a record below `before`
    // would let it land after the removal of its record, so the pass first raises the record past `before`.
    if store.declaration().clock == Clock::Record {
        let latest = raised(now).map_err(ExpiryError::Time)?;
        store.raise_clock(latest).await.map_err(ExpiryError::Store)?;
    }
    let mut progress = Progress::Done;
    for kind in Kind::ALL.into_iter().filter(Kind::ends) {
        let keys = if kind == Kind::Audit {
            ended_log(store, before, limit).await
        } else {
            store.candidates(kind, before, limit).await
        };
        let keys = keys.map_err(ExpiryError::Store)?;
        if keys.is_empty() {
            continue;
        }
        let Expiry::Removed(removed) = store
            .remove(&keys, before, instance)
            .await
            .map_err(ExpiryError::Store)?
        else {
            return Err(ExpiryError::Superseded);
        };
        if keys.len() >= limit.get() && removed > 0 {
            progress = Progress::More;
        }
    }
    Ok(progress)
}

/// At most `limit` records at the start of the audit log that ended before `before`, each with a next record that also
/// ended. Most passes find none, so the first read is short.
async fn ended_log<S: Store>(store: &mut S, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, S::Error> {
    let (prefix, mut keys) = (prefix(Kind::Audit, &[]), Vec::new());
    for records in [NonZeroUsize::MIN, limit] {
        let log = store.range(&prefix, None, records.saturating_add(1)).await?;
        let ended = |(_, record): &(Key, Record)| record.end.is_some_and(|end| end < before);
        keys = log.into_iter().take_while(ended).map(|(key, _)| key).collect();
        keys.pop();
        if keys.is_empty() {
            break;
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests;
