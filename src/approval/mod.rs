//! Operation approval: the human owner of an agent approves one exact operation of the agent with a passkey, once.
//!
//! A permission of a grant can require approval ([`Approval::Required`]). The check of the request of the agent gives
//! its scope ([`Granted`]), whose [`Granted::approval`] names the mark. Then the agent asks for an approval of the
//! operation:
//!
//! 1. The agent gives a canonical description of the operation that the application defines, of at most
//!    [`DESCRIPTION_BYTES_MAX`] bytes, and a lifetime of at most [`LIFETIME_MAX`] ([`Approvals::request`]). The request
//!    names the grant (its owner, its agent, and its revision), the audience of the credential of the agent, the
//!    action on the resource, the end, and the description.
//! 2. One commit writes a pending instance: its own random identity of [`INSTANCE_BYTES`] bytes, a nonce of
//!    [`NONCE_BYTES`] random bytes, and the complete request. The commit reads the identity of the agent, its grant,
//!    and the policy version of the scope, so a revocation or a change before it refuses.
//! 3. The challenge of the WebAuthn assertion of the owner is the SHA-256 digest of the instance identity, the nonce,
//!    and the complete request, under the domain `rsauthnz.approval.challenge.1` ([`challenge`]). Two requests with
//!    identical descriptions get different instances, so different challenges, and an assertion for one instance
//!    cannot approve another. An auditor who has the description and the fields of the instance calculates again what
//!    the assertion signed.
//!
//! WebAuthn does not show the operation to the human: the page of the application does. The guarantee is that the
//! signed digest is the digest of the operation that executes, not that the human read it.
//!
//! A pending instance is not an authority anchor: its consumption writes no journal entry, and a restore ends each
//! pending instance.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;

use crate::authz::Granted;
use crate::cbor::{self, Value};
use crate::crypto;
use crate::grant::Approval;
use crate::id::{Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Resource};
use crate::limits::Limits;
use crate::store::driver::Plan;
use crate::store::{Kind, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Change, Dependency, Key, OperationId, Proposal, Recover, Recovery};

/// The most bytes of the description of an operation. The default [`Limits`] hold each form of this module with a
/// description of this size: a request, a record, and a challenge form.
pub const DESCRIPTION_BYTES_MAX: usize = 4 * 1024;

/// The longest lifetime of a pending instance: 5 minutes.
pub const LIFETIME_MAX: Duration = Duration::from_secs(5 * 60);

/// The bytes of the identity of an instance.
pub const INSTANCE_BYTES: usize = 16;

/// The bytes of the nonce of an instance.
pub const NONCE_BYTES: usize = 32;

/// The name of the form of a request.
const REQUEST_FORM: &str = "rsauthnz.approval.request.1";

/// The domain of a challenge.
const CHALLENGE_FORM: &str = "rsauthnz.approval.challenge.1";

/// The name of the form of a pending instance record, and the domain of its key.
const PENDING_FORM: &str = "rsauthnz.approval.pending.1";

/// The action of the audit record of a request.
const REQUEST_ACTION: &str = "approval.request";

/// The identity of an approval instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InstanceId([u8; INSTANCE_BYTES]);

impl InstanceId {
    /// The identity with the bytes `bytes`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; INSTANCE_BYTES]) -> Self {
        Self(bytes)
    }

    /// The bytes of the identity.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; INSTANCE_BYTES] {
        &self.0
    }

    /// The base64url text of the identity: 22 characters.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn text(&self) -> alloc::string::String {
        let mut text = [0; 22];
        let text = Url
            .encode(&self.0, &mut text)
            .expect("16 bytes have 22 base64url characters");
        core::str::from_utf8(text).expect("base64url is ASCII").into()
    }

    /// The identity of the base64url text `text`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] for a text that is not 22 base64url characters.
    pub fn parse(text: &str) -> Result<Self, Error> {
        (text.len() == 22).ok_or(Error::Instance)?;
        let mut bytes = [0; INSTANCE_BYTES];
        Url.decode(text.as_bytes(), &mut bytes).map_err(|_| Error::Instance)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InstanceId").field(&self.text()).finish()
    }
}

/// The complete request of an approval: the grant, the audience, the action on the resource, the end, and the
/// description of the operation. Its canonical CBOR form ([`Self::form`]) is the request that the challenge binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The authority of the grant.
    pub authority: Id<Authority>,
    /// The agent of the grant, which asks.
    pub agent: Id<Agent>,
    /// The human owner of the agent, who approves.
    pub owner: Id<Human>,
    /// The revision of the grant.
    pub revision: u64,
    /// The audience of the credential of the agent: the verifier that executes the operation.
    pub audience: Id<Audience>,
    /// The action of the operation.
    pub action: Id<Action>,
    /// The resource of the operation.
    pub resource: Id<Resource>,
    /// The end of the instance, as the time since the Unix epoch in whole seconds.
    pub expires: Duration,
    /// The canonical description of the operation, which the application defines.
    pub description: Box<[u8]>,
}

impl Request {
    /// The canonical CBOR form `["rsauthnz.approval.request.1", authority, agent, owner, revision, audience, action,
    /// resource, expires, description]`, with `expires` in seconds since the Unix epoch.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn form(&self) -> Vec<u8> {
        let form = Value::Array(vec![
            Value::Text(REQUEST_FORM),
            self.authority.to_cbor(),
            self.agent.to_cbor(),
            self.owner.to_cbor(),
            Value::Unsigned(self.revision),
            self.audience.to_cbor(),
            self.action.to_cbor(),
            self.resource.to_cbor(),
            Value::Unsigned(self.expires.as_secs()),
            Value::Bytes(&self.description),
        ]);
        cbor::encode(&form, Limits::default()).expect("a request of a bounded description fits its limits")
    }

    /// The request of the canonical form `form`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Form`] for bytes that are not the canonical form of a request, and [`Error::Description`] for a
    /// description that is empty or longer than [`DESCRIPTION_BYTES_MAX`].
    pub fn parse(form: &[u8]) -> Result<Self, Error> {
        let value = cbor::decode(form, Limits::default()).map_err(|_| Error::Form)?;
        let Value::Array(items) = &value else {
            return Err(Error::Form);
        };
        let [
            Value::Text(REQUEST_FORM),
            authority,
            agent,
            owner,
            Value::Unsigned(revision),
            audience,
            action,
            resource,
            Value::Unsigned(expires),
            Value::Bytes(description),
        ] = items.as_slice()
        else {
            return Err(Error::Form);
        };
        description_valid(description)?;
        Ok(Self {
            authority: id(authority)?,
            agent: id(agent)?,
            owner: id(owner)?,
            revision: *revision,
            audience: id(audience)?,
            action: id(action)?,
            resource: id(resource)?,
            expires: Duration::from_secs(*expires),
            description: (*description).into(),
        })
    }
}

/// A pending approval instance: its identity, its nonce, and its complete request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    /// The identity of the instance.
    pub id: InstanceId,
    /// The nonce of the instance.
    pub nonce: [u8; NONCE_BYTES],
    /// The complete request.
    pub request: Request,
}

impl Instance {
    /// The WebAuthn challenge of the instance ([`challenge`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of the request.
    #[must_use]
    pub fn challenge(&self) -> [u8; 32] {
        challenge(&self.id, &self.nonce, &self.request.form())
    }

    /// The record form `[form, id, nonce, request]`.
    fn record(&self) -> Box<[u8]> {
        let form = self.request.form();
        let record = Value::Array(vec![
            Value::Text(PENDING_FORM),
            Value::Bytes(self.id.as_bytes()),
            Value::Bytes(&self.nonce),
            Value::Bytes(&form),
        ]);
        let record = cbor::encode(&record, Limits::default()).expect("a record of a bounded request fits its limits");
        record.into_boxed_slice()
    }

    /// The instance of the record form `data`, or `None` for another form.
    fn parse(data: &[u8]) -> Option<Self> {
        let value = cbor::decode(data, Limits::default()).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(PENDING_FORM),
            Value::Bytes(id),
            Value::Bytes(nonce),
            Value::Bytes(form),
        ] = items.as_slice()
        else {
            return None;
        };
        Some(Self {
            id: InstanceId((*id).try_into().ok()?),
            nonce: (*nonce).try_into().ok()?,
            request: Request::parse(form).ok()?,
        })
    }
}

/// The WebAuthn challenge of the instance `id` with the nonce `nonce` for the canonical request `request`
/// ([`Request::form`]): the SHA-256 digest of the canonical CBOR form `["rsauthnz.approval.challenge.1", id, nonce,
/// request]`. An auditor with the description and the fields of the instance calculates it again.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of the request.
#[must_use]
pub fn challenge(id: &InstanceId, nonce: &[u8; NONCE_BYTES], request: &[u8]) -> [u8; 32] {
    let form = Value::Array(vec![
        Value::Text(CHALLENGE_FORM),
        Value::Bytes(id.as_bytes()),
        Value::Bytes(nonce),
        Value::Bytes(request),
    ]);
    let form = cbor::encode(&form, Limits::default()).expect("the challenge form of a bounded request fits its limits");
    crypto::sha256(&form)
}

/// The operation approvals of one authority.
#[derive(Clone, Debug)]
pub struct Approvals {
    authority: Id<Authority>,
}

impl Approvals {
    /// The approvals of the grants of `authority`. The limits of the grants bound each proposal.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn new(authority: Id<Authority>) -> Self {
        Self { authority }
    }

    /// Proposes a pending instance of the approval of the operation of `granted` with the canonical description
    /// `description`, which ends `lifetime` after `now`, or at the end of the scope when that is earlier. The checks of
    /// the bounds come first, before any digest. The instance has a new random identity and nonce from `random`. The
    /// proposal reads the identity of the agent, its grant, and the policy version of the scope
    /// ([`Granted::propose`]), so a revocation or a change of the grant before the commit refuses it. Its audit names
    /// the agent as the actor, its owner, and the action `rsauthnz:approval.request`. Commit the proposal with the plan;
    /// the instance serves only after the accepted commit.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse) for the checks of the bounds, and its commit.
    ///
    /// # Errors
    ///
    /// [`Error::NotRequired`] if the permission of the scope needs no approval. [`Error::Description`] for a
    /// description that is empty or longer than [`DESCRIPTION_BYTES_MAX`], and [`Error::Lifetime`] for a lifetime that
    /// is zero or longer than [`LIFETIME_MAX`]. [`Error::Expired`] if the scope ends at or before `now`.
    /// [`Error::Time`] for a reading with no bound, and [`Error::Transition`] for the proposal.
    pub fn request(
        &self,
        granted: &Granted,
        description: &[u8],
        lifetime: Duration,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Instance), Error> {
        (granted.approval() == Approval::Required).ok_or(Error::NotRequired)?;
        description_valid(description)?;
        (!lifetime.is_zero() && lifetime <= LIFETIME_MAX).ok_or(Error::Lifetime)?;
        let latest = now.latest().map_err(Error::Time)?;
        (latest < granted.deadline()).ok_or(Error::Expired)?;
        let expires = now.estimate().saturating_add(lifetime).min(granted.deadline());
        let expires = Duration::from_secs(expires.as_secs());
        let instance = Instance {
            id: InstanceId(draw(random)),
            nonce: draw(random),
            request: Request {
                authority: self.authority.clone(),
                agent: granted.agent().clone(),
                owner: granted.owner().clone(),
                revision: granted.revision(),
                audience: granted.audience().clone(),
                action: granted.action().clone(),
                resource: granted.resource().clone(),
                expires,
                description: description.into(),
            },
        };
        let key = self.key(&instance.id);
        let action = Id::new("rsauthnz", REQUEST_ACTION).expect("the action is a valid identifier");
        let request = Value::Bytes(instance.id.as_bytes());
        let mut proposal = granted
            .proposal(OperationId::random(random), action, request, now)
            .map_err(Error::Transition)?;
        proposal
            .read(Dependency::Absent(key.clone()))
            .map_err(Error::Transition)?;
        let data = instance.record();
        let version = self.version(1, &data);
        proposal
            .change(Change::Write {
                key,
                version,
                end: Some(expires),
                data,
            })
            .map_err(Error::Transition)?;
        proposal.until(expires);
        Ok((proposal, Plan::default(), instance))
    }

    /// The pending instance `id` at `now`, for the approval page of its owner: it shows the description and takes the
    /// challenge for the assertion.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] if the store holds no pending instance `id`: no commit wrote it, its approval consumed it,
    /// or a restore ended it. [`Error::Expired`] at or after its end, [`Error::Time`] for a reading with no bound,
    /// [`Error::Record`] for a record with no valid form, and [`Failure::Store`] if the read fails.
    pub async fn instance<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<Instance, Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let record = store.read(&self.key(id)).await.map_err(Failure::Store)?;
        let record = record.ok_or(Error::Instance)?;
        let instance = Instance::parse(&record.data).ok_or(Error::Record)?;
        (instance.id == *id && instance.request.authority == self.authority).ok_or(Error::Record)?;
        (latest < instance.request.expires).ok_or(Error::Expired)?;
        Ok(instance)
    }

    /// The key of the instance `id`: [`Kind::Approval`] with the SHA-256 digest of `["rsauthnz.approval.pending.1",
    /// authority, id]`.
    fn key(&self, id: &InstanceId) -> Key {
        let form = Value::Array(vec![
            Value::Text(PENDING_FORM),
            self.authority.to_cbor(),
            Value::Bytes(id.as_bytes()),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the key form has no map and no simple value");
        Kind::Approval
            .key(&crypto::sha256(&form))
            .expect("a key of 33 bytes is valid")
    }

    /// The version `count` of the record `data`: the count, then the digest of the record. Thus each version is
    /// unique.
    fn version(&self, count: u64, data: &[u8]) -> AuthorityVersion {
        let digest = crypto::sha256(data);
        AuthorityVersion::new(
            self.authority.clone(),
            &[count.to_be_bytes().as_slice(), &digest].concat(),
        )
        .expect("a coordinate of 40 bytes is valid")
    }
}

/// The identifier of the CBOR value `value`, or [`Error::Form`].
fn id<K: crate::id::Kind>(value: &Value<'_>) -> Result<Id<K>, Error> {
    Id::from_cbor(value).map_err(|_| Error::Form)
}

/// Refuses a description that is empty or longer than [`DESCRIPTION_BYTES_MAX`].
fn description_valid(description: &[u8]) -> Result<(), Error> {
    (1..=DESCRIPTION_BYTES_MAX)
        .contains(&description.len())
        .ok_or(Error::Description)
}

/// `N` random bytes of `random`.
fn draw<const N: usize>(random: &mut ChaCha20Rng) -> [u8; N] {
    let mut bytes = [0; N];
    random.fill_bytes(&mut bytes);
    bytes
}

/// The cause of a refused operation of approval. No error holds a byte of a description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The permission of the scope needs no approval: the operation runs with its scope alone.
    NotRequired,
    /// The description is empty or longer than [`DESCRIPTION_BYTES_MAX`].
    Description,
    /// The lifetime is zero or longer than [`LIFETIME_MAX`].
    Lifetime,
    /// The bytes are not the canonical form of a request.
    Form,
    /// No pending instance has the identity, or its text is not of its form. The agent asks again.
    Instance,
    /// The end of the instance or of the scope passed. The agent asks again.
    Expired,
    /// A record has no valid form. Restore the store from a snapshot.
    Record,
    /// The reading of the time has no bound. Use a reading with a bound.
    Time(TimeError),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
}

impl Recover for Error {
    /// [`Recovery::Restart`] for an instance that ended: the agent asks again. The recovery of the proposal after
    /// [`Error::Transition`].
    fn recovery(&self) -> Recovery {
        match self {
            Self::Instance | Self::Expired => Recovery::Restart,
            Self::Transition(error) => error.recovery(),
            Self::NotRequired | Self::Description | Self::Lifetime | Self::Form | Self::Record | Self::Time(_) => {
                Recovery::Refuse
            }
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRequired => f.write_str("the permission needs no approval"),
            Self::Description => f.write_str("the description is empty or too long"),
            Self::Lifetime => f.write_str("the lifetime is zero or too long"),
            Self::Form => f.write_str("the bytes are not the form of an approval request"),
            Self::Instance => f.write_str("no pending approval instance has the identity"),
            Self::Expired => f.write_str("the approval instance or the scope ended"),
            Self::Record => f.write_str("an approval record has no valid form"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation of approval that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;
