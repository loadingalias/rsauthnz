//! The stream of a receiver: its configuration, its record, and what each delivery gives.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscrypto::{ChaCha20Rng, SecretVec};

use super::{Event, TYPES, Type, URIS};
use crate::bridge::https;
use crate::cbor::{self, Value};
use crate::crypto::Algorithm;
use crate::id::{AuthorityVersion, Id, Workload};
use crate::limits::Limits;
use crate::seal::SiteSeal;
use crate::store::{Kind, Record};
use crate::transition::{Key, Recover, Recovery};

/// The most events of one answer to a poll, and of one pass of a push.
pub const EVENTS_MAX: usize = 16;

/// The least time between two verification events that a receiver asks for (SSF 1.0, `min_verification_interval`).
pub const VERIFY_INTERVAL: Duration = Duration::from_secs(60);

/// The name of the form of a stream record, and the domain of its key.
const FORM: &str = "rsauthnz.site.stream.1";

/// The most bytes of the `Authorization` field that a receiver asks for on each push.
const AUTHORIZATION_BYTES_MAX: usize = 4096;

/// The most bytes of the description of a stream.
const DESCRIPTION_BYTES_MAX: usize = 256;

/// A receiver of security events: a service outside the site that the application trusts with them.
#[derive(Clone, Debug)]
pub struct Receiver {
    /// The audience (`aud`) of its events, such as `https://receiver.example`: 1 to 2,048 visible ASCII characters. The
    /// audit record of each change of its stream names it.
    pub audience: String,
    /// The SHA-256 digest of its bearer secret. Make both with
    /// [`introspection_secret`](crate::bridge::introspection_secret), and give the secret to the receiver.
    pub secret: [u8; 32],
    /// The algorithm that signs its events: the default composite, which needs no other key, or
    /// [`Algorithm::MlDsa65`], [`Algorithm::Es256`], or [`Algorithm::Ed25519`]. The custody of the issuer makes the key
    /// of another algorithm, and the key rotates with the issuer key.
    pub algorithm: Algorithm,
    /// The `https://` address of its endpoint for pushed events, or `None` for a receiver that only polls. The receiver
    /// can ask for no other address.
    pub push: Option<String>,
}

impl Receiver {
    /// The actor of the audit of each change of its stream.
    pub(crate) fn actor(&self) -> Result<Id<Workload>, Error> {
        Id::new("rsauthnz.receiver", &self.audience).map_err(|_| Error::Receiver)
    }

    /// Checks the values of the application.
    pub(crate) fn check(&self) -> Result<(), Error> {
        let algorithm = matches!(
            self.algorithm,
            Algorithm::MlDsa65EcdsaP256 | Algorithm::MlDsa65 | Algorithm::Es256 | Algorithm::Ed25519
        );
        let push = self.push.as_deref().is_none_or(https);
        (algorithm && push && self.actor().is_ok()).ok_or(Error::Receiver)
    }

    /// The key of its stream record.
    pub(crate) fn key(&self) -> Key {
        Kind::Site.form_key([Value::Text(FORM), Value::Text(&self.audience)])
    }
}

/// The status of a stream (SSF 1.0, section 8.1.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Status {
    /// The stream gives its events.
    #[default]
    Enabled,
    /// The stream gives no event and keeps its place in the log.
    Paused,
    /// The stream gives no event. It continues with the events after it is enabled again.
    Disabled,
}

impl Status {
    /// The name of the status in SSF 1.0.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Paused => "paused",
            Self::Disabled => "disabled",
        }
    }

    /// The status with the name `name`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        [Self::Enabled, Self::Paused, Self::Disabled]
            .into_iter()
            .find(|status| status.name() == name)
    }
}

/// The delivery that a receiver asks for.
#[derive(Default)]
pub enum Delivery {
    /// The receiver polls.
    #[default]
    Poll,
    /// The host pushes.
    Push {
        /// The address, which must be [`Receiver::push`].
        address: String,
        /// The secret value of the `Authorization` field of each push.
        authorization: Option<String>,
    },
}

impl fmt::Debug for Delivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Poll => "Poll",
            Self::Push { .. } => "Push",
        })
    }
}

/// The values that a receiver gives for its stream. An update keeps each value that is `None`.
#[derive(Debug, Default)]
pub struct Config {
    /// The URIs of the types that it asks for. A URI outside [`TYPES`] adds nothing. An empty list asks for each type,
    /// also of a later version of this library. A new stream has it by default.
    pub events: Option<Vec<String>>,
    /// The delivery. A new stream has [`Delivery::Poll`] by default.
    pub delivery: Option<Delivery>,
    /// A description of at most 256 bytes for a person. An empty one removes it.
    pub description: Option<String>,
}

/// A change of a stream by its receiver.
#[derive(Debug)]
pub enum Change<'a> {
    /// The first stream of the receiver. Its events start after the change.
    Create(Config),
    /// New values.
    Update(Config),
    /// A new status.
    Status(Status),
    /// A verification event with this `state` of at most 1,024 bytes. The receiver gets it as each other event.
    Verify(Option<&'a str>),
    /// The end of the stream.
    Delete,
}

/// The place of a stream in the audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    /// The last audit record with an answered event.
    pub(crate) record: Key,
    /// The number of its events that have an answer, or `None` for each one.
    pub(crate) answered: Option<u64>,
}

/// The stream of a receiver.
#[derive(Debug)]
pub struct Stream {
    pub(crate) id: String,
    /// The bit of each requested type, at its number.
    types: u64,
    pub(crate) status: Status,
    /// The `Authorization` field of a push, or `None` for a poll.
    pub(crate) push: Option<SecretVec>,
    description: String,
    pub(crate) cursor: Cursor,
    /// The time of the last request for a verification event, in seconds.
    pub(crate) verified: u64,
}

impl Stream {
    /// The new stream `id` with each type, for a poll, whose events start after `cursor`.
    pub(crate) const fn new(id: String, cursor: Cursor) -> Self {
        Self {
            id,
            types: u64::MAX,
            status: Status::Enabled,
            push: None,
            description: String::new(),
            cursor,
            verified: 0,
        }
    }

    /// Takes the values of `config` for the stream of `receiver`.
    pub(crate) fn configure(&mut self, config: Config, receiver: &Receiver) -> Result<(), Error> {
        if let Some(events) = config.events {
            let asked = (0..URIS.len()).filter(|kind| events.iter().any(|uri| uri == URIS[*kind]));
            let asked = asked.fold(0, |types, kind| types | 1 << kind);
            self.types = if events.is_empty() { u64::MAX } else { asked };
        }
        match config.delivery {
            Some(Delivery::Push { address, authorization }) => {
                let authorization = authorization.unwrap_or_default().into_bytes();
                let field = authorization.iter().all(|byte| (b' '..=b'~').contains(byte));
                let valid = field && authorization.len() <= AUTHORIZATION_BYTES_MAX;
                self.push = Some(SecretVec::from_vec(authorization));
                (valid && receiver.push.as_ref() == Some(&address)).ok_or(Error::Config)?;
            }
            Some(Delivery::Poll) => self.push = None,
            None => {}
        }
        if let Some(description) = config.description {
            (description.len() <= DESCRIPTION_BYTES_MAX).ok_or(Error::Config)?;
            self.description = description;
        }
        Ok(())
    }

    /// Whether the stream gives `event`: a type that its receiver asked for, a gap, or its own verification.
    pub(crate) fn takes(&self, event: &Event) -> bool {
        if event.is(Type::Verification) {
            return event.members.iter().any(|(_, text)| **text == *self.id);
        }
        event.is(Type::Lost) || self.types & (1 << event.kind) != 0
    }

    /// The stream of the record `record` at `key`, or no stream after its end. An authorization that `seal` does not
    /// open, such as after a move with a new site secret, is empty: the receiver then refuses each push.
    ///
    /// The outer `None` is a record of another form.
    #[expect(
        clippy::option_option,
        reason = "a record of an ended stream is not a record of another form"
    )]
    pub(crate) fn read(record: &Record, key: &Key, seal: &SiteSeal, limits: Limits) -> Option<Option<Self>> {
        let Ok(Value::Array(items)) = cbor::decode(&record.data, limits) else {
            return None;
        };
        let (id, types, status, push, description, position, answered, verified) = match items.as_slice() {
            [Value::Text(FORM)] => return Some(None),
            [
                Value::Text(FORM),
                Value::Text(id),
                Value::Unsigned(types),
                Value::Text(status),
                push,
                Value::Text(description),
                Value::Bytes(position),
                answered,
                Value::Unsigned(verified),
            ] => (id, types, status, push, description, position, answered, verified),
            _ => return None,
        };
        let push = match push {
            Value::Null => None,
            Value::Bytes(sealed) => {
                let sealed = Record {
                    version: record.version.clone(),
                    end: None,
                    data: (*sealed).into(),
                };
                Some(
                    seal.open(key, &sealed)
                        .unwrap_or_else(|| SecretVec::from_vec(Vec::new())),
                )
            }
            _ => return None,
        };
        let cursor = Cursor {
            record: Key::new(position).ok()?,
            answered: match answered {
                Value::Null => None,
                Value::Unsigned(answered) => Some(*answered),
                _ => return None,
            },
        };
        Some(Some(Self {
            id: (*id).into(),
            types: *types,
            status: Status::named(status)?,
            push,
            description: (*description).into(),
            cursor,
            verified: *verified,
        }))
    }

    /// The record form of the stream `stream` at `key` and `version`, or of no stream.
    pub(crate) fn form(
        stream: Option<&Self>,
        key: &Key,
        version: &AuthorityVersion,
        seal: &SiteSeal,
        random: &mut ChaCha20Rng,
    ) -> Option<Box<[u8]>> {
        let Some(stream) = stream else {
            return Some(cbor::form([Value::Text(FORM)]));
        };
        let push = match &stream.push {
            Some(authorization) => Some(seal.seal(key, version, authorization, random)?),
            None => None,
        };
        Some(cbor::form([
            Value::Text(FORM),
            Value::Text(&stream.id),
            Value::Unsigned(stream.types),
            Value::Text(stream.status.name()),
            push.as_deref().map_or(Value::Null, Value::Bytes),
            Value::Text(&stream.description),
            Value::Bytes(stream.cursor.record.as_bytes()),
            stream.cursor.answered.map_or(Value::Null, Value::Unsigned),
            Value::Unsigned(stream.verified),
        ]))
    }

    /// The identifier of the stream.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The URI of each type that the receiver gets.
    pub fn events(&self) -> impl Iterator<Item = &'static str> {
        let asked = TYPES.iter().zip(1..).filter(|(_, kind)| self.types & (1 << kind) != 0);
        asked.map(|(uri, _)| *uri)
    }

    /// The status.
    #[must_use]
    pub const fn status(&self) -> Status {
        self.status
    }

    /// Whether the host pushes the events to [`Receiver::push`]. Else the receiver polls.
    #[must_use]
    pub const fn pushes(&self) -> bool {
        self.push.is_some()
    }

    /// The description, or an empty text.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }
}

/// The answer to a poll.
#[derive(Default)]
pub struct Sets {
    /// Each Security Event Token with its `jti`, in the order of the log.
    pub sets: Vec<(String, String)>,
    /// Whether the stream has more events now.
    pub more: bool,
}

// A token names persons.
impl fmt::Debug for Sets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sets({}, more: {})", self.sets.len(), self.more)
    }
}

/// One push of an event to a receiver, which the host sends as an HTTPS POST with `Content-Type:
/// application/secevent+jwt` and `Accept: application/json`.
pub struct Push {
    /// The address: [`Receiver::push`].
    pub address: String,
    /// The secret value of the `Authorization` field, or `None` for no field.
    pub authorization: Option<SecretVec>,
    /// The body: the Security Event Token.
    pub token: String,
}

impl fmt::Debug for Push {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Push").field(&self.address).finish()
    }
}

/// The cause of a refusal of an event stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The site has no receiver.
    Off,
    /// The secret is the secret of no receiver of the site.
    Secret,
    /// The receiver has no stream with the identifier.
    Unknown,
    /// The receiver has a stream, and a receiver has at most one.
    Exists,
    /// A value of the receiver for its stream is not valid, or the push address is not the address of the receiver.
    Config,
    /// The last verification event was less than [`VERIFY_INTERVAL`] ago.
    Early,
    /// The receiver did not take a pushed event: the status of its answer, or `None` for no complete answer. The next
    /// pass sends the event again.
    Push(Option<u16>),
    /// A value of a [`Receiver`] is not valid, two receivers have one audience, or no effect pushes to its address.
    Receiver,
    /// The stream record has another form.
    Record,
}

impl Recover for Error {
    fn recovery(&self) -> Recovery {
        match self {
            Self::Early | Self::Push(_) => Recovery::Restart,
            _ => Recovery::Refuse,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Off => "the site has no receiver of events",
            Self::Secret => "the secret is the secret of no receiver",
            Self::Unknown => "the receiver has no such stream",
            Self::Exists => "the receiver has a stream",
            Self::Config => "a value of the stream is not valid",
            Self::Early => "the last verification event is too recent",
            Self::Push(None) => "the receiver gave no complete answer to a pushed event",
            Self::Push(Some(status)) => return write!(f, "the receiver answered a pushed event with {status}"),
            Self::Receiver => "a receiver of events has a value that is not valid",
            Self::Record => "the stream record has no valid form",
        })
    }
}

impl core::error::Error for Error {}
