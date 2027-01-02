//! Security events: what a service outside the site learns of each committed change of access, and of each request of an
//! agent that waits for its owner, over the [Shared Signals Framework 1.0].
//!
//! - **Source.** A transition states its events, and its commit keeps them in its audit record. The audit log
//!   ([`Kind::Audit`](crate::store::Kind::Audit)) is the queue, so a commit writes no other record for its events, and
//!   a transition that did not commit gives none.
//! - **Types.** An event has a type of CAEP 1.0 or RISC 1.0, or a type of this library ([`TYPES`]). The
//!   [events guide](https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md) gives each one.
//! - **Receivers.** The application names each service that gets events ([`Receiver`],
//!   [`Builder::events`](crate::auth::Builder::events)). A receiver has one stream: the types that it asks for, its
//!   delivery, and its place in the log.
//! - **Tokens.** Each event is one Security Event Token ([RFC 8417]), signed with the algorithm of its receiver. The
//!   default is the composite ML-DSA-65 + ECDSA P-256, with the issuer key of the site.
//! - **Delivery.** A receiver polls ([RFC 8936], [`Auth::poll_events`](crate::auth::Auth::poll_events)), or the host
//!   pushes ([RFC 8935], [`Auth::push_events`](crate::auth::Auth::push_events)). It gets each event at least one time,
//!   in the order of the log, and a repeat has the `jti` of its first delivery.
//! - **Gap.** When the retention of the audit log ended before a receiver answered, and after a restore of the store,
//!   its stream gives an event of the type `events-lost-1`, never a silent skip.
//!
//! An event names no secret, no credential, and no display name.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::auth::Auth;
//! use rsauthnz::bridge::introspection_secret;
//! use rsauthnz::crypto::Algorithm;
//! use rsauthnz::custody::{FileCustody, Isolation};
//! use rsauthnz::event::{Change, Config, EVENTS_MAX, Receiver};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//!
//! # fn ready<T>(future: impl Future<Output = T>) -> T {
//! #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
//! #     output
//! # }
//! # let dir = std::env::temp_dir().join(format!("rsauthnz-event-example-{}", std::process::id()));
//! # std::fs::create_dir(&dir)?;
//! // Give `secret` to the receiver. The site keeps only its digest.
//! let (secret, digest) = introspection_secret(&mut rsauthnz::random::system())?;
//! let receiver = Receiver {
//!     audience: "https://receiver.example".into(),
//!     secret: digest,
//!     algorithm: Algorithm::Es256,
//!     push: None,
//! };
//! // The clock of the host. A real host reads its system clock.
//! let clock = || Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let custody = FileCustody::open(&dir, Isolation::User)?;
//! let site = Auth::builder("https://app.example", "Example").issuer(FileCustody::open(&dir, Isolation::User)?);
//! let auth = ready(site.events(vec![receiver]).build(Memory::new(Schedule::None), &custody, clock))?;
//!
//! // `rsauthnz-http` makes these calls for the requests of the receiver: a new stream, a test event, and a poll.
//! let receiver = auth.event_receiver(secret.as_bytes())?;
//! let stream = ready(auth.change_stream(receiver, "", Change::Create(Config::default())))?.expect("a new stream");
//! ready(auth.change_stream(receiver, stream.id(), Change::Verify(Some("a test"))))?;
//! let polled = ready(auth.poll_events(receiver, &[], EVENTS_MAX))?;
//! assert_eq!(polled.sets.len(), 1);
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [RFC 8417]: https://www.rfc-editor.org/rfc/rfc8417
//! [RFC 8935]: https://www.rfc-editor.org/rfc/rfc8935
//! [RFC 8936]: https://www.rfc-editor.org/rfc/rfc8936
//! [Shared Signals Framework 1.0]: https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html

mod stream;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::json;

pub(crate) use stream::Cursor;
pub use stream::{Change, Config, Delivery, EVENTS_MAX, Error, Push, Receiver, Sets, Status, Stream, VERIFY_INTERVAL};

use crate::cbor::Value;
use crate::id::{Action, Id};
use crate::jose;
use crate::transition::Key;

macro_rules! types {
    ($($kind:ident = $uri:literal,)*) => {
        /// The type of an event. An audit record keeps its number, so each new type goes at the end.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Type { $($kind,)* }

        /// The URI of each [`Type`], at its number.
        const URIS: &[&str] = &[$($uri,)*];
    };
}

types! {
    Verification = "https://schemas.openid.net/secevent/ssf/event-type/verification",
    Lost = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#events-lost-1",
    SessionEstablished = "https://schemas.openid.net/secevent/caep/event-type/session-established",
    SessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
    CredentialChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change",
    RecoveryChanged = "https://schemas.openid.net/secevent/risc/event-type/recovery-information-changed",
    Recovered = "https://schemas.openid.net/secevent/risc/event-type/recovery-activated",
    AgentEnrolled = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#agent-enrolled-1",
    AgentRevoked = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#agent-revoked-1",
    AgentsStopped = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#agents-stopped-1",
    GrantIssued = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#grant-issued-1",
    GrantChanged = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#grant-changed-1",
    GrantRevoked = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#grant-revoked-1",
    PolicyChanged = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#policy-changed-1",
    RelationChanged = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#relation-changed-1",
    AlgorithmRetired = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#algorithm-retired-1",
    IssuerRotated = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#issuer-rotated-1",
    AccountPurged = "https://schemas.openid.net/secevent/risc/event-type/account-purged",
    ApprovalRequested = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#approval-requested-1",
    GrantRequested = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#grant-requested-1",
    ApprovalEnded = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#approval-ended-1",
}

/// The URI of each type of event that a receiver can ask for. Each stream also gives the verification event of SSF 1.0
/// and `events-lost-1`, also when its receiver did not ask for them.
pub const TYPES: &[&str] = URIS.split_at(1).1;

/// The members of an event that name its subject. Each other member is a claim of its type.
const SUBJECT: [&str; 4] = ["user", "session", "application", "stream"];

/// The members of the subject of an event that a receiver must understand (SSF 1.0, `critical_subject_members`).
pub const SUBJECT_MEMBERS: [&str; 3] = ["user", "session", "application"];

/// An event of a transition, as its audit record keeps it: its type, and each member as a name and a text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Event {
    /// The number of its [`Type`].
    kind: usize,
    members: Vec<(Box<str>, Box<str>)>,
}

impl Event {
    /// The event of `kind` with each member of `members` whose text is not empty.
    pub(crate) fn new(kind: Type, members: &[(&str, &dyn fmt::Display)]) -> Self {
        let members = members
            .iter()
            .map(|(name, text)| (Box::from(*name), text.to_string().into_boxed_str()));
        Self {
            kind: kind as usize,
            members: members.filter(|(_, text)| !text.is_empty()).collect(),
        }
    }

    pub(crate) fn is(&self, kind: Type) -> bool {
        self.kind == kind as usize
    }

    /// The text of the member `name`.
    pub(crate) fn member(&self, name: &str) -> Option<&str> {
        let member = self.members.iter().find(|(member, _)| **member == *name);
        member.map(|(_, text)| &**text)
    }

    /// The form of the event in the audit record: the array of the number of its type, then each name and text.
    pub(crate) fn to_cbor(&self) -> Value<'_> {
        let members = self.members.iter().flat_map(|(name, text)| [&**name, &**text]);
        Value::Array(
            [Value::Unsigned(self.kind as u64)]
                .into_iter()
                .chain(members.map(Value::Text))
                .collect(),
        )
    }

    /// The event of the form `value` of [`Self::to_cbor`].
    pub(crate) fn from_cbor(value: &Value<'_>) -> Option<Self> {
        let Value::Array(items) = value else { return None };
        let [Value::Unsigned(kind), members @ ..] = items.as_slice() else {
            return None;
        };
        let (members, []) = members.as_chunks() else {
            return None;
        };
        let members = members.iter().map(|member| match member {
            [Value::Text(name), Value::Text(text)] => Some(((*name).into(), (*text).into())),
            _ => None,
        });
        Some(Self {
            kind: usize::try_from(*kind).ok().filter(|kind| *kind < URIS.len())?,
            members: members.collect::<Option<_>>()?,
        })
    }

    /// Writes the subject at `place`: the site at `origin`, a user of it, or each named member (SSF 1.0, section 3).
    fn subject(&self, place: json::Place<'_>, origin: &str) -> Result<(), json::Error> {
        let member = |place: json::Place<'_>, name: &str, id: &str| {
            place.object(|member| {
                if matches!(name, "session" | "stream") {
                    member.member("format").str("opaque")?;
                    return member.member("id").str(id);
                }
                member.member("format").str("iss_sub")?;
                member.member("iss").str(origin)?;
                member.member("sub").str(id)
            })
        };
        let named = self.members.iter().filter(|(name, _)| SUBJECT.contains(&&**name));
        match named.collect::<Vec<_>>().as_slice() {
            [] => place.object(|site| {
                site.member("format").str("uri")?;
                site.member("uri").str(origin)
            }),
            [(name, id)] if matches!(&**name, "user" | "stream") => member(place, name, id),
            named => place.object(|complex| {
                complex.member("format").str("complex")?;
                named
                    .iter()
                    .try_for_each(|(name, id)| member(complex.member(name), name, id))
            }),
        }
    }
}

/// An event that a stream owes its receiver.
#[derive(Clone, Debug)]
pub(crate) struct Owed {
    pub(crate) event: Event,
    /// The identifier of the event at each delivery.
    pub(crate) jti: String,
    /// The place of the event: its audit record, and the events of that record before it.
    pub(crate) place: (Key, u64),
    /// The time and the action of its audit. A verification and a gap that a read found have none.
    pub(crate) audit: Option<(Duration, Id<Action>)>,
}

impl Owed {
    /// The gap before the events of the audit record `key`.
    pub(crate) fn lost(jti: String, key: &Key) -> Self {
        Self {
            event: Event::new(Type::Lost, &[]),
            jti,
            place: (key.clone(), 0),
            audit: None,
        }
    }

    /// The claims of the Security Event Token from the site at `origin` with the approval page `page` to `audience`,
    /// issued at `now`.
    pub(crate) fn claims(
        &self,
        origin: &str,
        page: &str,
        audience: &str,
        now: Duration,
    ) -> Result<String, json::Error> {
        let (commit, _) = self.jti.rsplit_once('-').unwrap_or_default();
        jose::object(jose::TOKEN_BYTES_MAX, |set| {
            set.member("iss").str(origin)?;
            set.member("aud").str(audience)?;
            set.member("iat").u64(now.as_secs())?;
            set.member("jti").str(&self.jti)?;
            set.member("txn").str(commit)?;
            self.event.subject(set.member("sub_id"), origin)?;
            set.member("events").object(|events| {
                events.member(URIS[self.event.kind]).object(|event| {
                    for (name, text) in &self.event.members {
                        match &**name {
                            name if SUBJECT.contains(&name) => {}
                            "expires" => event.member(name).u64(text.parse().unwrap_or_default())?,
                            "instance" | "request" if !self.event.is(Type::ApprovalEnded) => {
                                event.member(name).str(text)?;
                                event.member("page").str(&format!("{page}?{name}={text}"))?;
                            }
                            _ => event.member(name).str(text)?,
                        }
                    }
                    let Some((time, action)) = &self.audit else {
                        return Ok(());
                    };
                    event.member("event_timestamp").u64(time.as_secs())?;
                    event
                        .member("reason_admin")
                        .object(|reason| reason.member("en").str(&action.to_string()))
                })
            })
        })
    }
}
