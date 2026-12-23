//! The transmitter of the site for its receivers of security events
//! ([`Builder::events`](rsauthnz::auth::Builder::events)): the metadata, the management of a stream, and the poll of the
//! [Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html).
//!
//! A receiver gives its secret as a bearer token, and it has at most one stream. A refusal has the status of the
//! framework and no body:
//!
//! | Status | Cause |
//! | --- | --- |
//! | `400` | A body or a value that is not valid, or another value of a member that the transmitter supplies |
//! | `401` with `WWW-Authenticate: Bearer` | No secret of a receiver |
//! | `404` | No receiver of the site, no such stream, or a poll of a stream that the host pushes |
//! | `409` | A second stream |
//! | `429` | A verification less than [`VERIFY_INTERVAL`] after the last one |

use http::{Method, Request, Response, StatusCode, Uri};
use rsauthnz::auth;
use rsauthnz::event::{
    Change, Config, Delivery, EVENTS_MAX, Error, Receiver, SUBJECT_MEMBERS, Status, Stream, TYPES, VERIFY_INTERVAL,
};
use rsauthnz::store::{Journal, Store};
use rscodec::json::{self, Kind, Profile::Rfc8259, Slot, Value};

use super::{BODY_BYTES_MAX, Routes, problem, reply, status, text, texts};
use crate::bridge::bearer_token;
use crate::{Problem, json as json_reply, machine_json};

/// The path of the metadata of the transmitter, which names each other path.
pub const TRANSMITTER_METADATA: &str = "/.well-known/ssf-configuration";

/// The first part of the path of each endpoint of the transmitter.
pub(super) const ENDPOINTS: &str = "/ssf/";

const STREAM: &str = "/ssf/stream";
const STATUS: &str = "/ssf/status";
const VERIFY: &str = "/ssf/verify";
const POLL: &str = "/ssf/poll";
const KEYS: &str = "/ssf/keys";

/// The delivery methods of the framework: a push (RFC 8935) and a poll (RFC 8936).
const METHODS: [&str; 2] = ["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"];

/// The members of a configuration that the transmitter supplies. A change can only repeat their values.
const SUPPLIED: [&str; 5] = [
    "iss",
    "aud",
    "events_supported",
    "events_delivered",
    "min_verification_interval",
];

/// The limits of the JSON body of a request: the events of a poll, or the types of a stream.
#[expect(clippy::cast_possible_truncation, reason = "BODY_BYTES_MAX (16 KiB) fits in a u32")]
const REQUEST: json::Limits = json::Limits {
    input_bytes_max: BODY_BYTES_MAX as u32,
    depth_max: 4,
    string_bytes_max: 4 * 1024,
    members_max: 32,
    elements_max: 256,
    number_digits_max: 20,
};

/// The members of the JSON body of a request.
#[derive(Default)]
struct Asked {
    stream: Option<String>,
    status: Option<String>,
    state: Option<String>,
    config: Config,
    /// Each member of [`SUPPLIED`].
    supplied: Vec<(&'static str, Vec<String>)>,
    /// The `jti` of each event of `ack` and `setErrs`.
    answered: Vec<String>,
    events_max: usize,
}

/// The texts of `value`: each string of an array, or one string or number.
fn list(mut value: Value<'_, '_, '_>) -> Result<Vec<String>, json::Error> {
    let mut texts = Vec::new();
    match value.kind()? {
        Kind::Array => {
            let mut elements = value.elements()?;
            while let Some(element) = elements.next()? {
                texts.push(text(&element.str()?)?);
            }
        }
        Kind::Number => texts.push(value.number()?.as_str().into()),
        _ => texts.push(text(&value.str()?)?),
    }
    Ok(texts)
}

/// The members of the JSON object `body`.
fn asked(body: &[u8]) -> Result<Asked, json::Error> {
    let mut asked = Asked {
        events_max: EVENTS_MAX,
        ..Asked::default()
    };
    let mut scratch = [Slot::EMPTY; 64];
    let names = ["stream_id", "status", "state", "description"];
    let found = json::read(body, &REQUEST, Rfc8259, &mut scratch, |reader| {
        texts(reader.value(), names, |key, value| {
            if let Some(name) = SUPPLIED.into_iter().find(|name| *key == *name) {
                asked.supplied.push((name, list(value)?));
            } else if *key == "events_requested" {
                asked.config.events = Some(list(value)?);
            } else if *key == "delivery" {
                let names = ["method", "endpoint_url", "authorization_header"];
                let [method, address, authorization] = texts(value, names, |_, value| value.skip())?;
                asked.config.delivery = Some(match METHODS.iter().position(|name| method.as_deref() == Some(name)) {
                    Some(0) => Delivery::Push {
                        address: address.unwrap_or_default(),
                        authorization,
                    },
                    Some(_) => Delivery::Poll,
                    None => return Err(json::Error::new(json::ErrorKind::Type, 0)),
                });
            } else if *key == "ack" {
                asked.answered.extend(list(value)?);
            } else if *key == "setErrs" {
                let mut refused = value.members()?;
                while let Some((jti, value)) = refused.next()? {
                    asked.answered.push(text(&jti)?);
                    value.skip()?;
                }
            } else if *key == "maxEvents" {
                asked.events_max = usize::try_from(value.number()?.to_u64()?).unwrap_or(EVENTS_MAX);
            } else {
                value.skip()?;
            }
            Ok(())
        })
    });
    [asked.stream, asked.status, asked.state, asked.config.description] = found?;
    Ok(asked)
}

/// The answer to a request that an [`Auth`](rsauthnz::auth::Auth) refused.
fn refused<E>(error: auth::Error<E>) -> Result<Response<Vec<u8>>, Problem> {
    let auth::Error::Event(error) = error else {
        return Err(problem(error));
    };
    Ok(status(match error {
        Error::Config => StatusCode::BAD_REQUEST,
        Error::Secret => StatusCode::UNAUTHORIZED,
        Error::Off | Error::Unknown => StatusCode::NOT_FOUND,
        Error::Exists => StatusCode::CONFLICT,
        Error::Early => StatusCode::TOO_MANY_REQUESTS,
        Error::Push(_) | Error::Receiver | Error::Record => StatusCode::INTERNAL_SERVER_ERROR,
    }))
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// `GET /.well-known/ssf-configuration`: the metadata of the transmitter, or `404` for a site with no receiver.
    pub(super) fn transmitter_metadata(&self) -> Result<Response<Vec<u8>>, Problem> {
        if let Err(error @ auth::Error::Event(Error::Off)) = self.auth.event_receiver(&[]) {
            return refused(error);
        }
        // An origin has no character to escape.
        let origin = self.auth.relying_party().origin();
        let body = format!(
            r#"{{"spec_version":"1_0","issuer":"{origin}","jwks_uri":"{origin}{KEYS}",
"configuration_endpoint":"{origin}{STREAM}","status_endpoint":"{origin}{STATUS}",
"verification_endpoint":"{origin}{VERIFY}","delivery_methods_supported":{METHODS:?},
"authorization_schemes":[{{"spec_urn":"urn:ietf:rfc:6750"}}],
"critical_subject_members":{SUBJECT_MEMBERS:?},"default_subjects":"ALL"}}"#
        );
        Ok(json_reply(body.into_bytes()))
    }

    /// The answer of the endpoint of `request`, or `GET /ssf/keys`: the JWK set of the keys that sign the events.
    pub(super) async fn transmit<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let (method, uri) = (request.method(), request.uri());
        if (uri.path(), method) == (KEYS, &Method::GET) {
            let keys = self.auth.event_keys().await;
            return keys.map_or_else(refused, |keys| Ok(json_reply(keys.into_bytes())));
        }
        let secret = bearer_token(request).unwrap_or_default();
        let receiver = match self.auth.event_receiver(secret.as_bytes()) {
            Ok(receiver) => receiver,
            Err(error) => return refused(error),
        };
        let body = match *method {
            Method::GET | Method::DELETE => b"{}",
            _ => machine_json(request, BODY_BYTES_MAX)?,
        };
        let served = self.managed(receiver, method, uri, body).await;
        served.unwrap_or_else(refused)
    }

    /// The answer to `method` at `uri` with the JSON `body` for `receiver`.
    async fn managed(
        &self,
        receiver: &Receiver,
        method: &Method,
        uri: &Uri,
        body: &[u8],
    ) -> Result<Result<Response<Vec<u8>>, Problem>, auth::Error<<S as Store>::Error>> {
        let bad = || auth::Error::Event(Error::Config);
        let unknown = || auth::Error::Event(Error::Unknown);
        let (path, asked) = (uri.path(), asked(body).map_err(|_| bad())?);
        let mut query = uri.query().unwrap_or_default().split('&');
        let id = asked.stream.as_deref();
        let id = id.or_else(|| query.find_map(|pair| pair.strip_prefix("stream_id=")));
        let change = match (path, method) {
            (POLL, &Method::POST) => {
                let polled = self.auth.poll_events(receiver, &asked.answered, asked.events_max);
                let polled = polled.await?;
                // An identifier and a token have no character to escape.
                let sets = polled.sets.iter().map(|(jti, token)| format!(r#""{jti}":"{token}""#));
                let sets = sets.collect::<Vec<_>>().join(",");
                let body = format!(r#"{{"sets":{{{sets}}},"moreAvailable":{}}}"#, polled.more);
                return Ok(Ok(json_reply(body.into_bytes())));
            }
            (STREAM | STATUS, &Method::GET) => {
                let stream = self.auth.event_stream(receiver).await?;
                if let (STREAM, None) = (path, id) {
                    return Ok(reply(|place| {
                        place.array(|items| {
                            let mut streams = stream.iter();
                            streams.try_for_each(|stream| self.describe(items.item(), path, receiver, stream))
                        })
                    }));
                }
                let stream = stream.filter(|stream| Some(stream.id()) == id).ok_or_else(unknown)?;
                return Ok(reply(|place| self.describe(place, path, receiver, &stream)));
            }
            (STREAM, &Method::POST) => Change::Create(asked.config),
            (STREAM, &Method::PATCH) => Change::Update(asked.config),
            (STREAM, &Method::PUT) => {
                let all = || TYPES.iter().map(|uri| (*uri).into()).collect();
                Change::Update(Config {
                    events: Some(asked.config.events.unwrap_or_else(all)),
                    delivery: Some(asked.config.delivery.unwrap_or_default()),
                    description: Some(asked.config.description.unwrap_or_default()),
                })
            }
            (STREAM, &Method::DELETE) => Change::Delete,
            (STATUS, &Method::POST) => {
                let status = asked.status.as_deref().and_then(Status::named);
                Change::Status(status.ok_or_else(bad)?)
            }
            (VERIFY, &Method::POST) => Change::Verify(asked.state.as_deref()),
            _ => return Err(unknown()),
        };
        let created = matches!(change, Change::Create(_));
        let id = id.or_else(|| created.then_some("")).ok_or_else(bad)?;
        if let (Change::Update(_), [_, ..]) = (&change, asked.supplied.as_slice()) {
            let stream = self.auth.event_stream(receiver).await?.ok_or_else(unknown)?;
            let repeats = asked.supplied.iter().all(|(name, values)| {
                let current: Vec<String> = match *name {
                    "iss" => vec![self.auth.relying_party().origin().into()],
                    "aud" => vec![receiver.audience.clone()],
                    "events_supported" => TYPES.iter().map(|uri| (*uri).into()).collect(),
                    "events_delivered" => stream.events().map(Into::into).collect(),
                    _ => vec![VERIFY_INTERVAL.as_secs().to_string()],
                };
                values.len() == current.len() && current.iter().all(|value| values.contains(value))
            });
            repeats.ok_or_else(bad)?;
        }
        let stream = self.auth.change_stream(receiver, id, change).await?;
        let Some(stream) = stream.filter(|_| path != VERIFY) else {
            return Ok(Ok(status(StatusCode::NO_CONTENT)));
        };
        let answer = reply(|place| self.describe(place, path, receiver, &stream));
        Ok(answer.map(|mut answer| {
            if created {
                *answer.status_mut() = StatusCode::CREATED;
            }
            answer
        }))
    }

    /// Writes at `place` the answer of the endpoint `path` for `stream`: its status, or its configuration, which never
    /// has the `authorization_header`.
    fn describe(
        &self,
        place: json::Place<'_>,
        path: &str,
        receiver: &Receiver,
        stream: &Stream,
    ) -> Result<(), json::Error> {
        let origin = self.auth.relying_party().origin();
        place.object(|out| {
            out.member("stream_id").str(stream.id())?;
            if path == STATUS {
                return out.member("status").str(stream.status().name());
            }
            out.member("iss").str(origin)?;
            out.member("aud").str(&receiver.audience)?;
            out.member("events_supported")
                .array(|items| TYPES.iter().try_for_each(|uri| items.item().str(uri)))?;
            for name in ["events_requested", "events_delivered"] {
                out.member(name)
                    .array(|items| stream.events().try_for_each(|uri| items.item().str(uri)))?;
            }
            out.member("delivery").object(|delivery| {
                let [push, poll] = METHODS;
                match receiver.push.as_deref().filter(|_| stream.pushes()) {
                    Some(address) => {
                        delivery.member("method").str(push)?;
                        delivery.member("endpoint_url").str(address)
                    }
                    None => {
                        delivery.member("method").str(poll)?;
                        delivery.member("endpoint_url").str(&format!("{origin}{POLL}"))
                    }
                }
            })?;
            out.member("min_verification_interval").u64(VERIFY_INTERVAL.as_secs())?;
            match stream.description() {
                "" => Ok(()),
                description => out.member("description").str(description),
            }
        })
    }
}
