//! The decision point of the site for an enforcement point in another process: the evaluation endpoints and the
//! metadata of the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html).
//!
//! An evaluation names a subject, an action, and a resource:
//!
//! - `subject`: `type` is `human` or `workload`, and `id` is the text form `namespace:value` of the principal. Its
//!   `properties` state the authentication that the enforcement point verified: `user_verified` and
//!   `phishing_resistant`, each `true` or `false`, and `auth_time` in seconds since the Unix epoch. A missing
//!   property states nothing, so a rule that requires it refuses.
//! - `action`: `name` is the text form `namespace:value` of the action.
//! - `resource`: `type` is the namespace of the resource, and `id` is its value.
//!
//! The decision is `true` only when [`Auth::evaluate`](rsauthnz::auth::Auth::evaluate) permits the request. A part
//! that names no identifier of the site, such as a subject of the type `agent`, gives `false`. The route ignores the
//! `context` of a request and each other property: a claim of the caller is not evidence.

use core::time::Duration;

use http::header::{AUTHORIZATION, HeaderValue, WWW_AUTHENTICATE};
use http::{Request, Response, StatusCode};
use rsauthnz::authz::Stated;
use rsauthnz::id::{Action, Id, Kind, Principal, Resource};
use rsauthnz::store::{Journal, Store};
use rscodec::json::{self, Profile::Rfc8259, Slot, Str, Value};

use super::{BODY_BYTES_MAX, Routes, reply};
use crate::{Problem, json as json_reply, machine_json};

/// The path of one evaluation.
pub const EVALUATION: &str = "/access/v1/evaluation";

/// The path of the evaluations of one request.
pub const EVALUATIONS: &str = "/access/v1/evaluations";

/// The path of the metadata of the decision point.
pub const DECISION_METADATA: &str = "/.well-known/authzen-configuration";

/// The most evaluations of one request of [`EVALUATIONS`].
pub const EVALUATIONS_MAX: usize = 64;

/// The most bytes of one string of a request: an identifier in its text form.
const TEXT_BYTES: usize = 2 * 1024 + 128;

/// The limits of the JSON body of an evaluation request: the evaluations, each with its three parts, and the properties
/// of a part, with one level of values inside.
#[expect(clippy::cast_possible_truncation, reason = "each bound fits in a u32")]
const REQUEST: json::Limits = json::Limits {
    input_bytes_max: BODY_BYTES_MAX as u32,
    depth_max: 6,
    string_bytes_max: TEXT_BYTES as u32,
    members_max: 8,
    elements_max: EVALUATIONS_MAX as u32,
    number_digits_max: 20,
};

/// A part of an evaluation: `None` when the evaluation does not have it, and `Some(None)` when it names no identifier
/// of the site.
type Part<T> = Option<Option<T>>;

/// One evaluation as its JSON object gives it.
#[derive(Clone, Default)]
struct Asked {
    subject: Part<(Principal, Stated)>,
    action: Part<Id<Action>>,
    resource: Part<Id<Resource>>,
}

/// When the evaluations of one request stop.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Semantic {
    All,
    FirstDeny,
    FirstPermit,
}

/// The identifier of the text form `namespace:value`.
fn id<K: Kind>(text: &str) -> Option<Id<K>> {
    let (namespace, value) = text.split_once(':')?;
    Id::new(namespace, value).ok()
}

/// The text members `names` of the object `value`, in their order. `other` reads each other member.
fn texts<'a, const N: usize>(
    value: Value<'_, 'a, '_>,
    names: [&str; N],
    mut other: impl FnMut(&Str<'a>, Value<'_, 'a, '_>) -> Result<(), json::Error>,
) -> Result<[Option<String>; N], json::Error> {
    let (mut found, mut buffer) = ([const { None }; N], [0; TEXT_BYTES]);
    let mut members = value.members()?;
    while let Some((key, value)) = members.next()? {
        match names.iter().position(|name| key == *name) {
            Some(at) => found[at] = Some(value.str()?.decode(&mut buffer)?.into()),
            None => other(&key, value)?,
        }
    }
    Ok(found)
}

/// The evaluation of the object `value`. `other` reads each member that is no part of an evaluation. `whole` becomes
/// `false` for a part with no required member.
fn asked<'a>(
    value: Value<'_, 'a, '_>,
    whole: &mut bool,
    mut other: impl FnMut(&Str<'a>, Value<'_, 'a, '_>) -> Result<(), json::Error>,
) -> Result<Asked, json::Error> {
    let mut asked = Asked::default();
    let mut members = value.members()?;
    while let Some((key, value)) = members.next()? {
        if key == "subject" {
            let mut stated = Stated::default();
            let [kind, text] = texts(value, ["type", "id"], |key, value| {
                if *key != "properties" {
                    return value.skip();
                }
                let mut properties = value.members()?;
                while let Some((key, value)) = properties.next()? {
                    if key == "user_verified" {
                        stated.user_verified = value.bool()?;
                    } else if key == "phishing_resistant" {
                        stated.phishing_resistant = value.bool()?;
                    } else if key == "auth_time" {
                        stated.authenticated = Some(Duration::from_secs(value.number()?.to_u64()?));
                    } else {
                        value.skip()?;
                    }
                }
                Ok(())
            })?;
            *whole &= kind.is_some() && text.is_some();
            let principal = match kind.as_deref() {
                Some("human") => text.as_deref().and_then(id).map(Principal::Human),
                Some("workload") => text.as_deref().and_then(id).map(Principal::Workload),
                _ => None,
            };
            asked.subject = Some(principal.map(|principal| (principal, stated)));
        } else if key == "action" {
            let [name] = texts(value, ["name"], |_, value| value.skip())?;
            *whole &= name.is_some();
            asked.action = Some(name.as_deref().and_then(id));
        } else if key == "resource" {
            let [namespace, value] = texts(value, ["type", "id"], |_, value| value.skip())?;
            *whole &= namespace.is_some() && value.is_some();
            asked.resource = Some(
                namespace
                    .zip(value)
                    .and_then(|(namespace, value)| Id::new(&namespace, &value).ok()),
            );
        } else {
            other(&key, value)?;
        }
    }
    Ok(asked)
}

/// A response of `status` with no body.
fn status(status: StatusCode) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    response
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// `POST /access/v1/evaluation` and `POST /access/v1/evaluations`: the decision of the authorization policy for
    /// each evaluation of the JSON body, at most [`EVALUATIONS_MAX`]. The caller gives the secret of an enforcement
    /// point ([`Builder::enforcement`](rsauthnz::auth::Builder::enforcement)) as a bearer token.
    ///
    /// | Answer | Cause |
    /// | --- | --- |
    /// | `200` with `{"decision":…}`, or `{"evaluations":[{"decision":…},…]}` | The decisions, in the order of the evaluations |
    /// | `400` | A body with no valid form, or an evaluation with no subject, action, or resource |
    /// | `401` with `WWW-Authenticate: Bearer` | No secret of an enforcement point |
    /// | `404` | The site has no enforcement point |
    ///
    /// An evaluation takes each part that it does not have from the top level of the body. A body with no evaluation
    /// is one evaluation. `options.evaluations_semantic` is `execute_all`, `deny_on_first_deny`, or
    /// `permit_on_first_permit`: the last two stop at the first decision that they name. The answer has the
    /// `X-Request-ID` of the request.
    pub(super) async fn evaluate<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Response<Vec<u8>> {
        let secret = request.headers().get(AUTHORIZATION);
        let secret = secret.and_then(|field| field.as_bytes().strip_prefix(b"Bearer "));
        let mut response = match self.auth.enforcement_point(secret.unwrap_or_default()) {
            None => status(StatusCode::NOT_FOUND),
            Some(false) => {
                let mut response = status(StatusCode::UNAUTHORIZED);
                let challenge = HeaderValue::from_static("Bearer");
                response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
                response
            }
            Some(true) => {
                let single = request.uri().path() == EVALUATION;
                let decided = self.decisions(request, single).await;
                decided.unwrap_or_else(|problem| problem.response(&self.site))
            }
        };
        if let Some(id) = request.headers().get("x-request-id") {
            response.headers_mut().insert("x-request-id", id.clone());
        }
        response
    }

    /// The answer of the evaluations of `request`: one decision for `single` or a body with no evaluation.
    async fn decisions<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
        single: bool,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let bad = || status(StatusCode::BAD_REQUEST);
        let body = machine_json(request, BODY_BYTES_MAX)?;
        let (mut whole, mut semantic, mut evaluations) = ([true; 2], Some(Semantic::All), Vec::new());
        let [first, rest] = &mut whole;
        let mut scratch = [Slot::EMPTY; 64];
        let read = json::read(body, &REQUEST, Rfc8259, &mut scratch, |reader| {
            asked(reader.value(), first, |key, value| {
                if *key == "evaluations" && !single {
                    let mut elements = value.elements()?;
                    while let Some(element) = elements.next()? {
                        evaluations.push(asked(element, rest, |_, value| value.skip())?);
                    }
                    Ok(())
                } else if *key == "options" {
                    let [named] = texts(value, ["evaluations_semantic"], |_, value| value.skip())?;
                    semantic = match named.as_deref() {
                        None | Some("execute_all") => Some(Semantic::All),
                        Some("deny_on_first_deny") => Some(Semantic::FirstDeny),
                        Some("permit_on_first_permit") => Some(Semantic::FirstPermit),
                        Some(_) => None,
                    };
                    Ok(())
                } else {
                    value.skip()
                }
            })
        });
        let (Ok(top), Some(semantic), [true, true]) = (read, semantic, whole) else {
            return Ok(bad());
        };
        let single = evaluations.is_empty();
        if single {
            evaluations.push(Asked::default());
        }
        let mut decisions = Vec::with_capacity(evaluations.len());
        for asked in evaluations {
            let subject = asked.subject.or_else(|| top.subject.clone());
            let action = asked.action.or_else(|| top.action.clone());
            let resource = asked.resource.or_else(|| top.resource.clone());
            let (Some(subject), Some(action), Some(resource)) = (subject, action, resource) else {
                return Ok(bad());
            };
            let decision = match (subject, action, resource) {
                (Some((principal, stated)), Some(action), Some(resource)) => {
                    match self.auth.evaluate(&principal, &action, &resource, stated).await {
                        Ok(()) => true,
                        Err(rsauthnz::auth::Error::Authorization(_) | rsauthnz::auth::Error::NoPolicy) => false,
                        Err(error) => return Err(super::problem(error)),
                    }
                }
                _ => false,
            };
            decisions.push(decision);
            if semantic
                == (if decision {
                    Semantic::FirstPermit
                } else {
                    Semantic::FirstDeny
                })
            {
                break;
            }
        }
        reply(|place| {
            place.object(|out| match (single, decisions.as_slice()) {
                (true, [decision]) => out.member("decision").bool(*decision),
                _ => out.member("evaluations").array(|items| {
                    decisions
                        .iter()
                        .try_for_each(|decision| items.item().object(|item| item.member("decision").bool(*decision)))
                }),
            })
        })
    }

    /// `GET /.well-known/authzen-configuration`: the metadata of the decision point, with the two evaluation
    /// endpoints, or `404` for a site with no enforcement point.
    pub(super) fn decision_metadata(&self) -> Response<Vec<u8>> {
        if self.auth.enforcement_point(&[]).is_none() {
            return status(StatusCode::NOT_FOUND);
        }
        // An origin has no character to escape.
        let origin = self.auth.relying_party().origin();
        let body = format!(
            r#"{{"policy_decision_point":"{origin}","access_evaluation_endpoint":"{origin}{EVALUATION}","access_evaluations_endpoint":"{origin}{EVALUATIONS}"}}"#
        );
        json_reply(body.into_bytes())
    }
}
