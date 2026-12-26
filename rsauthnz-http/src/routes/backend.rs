//! The route of a backend of the application in another process, such as the backend of a managed service:
//! `POST /backend`. [`Backend`](crate::Backend) is its client.

use core::time::Duration;

use http::Request;
use rsauthnz::approval::{InstanceId, Operation};
use rsauthnz::authz::Granted;
use rsauthnz::cbor::{self, Value};
use rsauthnz::grant::{self, Hold};
use rsauthnz::id::{Id, Kind};
use rsauthnz::limits::Limits;
use rsauthnz::session;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::{OperationId, Recover as _, Recovery};

use super::cli::output;
use super::{Answer, Routes};
use crate::{BodyDigest, Problem, ProblemKind, Refusal, machine_cbor};

/// The most bytes of the body of `POST /backend`: the credential and the proof of the backend, and the target and the
/// fields of the request of the agent, with its composite signature and its credential.
pub const BACKEND_BYTES_MAX: usize = 64 * 1024;

/// The limits of a call of a backend. The call is one byte string, and it holds the fields of the request of the agent.
pub(crate) fn limits() -> Limits {
    let mut limits = Limits::default();
    (limits.bytes, limits.string_bytes) = (BACKEND_BYTES_MAX, BACKEND_BYTES_MAX);
    limits
}

/// The refusal of the backend itself: the form of its call, its credential, or its proof.
fn refuse() -> Problem {
    Refusal::Backend.into()
}

/// The items of the CBOR array `bytes`.
fn items(bytes: &[u8]) -> Result<Vec<Value<'_>>, Problem> {
    match cbor::decode(bytes, limits()) {
        Ok(Value::Array(items)) => Ok(items),
        _ => Err(refuse()),
    }
}

fn id<K: Kind>(value: &Value<'_>) -> Result<Id<K>, Problem> {
    Id::from_cbor(value).map_err(|_| refuse())
}

fn operation(value: &Value<'_>) -> Result<OperationId, Problem> {
    let Value::Bytes(bytes) = value else {
        return Err(refuse());
    };
    OperationId::new(bytes).map_err(|_| refuse())
}

/// The request of an agent as the backend received it, with the SHA-256 digest `digest` of its body.
fn forwarded(method: &str, target: &str, headers: &[Value<'_>], digest: &[u8]) -> Result<Request<BodyDigest>, Problem> {
    let mut request = Request::builder().method(method).uri(target);
    for header in headers {
        let Value::Array(pair) = header else {
            return Err(refuse());
        };
        let [Value::Text(name), Value::Bytes(value)] = pair.as_slice() else {
            return Err(refuse());
        };
        request = request.header(*name, *value);
    }
    let digest = BodyDigest(digest.try_into().map_err(|_| refuse())?);
    request.body(digest).map_err(|_| refuse())
}

/// The answer to a check: `[agent, owner, revision]`.
fn caller(scope: &Granted) -> Answer {
    let revision = scope.revision().to_cbor();
    output(&Value::Array(vec![
        scope.agent().to_cbor(),
        scope.owner().to_cbor(),
        revision,
    ]))
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// A call of a backend of the application. The body is the CBOR array `[credential, proof, call]`: the workload
    /// credential of the backend, its proof over [`call_challenge`](rsauthnz::auth::call_challenge) of `call`, and
    /// `call`, the CBOR form of one array:
    ///
    /// - `["keys"]`: the assertion keys ([`Keys::to_bytes`](rsauthnz::session::assertion::Keys::to_bytes)).
    /// - `["agent", method, target, headers, digest, action, resource]`: the signed request of an agent as the backend
    ///   received it, with its path and query as the target, each header as `[name, value]`, and the SHA-256 digest of
    ///   its body. The check takes its replay record ([`Routes::agent`]), and gives `[agent, owner, revision]`.
    /// - `["agent_limited", …]` with the same members ([`Routes::agent_limited`]).
    /// - `["hold", …, operation, unit, cost, deadline, approval]` after the same members: the hold of `cost` of `unit`
    ///   until `deadline` seconds after now ([`Auth::hold`](rsauthnz::auth::Auth::hold)). `approval` is null, or
    ///   `[instance, form]` with the canonical form of the typed operation that the backend executes
    ///   ([`Operation::form`]).
    /// - `["capture", operation]`, `["void", operation, refusal]`, and `["hold_outcome", operation]`.
    ///
    /// The last four calls give the hold ([`Hold::to_cbor`]), or null for a void or a lookup of no hold.
    /// [`Refusal::Backend`] refuses the call, the credential, or the proof of the backend.
    pub(super) async fn backend<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = items(machine_cbor(request, BACKEND_BYTES_MAX)?)?;
        let [Value::Bytes(credential), Value::Bytes(proof), Value::Bytes(call)] = body.as_slice() else {
            return Err(refuse());
        };
        let checked = self.auth.backend(credential, proof, call).await;
        checked.map_err(|error| {
            let kind = match error.recovery() {
                Recovery::Wait => ProblemKind::Recovery(Recovery::Wait),
                _ => ProblemKind::Refusal(Refusal::Backend),
            };
            Problem::new(kind, error)
        })?;
        let hold = match items(call)?.as_slice() {
            [Value::Text("keys")] => {
                let keys = self.auth.assertion_keys(self.auth.now());
                return output(&Value::Bytes(&keys.map_err(session::Error::Time)?.to_bytes()));
            }
            [
                Value::Text(name @ ("agent" | "agent_limited" | "hold")),
                Value::Text(method),
                Value::Text(target),
                Value::Array(headers),
                Value::Bytes(digest),
                action,
                resource,
                rest @ ..,
            ] => {
                let forwarded = forwarded(method, target, headers, digest)?;
                let (action, resource) = (id(action)?, id(resource)?);
                match (*name, rest) {
                    ("agent", []) => return caller(&self.agent(&forwarded, &action, &resource).await?),
                    ("agent_limited", []) => return caller(&self.agent_limited(&forwarded, &action, &resource).await?),
                    ("hold", [held, unit, Value::Unsigned(cost), Value::Unsigned(deadline), approval]) => {
                        let (held, unit, approval) = (operation(held)?, id(unit)?, self.approval(approval)?);
                        let approval = approval.as_ref().map(|(instance, approved)| (instance, approved));
                        let mut scope = self.agent_limited(&forwarded, &action, &resource).await?;
                        let (target, deadline) = (Value::Text(target), Duration::from_secs(*deadline));
                        let hold = self
                            .auth
                            .hold(&mut scope, held, target, &unit, *cost, deadline, approval);
                        Some(hold.await?)
                    }
                    _ => return Err(refuse()),
                }
            }
            [Value::Text("capture"), held] => Some(self.auth.capture(&operation(held)?).await?),
            [Value::Text("void"), held, Value::Bytes(refusal)] => {
                let refusal = grant::Refusal::new(refusal).map_err(|_| refuse())?;
                self.auth.void(&operation(held)?, refusal).await?
            }
            [Value::Text("hold_outcome"), held] => self.auth.hold_outcome(&operation(held)?).await?,
            _ => return Err(refuse()),
        };
        output(&hold.as_ref().map_or(Value::Null, Hold::to_cbor))
    }

    /// The approval of a hold: the instance that the agent names, and the operation that the backend executes.
    fn approval(&self, value: &Value<'_>) -> Result<Option<(InstanceId, Operation)>, Problem> {
        let approval = match value {
            Value::Null => return Ok(None),
            Value::Array(approval) => approval.as_slice(),
            _ => return Err(refuse()),
        };
        let [Value::Bytes(instance), Value::Bytes(form)] = approval else {
            return Err(refuse());
        };
        let instance = InstanceId::from_bytes((*instance).try_into().map_err(|_| refuse())?);
        Ok(Some((instance, self.auth.operation(form).map_err(|_| refuse())?)))
    }
}
