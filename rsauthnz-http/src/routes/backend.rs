//! The route of a backend of the application in another process, such as the backend of a managed service:
//! `POST /backend`. It checks the requests of agents, and it holds and settles the cost of their operations.

use core::time::Duration;

use http::Request;
use rsauthnz::approval::{InstanceId, Operation};
use rsauthnz::auth::call_challenge;
use rsauthnz::authz::Granted;
use rsauthnz::cbor::{self, Value};
use rsauthnz::grant::{self, Hold, Settlement};
use rsauthnz::id::{Id, Kind};
use rsauthnz::limits::Limits;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::OperationId;

use super::{Answer, Routes, agents, problem, reply};
use crate::{BodyDigest, Problem, Refusal, machine_cbor};

/// The most bytes of the body of `POST /backend`: the credential and the proof of the backend, and the target and the
/// fields of the request of the agent, with its composite signature and its credential.
pub const BACKEND_BYTES_MAX: usize = 64 * 1024;

/// The refusal of the backend itself: the form of its call, its credential, or its proof.
const fn refuse() -> Problem {
    Problem::Refusal(Refusal::Backend)
}

fn id<K: Kind>(text: &str) -> Result<Id<K>, Problem> {
    agents::id(text).map_err(|_| refuse())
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

/// The answer to a check: `{"agent","owner","revision"}`.
fn facts(scope: &Granted) -> Answer {
    reply(|place| {
        place.object(|out| {
            out.member("agent").str(&scope.agent().to_string())?;
            out.member("owner").str(&scope.owner().to_string())?;
            out.member("revision").str(&scope.revision().to_string())
        })
    })
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// A call of a backend of the application. The body is the CBOR array `[credential, proof, call]`: the workload
    /// credential of the backend, its proof over [`call_challenge`] of `call`, and `call`, the CBOR form of one array:
    ///
    /// - `["check", method, target, headers, digest, action, resource]`: the signed request of an agent as the backend
    ///   received it, with each header as `[name, value]` and the SHA-256 digest of the body. The check takes its replay
    ///   record, and refuses an action that the owner limits ([`Routes::agent`]).
    /// - `["precheck", …]` with the same members: the check of a request that comes before its operation, such as an
    ///   upload. It admits such an action ([`Routes::agent_limited`]), and the hold of the operation serves its limits.
    /// - `["hold", …, operation, unit, cost, deadline, approval]` after the same members: the hold of `cost` of `unit`
    ///   until `deadline` seconds after now. `approval` is null, or `[instance, form]`: the text of the instance that the
    ///   agent names, and the canonical form of the typed operation that the backend executes
    ///   ([`Operation::form`](rsauthnz::approval::Operation::form)).
    /// - `["capture", operation]`, `["void", operation, refusal]`, and `["lookup", operation]`.
    ///
    /// The answer to a check is `{"agent","owner","revision"}`. Each other answer is the hold, or `null` for a lookup or
    /// a void of no hold ([`rsauthnz::auth::Auth::void`]). [`Refusal::Backend`] refuses the call, the credential, or the
    /// proof of the backend.
    pub(super) async fn backend<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let mut limits = Limits::default();
        // The call is one byte string, and it holds the fields of the request of the agent.
        (limits.bytes, limits.string_bytes) = (BACKEND_BYTES_MAX, BACKEND_BYTES_MAX);
        let body = cbor::decode(machine_cbor(request, BACKEND_BYTES_MAX)?, limits).map_err(|_| refuse())?;
        let Value::Array(body) = body else {
            return Err(refuse());
        };
        let [Value::Bytes(credential), Value::Bytes(proof), Value::Bytes(call)] = body.as_slice() else {
            return Err(refuse());
        };
        let checked = self.auth.backend(credential, proof, &call_challenge(call)).await;
        checked.map_err(|error| match problem(error) {
            Problem::Busy => Problem::Busy,
            _ => refuse(),
        })?;
        let Value::Array(call) = cbor::decode(call, limits).map_err(|_| refuse())? else {
            return Err(refuse());
        };
        let hold = match call.as_slice() {
            [
                Value::Text(name @ ("check" | "precheck" | "hold")),
                Value::Text(method),
                Value::Text(target),
                Value::Array(headers),
                Value::Bytes(digest),
                Value::Text(action),
                Value::Text(resource),
                rest @ ..,
            ] => {
                let forwarded = forwarded(method, target, headers, digest)?;
                let (action, resource) = (id(action)?, id(resource)?);
                match (*name, rest) {
                    ("check", []) => return facts(&self.agent(&forwarded, &action, &resource).await?),
                    ("precheck", []) => return facts(&self.agent_limited(&forwarded, &action, &resource).await?),
                    (
                        "hold",
                        [
                            held,
                            Value::Text(unit),
                            Value::Unsigned(cost),
                            Value::Unsigned(deadline),
                            approval,
                        ],
                    ) => {
                        let (held, unit, approval) = (operation(held)?, id(unit)?, self.approval(approval)?);
                        let approval = approval.as_ref().map(|(instance, approved)| (instance, approved));
                        let mut scope = self.agent_limited(&forwarded, &action, &resource).await?;
                        let (target, deadline) = (Value::Text(target), Duration::from_secs(*deadline));
                        let hold = self
                            .auth
                            .hold(&mut scope, held, target, &unit, *cost, deadline, approval);
                        Some(hold.await.map_err(problem)?)
                    }
                    _ => return Err(refuse()),
                }
            }
            [Value::Text("capture"), held] => Some(self.auth.capture(&operation(held)?).await.map_err(problem)?),
            [Value::Text("void"), held, Value::Bytes(refusal)] => {
                let refusal = grant::Refusal::new(refusal).map_err(|_| refuse())?;
                self.auth.void(&operation(held)?, refusal).await.map_err(problem)?
            }
            [Value::Text("lookup"), held] => self.auth.hold_outcome(&operation(held)?).await.map_err(problem)?,
            _ => return Err(refuse()),
        };
        reply(|place| match &hold {
            None => place.null(),
            Some(hold) => place.object(|out| written(out, hold)),
        })
    }

    /// The approval of a hold: the instance that the agent names, and the operation that the backend executes.
    fn approval(&self, value: &Value<'_>) -> Result<Option<(InstanceId, Operation)>, Problem> {
        let approval = match value {
            Value::Null => return Ok(None),
            Value::Array(approval) => approval.as_slice(),
            _ => return Err(refuse()),
        };
        let [Value::Text(instance), Value::Bytes(form)] = approval else {
            return Err(refuse());
        };
        let approved = self.auth.operation(form).map_err(|_| refuse())?;
        Ok(Some((InstanceId::parse(instance)?, approved)))
    }
}

/// The JSON object of `hold`: each fact that the receipt of the application keeps. The operation and the coordinate of
/// the policy version are in base64url, the revision is the text of its stamp, and the deadline is in seconds since the
/// Unix epoch.
fn written(out: &mut rscodec::json::Object<'_>, hold: &Hold) -> Result<(), rscodec::json::Error> {
    out.member("operation").base64url(hold.operation.as_bytes())?;
    out.member("agent").str(&hold.agent.to_string())?;
    out.member("owner").str(&hold.owner.to_string())?;
    out.member("revision").str(&hold.revision.to_string())?;
    out.member("policy").base64url(hold.policy.coordinate())?;
    match &hold.approver {
        Some(approver) => out.member("approver").str(&approver.to_string())?,
        None => out.member("approver").null()?,
    }
    out.member("unit").str(&hold.unit.to_string())?;
    out.member("amount").u64(hold.amount)?;
    out.member("deadline").u64(hold.deadline.as_secs())?;
    out.member("settlement").str(match hold.settlement {
        Settlement::Open => "open",
        Settlement::Captured => "captured",
        Settlement::Voided => "voided",
    })
}
