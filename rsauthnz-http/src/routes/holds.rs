//! The route of the holds of a budget for a backend of the application in another process, such as the backend of a
//! managed service: `POST /holds`.

use core::time::Duration;

use http::Request;
use rsauthnz::auth::call_challenge;
use rsauthnz::cbor::{self, Value};
use rsauthnz::grant::{self, Hold, Settlement};
use rsauthnz::id::{Id, Kind};
use rsauthnz::limits::Limits;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::OperationId;

use super::{Answer, Routes, agents, problem, reply};
use crate::{Problem, Refusal, machine_cbor};

/// The most bytes of the body of `POST /holds`: the signed request of the agent, with its composite signature and
/// credential, the credential and the proof of the backend, and the body of the request of the agent.
pub const HOLD_BYTES_MAX: usize = 64 * 1024;

/// The refusal of the backend itself: the form of its call, its credential, or its proof.
const fn refuse() -> Problem {
    Problem::Refusal(Refusal::Backend)
}

fn id<K: Kind>(text: &str) -> Result<Id<K>, Problem> {
    agents::id(text).map_err(|_| refuse())
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// A call of a backend of the application on the holds of a budget. The body is the CBOR array `[credential,
    /// proof, call]`: the workload credential of the backend, its proof over [`call_challenge`] of `call`, and `call`,
    /// the CBOR form of one array:
    ///
    /// - `["hold", method, target, headers, body, action, resource, operation, unit, cost, deadline]`: the signed
    ///   request of the agent as the backend received it, with each header as `[name, value]`, and the hold of `cost`
    ///   of `unit` until `deadline` seconds after now. The check of the request takes its replay record.
    /// - `["capture", operation]`, `["void", operation, refusal]`, and `["lookup", operation]`.
    ///
    /// The answer is the hold, or `null` for a lookup or a void of no hold ([`rsauthnz::auth::Auth::void`]).
    /// [`Refusal::Backend`] refuses the call, the credential, or the proof of the backend.
    pub(super) async fn holds<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let mut limits = Limits::default();
        // The call is one byte string, and it holds the body of the agent.
        (limits.bytes, limits.string_bytes) = (HOLD_BYTES_MAX, HOLD_BYTES_MAX);
        let body = cbor::decode(machine_cbor(request, HOLD_BYTES_MAX)?, limits).map_err(|_| refuse())?;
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
        let operation = |value: &Value<'_>| match value {
            Value::Bytes(bytes) => OperationId::new(bytes).map_err(|_| refuse()),
            _ => Err(refuse()),
        };
        let hold = match call.as_slice() {
            [
                Value::Text("hold"),
                Value::Text(method),
                Value::Text(target),
                Value::Array(headers),
                Value::Bytes(body),
                Value::Text(action),
                Value::Text(resource),
                held,
                Value::Text(unit),
                Value::Unsigned(cost),
                Value::Unsigned(deadline),
            ] => {
                let mut forwarded = Request::builder().method(*method).uri(*target);
                for header in headers {
                    let Value::Array(pair) = header else {
                        return Err(refuse());
                    };
                    let [Value::Text(name), Value::Bytes(value)] = pair.as_slice() else {
                        return Err(refuse());
                    };
                    forwarded = forwarded.header(*name, *value);
                }
                let forwarded = forwarded.body(*body).map_err(|_| refuse())?;
                let (held, unit, deadline) = (operation(held)?, id(unit)?, Duration::from_secs(*deadline));
                let mut scope = self.agent(&forwarded, &id(action)?, &id(resource)?).await?;
                let target = Value::Text(target);
                let held = self.auth.hold(&mut scope, held, target, &unit, *cost, deadline).await;
                Some(held.map_err(problem)?)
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
