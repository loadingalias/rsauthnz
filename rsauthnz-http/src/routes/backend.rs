//! The route of a backend of the application in another process, such as the backend of a managed service:
//! `POST /backend`. [`Backend`](crate::Backend) is its client.

use core::time::Duration;

use http::Request;
use rsauthnz::auth::Backend;
use rsauthnz::authz::Granted;
use rsauthnz::cbor::{self, Value};
use rsauthnz::grant::{self, Hold};
use rsauthnz::id::{Action, Id, Kind, Principal, Resource};
use rsauthnz::limits::Limits;
use rsauthnz::session;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::{OperationId, Recover as _, Recovery};
use rsauthnz_policy::{By, Change, Relation, Tuple, change};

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

/// The permission of the CBOR array `[resource, action]`.
fn permission(value: &Value<'_>) -> Result<(Id<Action>, Id<Resource>), Problem> {
    match value {
        Value::Array(pair) if let [resource, action] = pair.as_slice() => Ok((id(action)?, id(resource)?)),
        _ => Err(refuse()),
    }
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
    /// A call of a backend of the application. The body is the CBOR array `[credential, proof, call]`: the public key or
    /// the workload credential of the backend, its proof over [`call_challenge`](rsauthnz::auth::call_challenge) of
    /// `call` ([`Auth::backend`](rsauthnz::auth::Auth::backend)), and `call`, the CBOR form of one array:
    ///
    /// - `["keys"]`: the assertion keys ([`Keys::to_bytes`](rsauthnz::session::assertion::Keys::to_bytes)).
    /// - `["agent", method, target, headers, digest, permissions]`: the signed request of an agent as the backend
    ///   received it, with its path and query as the target, each header as `[name, value]`, and the SHA-256 digest of
    ///   its body, and each permission of its operation as `[resource, action]`. The check takes its replay record
    ///   ([`Routes::agent`]), and gives `[agent, owner, revision]`.
    /// - `["agent_limited", …]` with the same members ([`Routes::agent_limited`]).
    /// - `["execute", …, operation, form]` after the same members: the typed operation of the canonical form `form`
    ///   ([`Operation::form`](rsauthnz::approval::Operation::form)), which the backend builds from its own inputs
    ///   ([`Auth::execute`](rsauthnz::auth::Auth::execute)). It gives whether this call committed it.
    /// - `["hold", …, operation, form, deadline]` after the same members: the hold of the operation until `deadline`
    ///   seconds after now ([`Auth::hold`](rsauthnz::auth::Auth::hold)).
    /// - `["capture", operation]`, `["void", operation, refusal]`, and `["hold_outcome", operation]`. These and `hold` give
    ///   the hold ([`Hold::to_cbor`]), or null for a void or a lookup of no hold.
    /// - `["relate", resource, relation, principal, end]`, `["unrelate", resource, relation, principal]`, and `["link",
    ///   resource, relation, resources]`: a change of a stored policy ([`change`]), with the end in seconds since the Unix
    ///   epoch or null. Each one gives null.
    ///
    /// [`Refusal::Backend`] refuses the call, the credential, or the proof of the backend, and a relation that the site
    /// does not let it change.
    pub(super) async fn backend<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = items(machine_cbor(request, BACKEND_BYTES_MAX)?)?;
        let [Value::Bytes(credential), Value::Bytes(proof), Value::Bytes(call)] = body.as_slice() else {
            return Err(refuse());
        };
        let checked = self.auth.backend(credential, proof, call).await;
        let backend = checked.map_err(|error| {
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
                Value::Text(name @ ("agent" | "agent_limited" | "execute" | "hold")),
                Value::Text(method),
                Value::Text(target),
                Value::Array(headers),
                Value::Bytes(digest),
                Value::Array(permissions),
                rest @ ..,
            ] => {
                let forwarded = forwarded(method, target, headers, digest)?;
                let named = permissions.iter().map(permission).collect::<Result<Vec<_>, _>>()?;
                let named: Vec<_> = named.iter().map(|(action, resource)| (action, resource)).collect();
                let typed = |form| self.auth.operation(form).map_err(|_| refuse());
                match (*name, rest) {
                    ("agent", []) => return caller(&self.agent(&forwarded, &named).await?),
                    ("agent_limited", []) => return caller(&self.agent_limited(&forwarded, &named).await?),
                    ("execute", [id, Value::Bytes(form)]) => {
                        let (id, typed) = (operation(id)?, typed(form)?);
                        let mut scope = self.agent_limited(&forwarded, &named).await?;
                        let receipt = self.auth.execute(&mut scope, &id, &typed).await?;
                        return output(&Value::Bool(receipt.is_first()));
                    }
                    ("hold", [id, Value::Bytes(form), Value::Unsigned(deadline)]) => {
                        let (id, typed, deadline) = (operation(id)?, typed(form)?, Duration::from_secs(*deadline));
                        let mut scope = self.agent_limited(&forwarded, &named).await?;
                        Some(self.auth.hold(&mut scope, &id, &typed, deadline).await?)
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
            [
                Value::Text(name @ ("relate" | "unrelate")),
                resource,
                Value::Text(relation),
                principal,
                end @ ..,
            ] => {
                let (resource, relation) = (id(resource)?, writable(&backend, relation)?);
                let principal = Principal::from_cbor(principal).map_err(|_| refuse())?;
                let tuple = Tuple {
                    resource: &resource,
                    relation: &relation,
                    principal: &principal,
                };
                let asked = match (*name, end) {
                    ("relate", [Value::Null]) => Change::Tuple(tuple, None),
                    ("relate", [Value::Unsigned(end)]) => Change::Tuple(tuple, Some(Duration::from_secs(*end))),
                    ("unrelate", []) => Change::Remove(tuple),
                    _ => return Err(refuse()),
                };
                return self.change(&backend, asked).await;
            }
            [Value::Text("link"), from, Value::Text(relation), Value::Array(to)] => {
                let (from, relation) = (id(from)?, writable(&backend, relation)?);
                let to = to.iter().map(id).collect::<Result<Vec<_>, _>>()?;
                let (from, relation, to) = (&from, &relation, to.as_slice());
                return self.change(&backend, Change::Link { from, relation, to }).await;
            }
            _ => return Err(refuse()),
        };
        output(&hold.as_ref().map_or(Value::Null, Hold::to_cbor))
    }

    /// Commits `asked` for `backend`, which can change its relation.
    async fn change(&self, backend: &Backend, asked: Change<'_>) -> Answer {
        change(&self.auth, By::Host(&backend.principal), asked).await?;
        output(&Value::Null)
    }
}

/// The relation `name`, if the site lets `backend` change it.
fn writable(backend: &Backend, name: &str) -> Result<Relation, Problem> {
    let relation = Relation::new(name).map_err(|_| refuse())?;
    backend.actions.contains(relation.guard()).ok_or_else(refuse)?;
    Ok(relation)
}
