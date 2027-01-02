//! The client of `POST /backend`: an application in another process than its `Auth`.

use core::fmt;
use core::pin::Pin;
use core::time::Duration;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use http::header::HeaderMap;
use http::{Request, Response, StatusCode};
use rsauthnz::approval::Operation;
use rsauthnz::auth::call_challenge;
use rsauthnz::cbor::{self, Value};
use rsauthnz::credential;
use rsauthnz::custody::{self, Custody, Handle};
use rsauthnz::grant::{self, Hold};
use rsauthnz::id::{Action, Agent, Audience, Human, Id, Resource};
use rsauthnz::session::assertion::{Checked, Keys};
use rsauthnz::store::driver::Stamp;
use rsauthnz::time::Reading;
use rsauthnz::transition::{OperationId, Recovery};
use rsauthnz_policy::{Change, Tuple};
use rscrypto::ChaCha20Rng;

use crate::routes::backend::limits;
use crate::{Problem, ProblemKind, Refusal, SignedBody, Site};

/// The least time from one request for the keys to the next. A set that is due again at once, such as from an `Auth`
/// whose clock is behind, waits this long.
const RETRY: Duration = Duration::from_secs(1);

/// The problem of a call with no complete answer. The `Auth` can have committed it, so look the operation up.
const UNKNOWN: ProblemKind = ProblemKind::Recovery(Recovery::Lookup);

/// The response of the host to a call, or `None` for no complete response.
type Answer = Pin<Box<dyn Future<Output = Option<Response<Vec<u8>>>> + Send>>;

/// An application in another process than its [`Auth`](rsauthnz::auth::Auth), such as the backend of a managed service.
/// Each method has the name and the result of its operation in the process of the `Auth`:
///
/// - [`Self::assertion`] checks the request of a browser ([`Site::assertion`]). It keeps the assertion keys, so it makes
///   a call only a few times each day.
/// - [`Self::agent`] and [`Self::agent_limited`] check the signed request or the token of an agent
///   ([`Routes::agent`](crate::Routes::agent)).
/// - [`Self::execute`] charges the cost of an operation of an agent and consumes its approval
///   ([`Auth::execute`](rsauthnz::auth::Auth::execute)).
/// - [`Self::hold`], [`Self::capture`], [`Self::void`], and [`Self::hold_outcome`] hold and settle the cost of an
///   operation of an agent, whose effect commits in the store of the application
///   ([`Auth::hold`](rsauthnz::auth::Auth::hold)).
/// - [`Self::change`] changes a relation of a stored policy ([`change`](rsauthnz_policy::change)), such as the owner of a
///   new document.
///
/// A call goes to `POST /backend` of the route set, with a proof of the key of the application that serves only that call.
/// A call for an agent carries the request of the agent, so a backend cannot use a grant with no request of its agent.
///
/// Each error is the [`Problem`] of the `Auth`, so `?` in a handler gives the same response as in its process.
/// [`ProblemKind::Backend`] is the one that the application corrects itself: its credential, its key, or its clock.
///
/// ```
/// use std::sync::Arc;
///
/// use http::{Request, Response};
/// use rsauthnz::custody::{Custody, Handle};
/// use rsauthnz::id::Id;
/// use rsauthnz::time::Reading;
/// use rsauthnz::{auth, random};
/// use rsauthnz_http::{Backend, Problem, Site};
///
/// /// The backend of `app.example`, with its key `key` in `custody`. The site knows the fingerprint of the key.
/// fn connect(
///     client: HttpClient,
///     custody: Arc<dyn Custody>,
///     key: Handle,
///     clock: fn() -> Reading,
/// ) -> Result<Backend, rsauthnz_http::Error> {
///     let site = Site::new("https://app.example")?;
///     let post = move |body| client.post("https://auth.example/backend", "application/cbor", body);
///     Ok(Backend::new(site, auth::audience(), custody, key, clock, random::system, post))
/// }
///
/// /// A route that an agent calls with a signed request.
/// async fn read(backend: &Backend, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Problem> {
///     let action = Id::new("acme", "doc.read").expect("an identifier");
///     let resource = Id::new("acme", "doc-1").expect("an identifier");
///     let caller = backend.agent(&request, &[(&action, &resource)]).await?;
///     Ok(rsauthnz_http::json(format!(r#"{{"reader":"{}"}}"#, caller.agent).into_bytes()))
/// }
/// # struct HttpClient;
/// # impl HttpClient {
/// #     fn post(&self, _: &str, _: &str, _: Vec<u8>) -> impl Future<Output = Option<Response<Vec<u8>>>> + Send + use<> {
/// #         async { None }
/// #     }
/// # }
/// ```
pub struct Backend {
    site: Site,
    audience: Id<Audience>,
    custody: Arc<dyn Custody>,
    clock: Box<dyn Fn() -> Reading + Send + Sync>,
    random: Box<dyn Fn() -> ChaCha20Rng + Send + Sync>,
    post: Box<dyn Fn(Vec<u8>) -> Answer + Send + Sync>,
    state: Mutex<State>,
}

struct State {
    /// The public key of the backend or its workload credential, and the handle of the key.
    identity: Arc<(Vec<u8>, Handle)>,
    keys: Option<Keys>,
    /// The latest time from which the next request for the keys can start.
    retry_at: Duration,
}

/// The agent of a checked request: its identity, its human owner, and the revision of its grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The agent.
    pub agent: Id<Agent>,
    /// The human owner of the agent.
    pub owner: Id<Human>,
    /// The revision of the grant that the check read.
    pub revision: Stamp,
}

impl Backend {
    /// The backend of `site`. `key` is its key in `custody`, an ML-DSA-65 + ECDSA P-256 key, and the `Auth` knows the
    /// [fingerprint](Handle::fingerprint) of it ([`Builder::backend`](rsauthnz::auth::Builder::backend)). A backend with a
    /// workload credential calls [`Self::renew`] before its first call. `audience` is the assertion audience of the `Auth`
    /// ([`auth::audience`](rsauthnz::auth::audience) by default). `clock` is the clock of the host, and `random` gives a
    /// new generator for each signature, such as `rsauthnz::random::system`.
    ///
    /// `post` sends a body to `POST /backend` of the `Auth` over TLS, as `application/cbor`. It gives the complete
    /// response, or `None` when none came within the time and the size that the host permits. It sends each body one time.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    pub fn new<F, R>(
        site: Site,
        audience: Id<Audience>,
        custody: Arc<dyn Custody>,
        key: Handle,
        clock: impl Fn() -> Reading + Send + Sync + 'static,
        random: impl Fn() -> ChaCha20Rng + Send + Sync + 'static,
        post: F,
    ) -> Self
    where
        F: Fn(Vec<u8>) -> R + Send + Sync + 'static,
        R: Future<Output = Option<Response<Vec<u8>>>> + Send + 'static,
    {
        Self {
            site,
            audience,
            custody,
            clock: Box::new(clock),
            random: Box::new(random),
            post: Box::new(move |body| Box::pin(post(body))),
            state: Mutex::new(State {
                identity: Arc::new((key.public_key(), key)),
                keys: None,
                retry_at: Duration::ZERO,
            }),
        }
    }

    /// Takes the first or the next workload credential for the audience of the backend, with the handle of its `cnf` key,
    /// from the workload authority of the `Auth` ([`Builder::workloads`](rsauthnz::auth::Builder::workloads)). Each later
    /// call uses it.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    pub fn renew(&self, credential: Vec<u8>, handle: Handle) {
        self.state().identity = Arc::new((credential, handle));
    }

    /// The checked assertion of the request of a browser with the fields `headers`. Call it before any effect of the
    /// request. When the keys are due, it first requests them, at most once each second, and it checks with the earlier
    /// keys while they serve.
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). One MAC, with no store read. A due request for the keys
    /// adds one call.
    ///
    /// # Errors
    ///
    /// [`ProblemKind::RefreshAssertion`] for no assertion or an ended one: the browser adapter refreshes it, and sends the
    /// request once more. [`Recovery::Wait`] before the first keys, and for an assertion of a key that did not come yet. A
    /// refusal for each other assertion.
    pub async fn assertion(&self, headers: &HeaderMap) -> Result<Checked, Problem> {
        if self.due() {
            let read = |keys: &Value<'_>| match keys {
                Value::Bytes(keys) => Keys::from_bytes(keys).ok(),
                _ => None,
            };
            // The call holds no lock.
            if let Ok(keys) = self
                .call(vec![Value::Text("keys")], ProblemKind::Recovery(Recovery::Wait), read)
                .await
            {
                self.state().keys = Some(keys);
            }
        }
        let (now, state) = ((self.clock)(), self.state());
        let keys = state.keys.as_ref().ok_or(ProblemKind::Recovery(Recovery::Wait))?;
        self.site
            .assertion(headers, keys, now)
            .map_err(|problem| match problem.kind() {
                // The set that did not come can have the key of this assertion.
                ProblemKind::Refusal(_) if now.latest().is_ok_and(|latest| latest >= keys.refresh_at()) => {
                    Problem::new(ProblemKind::Recovery(Recovery::Wait), problem)
                }
                _ => problem,
            })
    }

    /// The agent of `request` for `permissions`, each an action on a resource, for an operation with no budget and no
    /// approval. The check takes the replay record of the request, so a request serves one call: name each permission of
    /// its operation. The request of an upload that is not in memory has a [`BodyDigest`](crate::BodyDigest) as its body.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// The errors of [`Routes::agent`](crate::Routes::agent), and [`Recovery::Wait`] for no complete answer: the agent
    /// signs a new request later.
    pub async fn agent<B: SignedBody>(
        &self,
        request: &Request<B>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
    ) -> Result<Caller, Problem> {
        let digest = request.body().covered().digest();
        let call = forward("agent", request, &digest, permissions);
        self.call(call, ProblemKind::Recovery(Recovery::Wait), caller).await
    }

    /// The agent of [`Self::agent`], also for an action that the owner limits. Use it for a request that comes before its
    /// operation, such as an upload: the call of the operation serves the limits.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::agent`], other than for a limited action.
    pub async fn agent_limited<B: SignedBody>(
        &self,
        request: &Request<B>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
    ) -> Result<Caller, Problem> {
        let digest = request.body().covered().digest();
        let call = forward("agent_limited", request, &digest, permissions);
        self.call(call, ProblemKind::Recovery(Recovery::Wait), caller).await
    }

    /// Executes the typed operation `operation` once, under the identity `id`, which `request` of an agent asks for with
    /// `permissions` ([`Auth::execute`](rsauthnz::auth::Auth::execute)). The application builds the operation from its own
    /// inputs. One commit charges its cost and consumes its approval. An operation that needs an approval and has none asks
    /// the owner, and the problem names the approval page ([`Problem::waiting`]): the agent sends the same request again
    /// after the approval.
    ///
    /// Run the effect after each accepted call, with `id` as the idempotency key of its service: a lost answer then never
    /// loses the effect or repeats it. With no such service, run it only for `true`, which at most one call of the
    /// operation gives: then it runs at most one time.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::agent_limited`] and of [`Auth::execute`](rsauthnz::auth::Auth::execute).
    /// [`Recovery::Lookup`] for no complete answer: the agent sends the same operation again with a new signature.
    pub async fn execute<B: SignedBody>(
        &self,
        request: &Request<B>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
        id: &OperationId,
        operation: &Operation,
    ) -> Result<bool, Problem> {
        let digest = request.body().covered().digest();
        let mut call = forward("execute", request, &digest, permissions);
        call.extend([Value::Bytes(id.as_bytes()), Value::Bytes(operation.form())]);
        let first = |value: &Value<'_>| match value {
            Value::Bool(first) => Some(*first),
            _ => None,
        };
        self.call(call, UNKNOWN, first).await
    }

    /// The hold of the typed operation `operation` under the identity `id`, which `request` of an agent asks for with
    /// `permissions`, until `deadline` after now, for an effect that commits in the store of the application. As
    /// [`Self::execute`] does, it charges the cost and consumes the approval, or it asks the owner.
    /// [`Auth::hold`](rsauthnz::auth::Auth::hold) gives the rules of the hold and of its settlement.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::agent_limited`] and of [`Auth::hold`](rsauthnz::auth::Auth::hold).
    /// [`Recovery::Lookup`] for no complete answer: look the hold up with [`Self::hold_outcome`].
    pub async fn hold<B: SignedBody>(
        &self,
        request: &Request<B>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
        id: &OperationId,
        operation: &Operation,
        deadline: Duration,
    ) -> Result<Hold, Problem> {
        let digest = request.body().covered().digest();
        let mut call = forward("hold", request, &digest, permissions);
        call.extend([
            Value::Bytes(id.as_bytes()),
            Value::Bytes(operation.form()),
            Value::Unsigned(deadline.as_secs()),
        ]);
        Ok(self.settled(id, call).await?.ok_or(UNKNOWN)?)
    }

    /// Captures the hold of `operation` after the application committed its effect
    /// ([`Auth::capture`](rsauthnz::auth::Auth::capture)).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::capture`](rsauthnz::auth::Auth::capture). [`Recovery::Lookup`] for no complete answer:
    /// capture it again, which gives the same hold.
    pub async fn capture(&self, operation: &OperationId) -> Result<Hold, Problem> {
        let call = vec![Value::Text("capture"), Value::Bytes(operation.as_bytes())];
        Ok(self.settled(operation, call).await?.ok_or(UNKNOWN)?)
    }

    /// Voids the hold of `operation` after the application committed `refusal`, also with no hold
    /// ([`Auth::void`](rsauthnz::auth::Auth::void)).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::void`](rsauthnz::auth::Auth::void). [`Recovery::Lookup`] for no complete answer: void it
    /// again, which gives the same hold.
    pub async fn void(&self, operation: &OperationId, refusal: grant::Refusal) -> Result<Option<Hold>, Problem> {
        let operand = Value::Bytes(operation.as_bytes());
        let call = vec![Value::Text("void"), operand, Value::Bytes(refusal.reference())];
        self.settled(operation, call).await
    }

    /// The hold of `operation` with its settlement, or `None` for no hold
    /// ([`Auth::hold_outcome`](rsauthnz::auth::Auth::hold_outcome)).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::hold_outcome`](rsauthnz::auth::Auth::hold_outcome). [`Recovery::Lookup`] for no complete
    /// answer: look it up again.
    pub async fn hold_outcome(&self, operation: &OperationId) -> Result<Option<Hold>, Problem> {
        let call = vec![Value::Text("hold_outcome"), Value::Bytes(operation.as_bytes())];
        self.settled(operation, call).await
    }

    /// Commits `change` of a stored policy, with this backend as its actor ([`change`](rsauthnz_policy::change)). The `Auth`
    /// refuses a relation that it does not let this backend change
    /// ([`Builder::backend`](rsauthnz::auth::Builder::backend)), and each change of the rules.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One call.
    ///
    /// # Errors
    ///
    /// [`ProblemKind::Backend`] for a change that the backend cannot make, and the errors of
    /// [`change`](rsauthnz_policy::change). [`Recovery::Lookup`] for no complete answer: make the same change again, which
    /// commits it at most once.
    pub async fn change(&self, change: Change<'_>) -> Result<(), Problem> {
        let call = match change {
            Change::Rules(_) => return Err(ProblemKind::Backend.into()),
            Change::Tuple(tuple, end) => {
                let mut call = related("relate", tuple);
                call.push(end.map_or(Value::Null, |end| Value::Unsigned(end.as_secs())));
                call
            }
            Change::Remove(tuple) => related("unrelate", tuple),
            Change::Link { from, relation, to } => vec![
                Value::Text("link"),
                from.to_cbor(),
                Value::Text(relation.name()),
                Value::Array(to.iter().map(Id::to_cbor).collect()),
            ],
        };
        self.call(call, UNKNOWN, |answer| matches!(answer, Value::Null).then_some(()))
            .await
    }

    /// The hold of `operation` in the answer to `call`, or `None` for no hold.
    async fn settled(&self, operation: &OperationId, call: Vec<Value<'_>>) -> Result<Option<Hold>, Problem> {
        let read = |hold: &Value<'_>| match hold {
            Value::Null => Some(None),
            hold => Hold::from_cbor(hold)
                .ok()
                .filter(|hold| hold.operation == *operation)
                .map(Some),
        };
        self.call(call, UNKNOWN, read).await
    }

    /// What `read` gives for the answer to `call`. No valid answer gives `lost`.
    async fn call<T>(
        &self,
        call: Vec<Value<'_>>,
        lost: ProblemKind,
        read: impl FnOnce(&Value<'_>) -> Option<T>,
    ) -> Result<T, Problem> {
        let encode = |parts| cbor::encode(&Value::Array(parts), limits()).map_err(|_| Refusal::BodyBytes);
        let identity = Arc::clone(&self.state().identity);
        let (credential, handle) = &*identity;
        let (call, now, mut random) = (encode(call)?, (self.clock)(), (self.random)());
        let challenge = call_challenge(&call);
        let proof = credential::prove(
            &*self.custody,
            handle,
            credential,
            &self.audience,
            &challenge,
            now,
            &mut random,
        );
        let proof = proof.await.map_err(|error| {
            let kind = match error {
                credential::Error::Custody(custody::Error::Unavailable) => ProblemKind::Recovery(Recovery::Wait),
                _ => ProblemKind::Backend,
            };
            Problem::new(kind, error)
        })?;
        let body = encode([credential, &proof, &call].map(|part| Value::Bytes(part)).into())?;
        let answer = (self.post)(body).await.ok_or(lost)?;
        if answer.status() != StatusCode::OK {
            return Err(Problem::of(&answer).unwrap_or_else(|| lost.into()));
        }
        let value = cbor::decode(answer.body(), limits()).ok();
        Ok(value.as_ref().and_then(read).ok_or(lost)?)
    }

    /// Whether the keys are due, and no request for them started in the last [`RETRY`]. Then one starts now.
    fn due(&self) -> bool {
        let Ok(latest) = (self.clock)().latest() else {
            return false;
        };
        let mut state = self.state();
        let refresh = state.keys.as_ref().is_none_or(|keys| latest >= keys.refresh_at());
        let due = refresh && latest >= state.retry_at;
        if due {
            state.retry_at = latest.saturating_add(RETRY);
        }
        due
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// The keys are secret, and the credential is of no use in a log.
impl fmt::Debug for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Backend")
            .field("site", &self.site)
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

/// The first members of the call `name` for `request`, whose body has the digest `digest`.
fn forward<'a, B>(
    name: &'a str,
    request: &'a Request<B>,
    digest: &'a [u8],
    permissions: &[(&'a Id<Action>, &'a Id<Resource>)],
) -> Vec<Value<'a>> {
    let permissions = permissions.iter();
    let permissions = permissions.map(|(action, resource)| Value::Array(vec![resource.to_cbor(), action.to_cbor()]));
    let headers = request.headers().iter();
    let headers = headers.map(|(name, value)| {
        let pair = vec![Value::Text(name.as_str()), Value::Bytes(value.as_bytes())];
        Value::Array(pair)
    });
    vec![
        Value::Text(name),
        Value::Text(request.method().as_str()),
        Value::Text(request.uri().path_and_query().map_or("", |target| target.as_str())),
        Value::Array(headers.collect()),
        Value::Bytes(digest),
        Value::Array(permissions.collect()),
    ]
}

/// The first members of the call `name` for a change of `tuple`.
fn related<'a>(name: &'a str, tuple: Tuple<'a>) -> Vec<Value<'a>> {
    vec![
        Value::Text(name),
        tuple.resource.to_cbor(),
        Value::Text(tuple.relation.name()),
        tuple.principal.to_cbor(),
    ]
}

/// The caller of the answer to a check: `[agent, owner, revision]`.
fn caller(value: &Value<'_>) -> Option<Caller> {
    let Value::Array(members) = value else {
        return None;
    };
    let [agent, owner, revision] = members.as_slice() else {
        return None;
    };
    Some(Caller {
        agent: Id::from_cbor(agent).ok()?,
        owner: Id::from_cbor(owner).ok()?,
        revision: Stamp::from_cbor(revision)?,
    })
}
