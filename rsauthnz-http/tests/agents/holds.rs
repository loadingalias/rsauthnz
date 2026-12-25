//! The holds of a budget through `Auth`, for an application whose effect commits in its own store: the hold, the
//! capture or the void of the application, and the lookup after a lost reply.

use rsauthnz::authz::Granted;
use rsauthnz::cbor;
use rsauthnz::grant::{Ack, DEADLINE_DEFAULT, DEADLINE_MAX, Hold, Refusal, Settlement};
use rsauthnz::id::{Agent, Principal, Unit};
use rsauthnz::store;
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::{self, Audit, Proposal};
use rsauthnz_http::routes::HOLD_BYTES_MAX;

use super::*;

/// The permission of the agent: a budget of 100 EUR for the read of `test:doc-1`.
const BUDGET: &str =
    r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":100}}"#;

/// A site whose agent has the budget [`BUDGET`], and the application behind its route, which commits each effect in its
/// own store.
struct Shop {
    site: Site,
    alice: Browser,
    key: AgentKey,
    agent: Id<Agent>,
    credential: Vec<u8>,
}

impl Shop {
    fn new(site: Site) -> Self {
        let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
        let key = AgentKey::new(9);
        let (agent, credential) = site.granted(&mut alice, &key, BUDGET);
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        site.advance(60);
        Self {
            site,
            alice,
            key,
            agent: id(&agent),
            credential,
        }
    }

    fn auth(&self) -> &Auth<Memory> {
        self.site.routes.auth()
    }

    /// The scope of a new signed request of the agent with a nonce of the byte `nonce`.
    fn scope(&self, nonce: u8) -> Granted {
        let request = Request::post("https://app.example/docs/doc-1/publish")
            .body(Vec::new())
            .expect("a request");
        let request = self.site.signed(&self.key, &self.credential, request, nonce);
        let (action, resource) = (id("test:doc.read"), id("test:doc-1"));
        ready(self.site.routes.agent(&request, &action, &resource)).expect("a scope")
    }

    /// The hold of `cost` for the operation `name` of a new signed request, with the request `request`.
    fn hold_for(
        &self,
        nonce: u8,
        name: &str,
        request: Value<'_>,
        cost: u64,
    ) -> Result<Hold, auth::Error<memory::Error>> {
        let (mut scope, operation, unit) = (self.scope(nonce), operation(name), id::<Unit>("iso4217:EUR"));
        ready(
            self.auth()
                .hold(&mut scope, operation, request, &unit, cost, DEADLINE_DEFAULT),
        )
    }

    fn hold(&self, nonce: u8, name: &str, cost: u64) -> Result<Hold, auth::Error<memory::Error>> {
        self.hold_for(nonce, name, Value::Null, cost)
    }
}

fn operation(name: &str) -> OperationId {
    OperationId::new(name.as_bytes()).expect("an operation identity")
}

fn refusal(reference: &str) -> Refusal {
    Refusal::new(reference.as_bytes()).expect("a refusal")
}

/// Contract: through `Auth`, a repeated hold, capture, or void of one operation gives the first outcome, and the
/// lookup gives the hold and its settlement, as the receipt of the application needs after a lost reply. A repeated
/// hold also gives it when the budget has no room for its cost, and the identity gives nothing to another request. A
/// void after a capture refuses, and the capture keeps the charge.
#[test]
fn a_repeated_hold_capture_or_void_through_auth_gives_the_first_outcome() {
    let shop = Shop::new(Site::new("holds"));
    let (auth, release) = (shop.auth(), operation("release-1"));
    let held = shop.hold(1, "release-1", 60).expect("a hold");
    assert_eq!(
        (held.amount, held.settlement, held.approver.is_none()),
        (60, Settlement::Open, true)
    );
    for nonce in [2, 5] {
        // A second hold of the identity, from a new request, gives the first hold, and counts nothing more.
        assert_eq!(shop.hold(nonce, "release-1", 40), Ok(held.clone()));
        assert_eq!(
            shop.hold_for(nonce + 1, "release-1", Value::Text("release 2"), 40),
            Err(auth::Error::Transition(transition::Error::Reuse))
        );
        // This hold takes the last 40 units, so each charge of the second pass refuses.
        shop.hold(nonce + 2, "release-2", 40)
            .expect("the hold of the last units");
    }

    let captured = ready(auth.capture(&release)).expect("a capture");
    assert_eq!(captured.settlement, Settlement::Captured);
    assert_eq!(ready(auth.capture(&release)), Ok(captured.clone()));
    assert_eq!(
        ready(auth.void(&release, refusal("refusal:release-1"))),
        Err(auth::Error::Grant(grant::Error::Settled))
    );
    assert_eq!(ready(auth.hold_outcome(&release)), Ok(Some(captured.clone())));
    assert_eq!(shop.hold(8, "release-1", 40), Ok(captured));
    // The capture kept the charge.
    let spent = Err(auth::Error::Grant(grant::Error::Spent));
    assert_eq!(shop.hold(9, "release-3", 1), spent);
}

/// Contract: two calls of one operation at the same time, on two servers, give one hold: the hold that the store
/// keeps, with its amount and its deadline. A caller with a later deadline could commit its effect after the
/// application settled the operation as late.
#[test]
fn two_holds_of_one_operation_at_the_same_time_give_the_hold_of_the_store() {
    let shop = Shop::new(Site::new("hold-race"));
    let (auth, peer) = (shop.auth(), shop.site.peer(2, |build| build));
    let (mut scopes, unit) = ([1, 2].map(|nonce| shop.scope(nonce)), id::<Unit>("iso4217:EUR"));
    let [first, second] = &mut scopes;
    // The first call waits for the driver of its server, and the call on the other server commits.
    let slot = ready(auth.slot()).expect("the driver");
    let mut waiting = pin!(auth.hold(first, operation("release-1"), Value::Null, &unit, 10, DEADLINE_MAX));
    let polled = waiting.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending());
    let held = peer
        .routes
        .auth()
        .hold(second, operation("release-1"), Value::Null, &unit, 10, DEADLINE_DEFAULT);
    let held = ready(held).expect("a hold");
    drop(slot);
    assert_eq!(ready(waiting), Ok(held));
}

/// Contract: the application voids an operation that it refused before it knows the hold, such as after a lost reply.
/// The void gives no hold. A later hold of the operation gives `Voided`, so the application commits no effect, and the
/// budget counts nothing.
#[test]
fn a_hold_after_the_void_of_its_operation_is_voided_and_counts_nothing() {
    let shop = Shop::new(Site::new("hold-voided"));
    let auth = shop.auth();
    for _ in 0..2 {
        assert_eq!(
            ready(auth.void(&operation("release-1"), refusal("refusal:late"))),
            Ok(None)
        );
    }
    let late = shop.hold(1, "release-1", 100).expect("the outcome of the operation");
    assert_eq!((late.amount, late.settlement), (100, Settlement::Voided));
    assert_eq!(ready(auth.hold_outcome(&operation("release-1"))), Ok(None));
    assert_eq!(
        shop.hold(2, "release-2", 100).map(|hold| hold.settlement),
        Ok(Settlement::Open)
    );
}

/// Contract (`Ack_bad` and `Pause_bad` of a publication model): the revocation of a grant with an open hold replies
/// `Pending` with that hold and its deadline, so the human does not see the revocation as complete while the
/// application can still commit the effect. Time settles no hold: a transaction that checked the deadline can commit
/// long after it, so the lookup still names the hold, and it replies `Done` only after the settlement. A new memory
/// store loses its records at each start, so its acknowledgements wait 300 s after the replay floor of the start.
#[test]
fn a_revocation_waits_for_each_open_hold_of_the_grant() {
    let shop = Shop::new(Site::new("hold-acks"));
    let (auth, agent) = (shop.auth(), &shop.agent);
    let access = access(&shop.site, &shop.alice);
    // The floor of the start: no hold, and a covered effect can still commit for 300 s.
    assert!(matches!(ready(auth.pending(&access, Some(agent))), Ok(Ack::Pending { holds, .. }) if holds.is_empty()));
    shop.site.advance(DEADLINE_MAX.as_secs());
    assert_eq!(ready(auth.pending(&access, Some(agent))), Ok(Ack::Done));

    let hold = |nonce, name| shop.hold(nonce, name, 10).expect("a hold");
    let (captured, open) = (hold(1, "release-1"), hold(2, "release-2"));
    ready(auth.capture(&captured.operation)).expect("a capture");

    let pending = Ok(Ack::Pending {
        holds: vec![open.clone()],
        until: open.deadline,
    });
    assert_eq!(ready(auth.revoke_grant(&access, agent)), pending);
    shop.site.advance(2 * DEADLINE_MAX.as_secs());
    assert_eq!(ready(auth.pending(&access, Some(agent))), pending);
    // The late capture of the application settles the hold, and the revocation is complete.
    ready(auth.capture(&open.operation)).expect("a capture");
    assert_eq!(ready(auth.pending(&access, Some(agent))), Ok(Ack::Done));
}

/// Contract (`Policy_bad` of a publication model): after a policy change, the acknowledgement names each
/// open hold that checked the earlier version, so the administrator does not see the change as complete while the
/// application can still commit such an effect. The holds of the current version do not hold it up. On a busy site, they
/// fill a page of the read, and the acknowledgement still finds the earlier hold behind them. The change is a commit of
/// the next version and a server that has it, where the owner grants the agent again.
#[test]
fn a_policy_change_waits_for_each_open_hold_of_the_earlier_version() {
    let site = Site::new("policy-acks");
    // The floor of the start: past it, only open holds keep an acknowledgement pending.
    site.advance(DEADLINE_MAX.as_secs());
    let shop = Shop::new(site);
    // The digest of this operation sorts its entry after the entries of the later holds.
    let open = shop.hold(90, "release-90", 10).expect("a hold");

    let [earlier, version] = [1, 2].map(|n| AuthorityVersion::new(auth::authority(), &[n]).expect("a version"));
    let now = shop.site.now();
    let audit = Audit {
        actor: Principal::Workload(id("test:console")),
        action: id("test:policy.change"),
        time: now,
    };
    let change = Proposal::new(operation("policy-2"), audit, &Value::Null, Limits::default());
    let (mut change, policy) = (change.expect("a proposal"), store::policy_key(&auth::authority()));
    let write = change.write(
        policy,
        Some(&earlier),
        version.clone(),
        None,
        Box::from(*b"rsauthnz.policy.1"),
    );
    write.expect("the write of the version");
    let mut slot = ready(shop.auth().slot()).expect("a slot");
    ready(slot.commit(change, Plan::default(), now)).expect("the policy change");
    drop(slot);
    let site = shop.site.peer(2, |build| build.authorization(Docs { version }));
    let mut shop = Shop { site, ..shop };
    let agent = shop.agent.to_string();
    shop.credential = shop.site.grant(&mut shop.alice, &shop.key, &agent, BUDGET, 6);
    for nonce in 1..=64 {
        shop.hold(nonce, &format!("release-{nonce}"), 1).expect("a hold");
    }

    let auth = shop.auth();
    let pending = Ok(Ack::Pending {
        holds: vec![open.clone()],
        until: open.deadline,
    });
    assert_eq!(ready(auth.policy_pending()), pending);
    ready(auth.capture(&open.operation)).expect("a capture");
    assert_eq!(ready(auth.policy_pending()), Ok(Ack::Done));
}

#[path = "../../../examples/backend/tests/authority/mod.rs"]
mod authority;

/// The body of `POST /holds` for `call`: the workload credential `credential`, the proof of `holder` over the challenge
/// of `proved` at `now`, and the encoded `call`. A test gives a `proved` that differs from `call` to reuse a proof.
fn backend_call(
    credential: &[u8],
    holder: &authority::Signer,
    proved: &Value<'_>,
    call: &Value<'_>,
    now: Reading,
) -> Vec<u8> {
    let mut limits = Limits::default();
    (limits.bytes, limits.string_bytes) = (HOLD_BYTES_MAX, HOLD_BYTES_MAX);
    let encode = |value: &Value<'_>| cbor::encode(value, limits).expect("a CBOR form");
    let (proved, call) = (encode(proved), encode(call));
    let audience = Id::new("acme", "app").expect("an audience");
    let challenge = rsauthnz::auth::call_challenge(&proved);
    let draft = ProofDraft::new(
        &authority::trusted(&holder.public),
        credential,
        &audience,
        &challenge,
        now,
    );
    let draft = draft.expect("a proof draft");
    let signature = holder.sign(&draft.to_be_signed());
    let proof = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()));
    encode(&Value::Array(vec![
        Value::Bytes(credential),
        Value::Bytes(&proof.expect("a proof")),
        Value::Bytes(&call),
    ]))
}

/// The call `["hold", …]` that forwards the signed request `request` of the agent, for a hold of `cost` cents of EUR.
fn hold_call<'a>(request: &'a Request<Vec<u8>>, target: &'a str, operation: &'a [u8], cost: u64) -> Value<'a> {
    let headers = request
        .headers()
        .iter()
        .map(|(name, value)| Value::Array(vec![Value::Text(name.as_str()), Value::Bytes(value.as_bytes())]))
        .collect();
    Value::Array(vec![
        Value::Text("hold"),
        Value::Text(request.method().as_str()),
        Value::Text(target),
        Value::Array(headers),
        Value::Bytes(request.body()),
        Value::Text("test:doc.read"),
        Value::Text("test:doc-1"),
        Value::Bytes(operation),
        Value::Text("iso4217:EUR"),
        Value::Unsigned(cost),
        Value::Unsigned(DEADLINE_DEFAULT.as_secs()),
    ])
}

/// Contract: a backend of the application in another process, such as the backend of a managed service, holds,
/// captures, and looks up a hold through `POST /holds`. It forwards the signed request of the agent as it received it,
/// so it cannot spend the budget of an agent with no request of that agent: a forwarded request whose covered parts
/// changed refuses, and a repeated one refuses at its replay record. A new request for the same operation gives the
/// first hold, also when the budget has no room for its cost twice. Only the workload credential of the backend
/// settles, and its proof serves only the call that it covers. A refusal of the backend itself has the status `400`,
/// which no refusal of an agent has, so the backend never tells an agent that its grant refuses. A body that fills
/// `HOLD_BYTES_MAX` passes, and a longer one refuses with `413`.
#[test]
fn a_backend_holds_and_captures_through_the_route_with_the_signed_request_of_the_agent() {
    let start = Reading::new(
        Duration::from_secs(START),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    );
    let holder = authority::Signer::new(9);
    let audience = Id::new("acme", "app").expect("an audience");
    let mut workloads = authority::WorkloadAuthority::new(&holder.public, vec![audience.clone()], start);
    let credential = workloads.credential("backend", audience.clone(), &holder.public, start);
    let site = Site::with("hold-routes", |build| {
        workloads.configure(build.assertions(audience, Duration::from_secs(60)), move || start)
    });
    let shop = Shop::new(site);
    let site = &shop.site;
    let now = || {
        Reading::new(
            Duration::from_secs(site.seconds.load(Ordering::SeqCst)),
            Some(Duration::from_secs(1)),
            ReadingSource::Caller,
        )
    };
    let target = "https://app.example/docs/doc-1/publish";
    let signed_with = |nonce: u8, body: Vec<u8>| {
        let request = Request::post(target).body(body).expect("a request");
        site.signed(&shop.key, &shop.credential, request, nonce)
    };
    let signed = |nonce| signed_with(nonce, b"release 1".to_vec());
    let post = |body: Vec<u8>| site.machine("/holds", "application/cbor", &body);

    let request = signed(1);
    let call = hold_call(&request, target, b"release-1", 60);
    let (status, held) = post(backend_call(&credential, &holder, &call, &call, now()));
    assert_eq!(status, StatusCode::OK, "{held}");
    assert!(
        held.contains(r#""amount":60"#) && held.contains(r#""settlement":"open""#),
        "{held}"
    );
    // The agent repeats the operation in a new request, and a second charge of 60 of the 100 units refuses.
    let request_2 = signed(4);
    let repeated = hold_call(&request_2, target, b"release-1", 60);
    assert_eq!(
        post(backend_call(&credential, &holder, &repeated, &repeated, now())),
        (StatusCode::OK, held)
    );
    // The same signed request again, for another operation: its replay record refuses it.
    let again = hold_call(&request, target, b"release-2", 10);
    let (status, _) = post(backend_call(&credential, &holder, &again, &again, now()));
    assert_eq!(status, StatusCode::FORBIDDEN, "a repeated signed request of the agent");
    // A covered part of a new signed request changed on its way: the body.
    let mut altered = signed(2);
    *altered.body_mut() = b"release 2".to_vec();
    let altered = hold_call(&altered, target, b"release-3", 10);
    let (status, _) = post(backend_call(&credential, &holder, &altered, &altered, now()));
    assert_eq!(status, StatusCode::FORBIDDEN, "a forwarded request whose body changed");

    let capture = Value::Array(vec![Value::Text("capture"), Value::Bytes(b"release-1")]);
    // The proof of the lookup serves no capture, and the credential of the agent settles nothing.
    let lookup = Value::Array(vec![Value::Text("lookup"), Value::Bytes(b"release-1")]);
    let late = Reading::new(
        now().estimate().checked_sub(Duration::from_secs(121)).unwrap(),
        now().bound(),
        ReadingSource::Caller,
    );
    let unknown = Value::Array(vec![Value::Text("settle"), Value::Bytes(b"release-1")]);
    for (refused, body) in [
        (
            "a proof of another call",
            backend_call(&credential, &holder, &lookup, &capture, now()),
        ),
        (
            "the credential of an agent",
            backend_call(&shop.credential, &holder, &capture, &capture, now()),
        ),
        (
            "a stale proof",
            backend_call(&credential, &holder, &capture, &capture, late),
        ),
        (
            "a call with no valid form",
            backend_call(&credential, &holder, &unknown, &unknown, now()),
        ),
        ("a body with no valid form", b"capture".to_vec()),
    ] {
        let answer = (StatusCode::BAD_REQUEST, r#"{"recovery":"refuse"}"#.to_owned());
        assert_eq!(post(body), answer, "{refused}");
    }
    let (status, captured) = post(backend_call(&credential, &holder, &capture, &capture, now()));
    assert_eq!(status, StatusCode::OK, "{captured}");
    assert!(captured.contains(r#""settlement":"captured""#), "{captured}");
    let (status, found) = post(backend_call(&credential, &holder, &lookup, &lookup, now()));
    assert_eq!((status, found), (StatusCode::OK, captured));
    // A void with the refusal of the application.
    let request = signed(3);
    let call = hold_call(&request, target, b"release-4", 10);
    let (status, held) = post(backend_call(&credential, &holder, &call, &call, now()));
    assert_eq!(status, StatusCode::OK, "{held}");
    let void = Value::Array(vec![
        Value::Text("void"),
        Value::Bytes(b"release-4"),
        Value::Bytes(b"refusal:release-4"),
    ]);
    let (status, voided) = post(backend_call(&credential, &holder, &void, &void, now()));
    assert!(
        status == StatusCode::OK && voided.contains(r#""settlement":"voided""#),
        "{voided}"
    );
    // The body of the agent fills the bound of the whole body. The size of a signature varies, so 32 bytes stay free.
    let sized = |nonce, bytes| {
        let request = signed_with(nonce, vec![0; bytes]);
        let call = hold_call(&request, target, b"release-5", 10);
        backend_call(&credential, &holder, &call, &call, now())
    };
    let (status, held) = post(sized(6, HOLD_BYTES_MAX - 32 - sized(5, 0).len()));
    assert_eq!(status, StatusCode::OK, "{held}");
    let (status, _) = post(vec![0; HOLD_BYTES_MAX + 1]);
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}
