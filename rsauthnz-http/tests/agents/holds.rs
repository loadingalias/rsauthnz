//! The holds of a budget through `Auth`, for an application whose effect commits in its own store: the hold, the
//! capture or the void of the application, and the lookup after a lost reply.

use rsauthnz::cbor::{self, Value};
use rsauthnz::credential::ProofDraft;
use rsauthnz::grant::{self, Ack, DEADLINE_DEFAULT, DEADLINE_MAX, Refusal, Settlement};
use rsauthnz::id::{Agent, Unit};
use rsauthnz::transition::OperationId;

use super::*;

/// Contract: through `Auth`, a repeated hold, capture, or void of one operation gives the first outcome, and the
/// lookup gives the hold and its settlement, as the receipt of the application needs after a lost reply. A void after
/// a capture refuses, and the capture keeps the charge.
#[test]
fn a_repeated_hold_capture_or_void_through_auth_gives_the_first_outcome() {
    let site = Site::new("holds");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, _) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let budget = r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":100}}"#;
    let (_, credential) = site.granted(&mut alice, &key, budget);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let (action, resource, eur) = (
        id::<Action>("test:doc.read"),
        id::<Resource>("test:doc-1"),
        id::<Unit>("iso4217:EUR"),
    );
    let auth = site.routes.auth();
    // The route of the application: the check of the signed request of the agent, and the charge of its cost.
    let scope = |nonce: u8, cost: u64| {
        let request = Request::post("https://app.example/docs/doc-1/publish")
            .body(Vec::new())
            .expect("a request");
        let request = site.signed(&key, &credential, request, nonce);
        let mut scope = ready(site.routes.agent(&request, &action, &resource)).expect("a scope");
        ready(auth.charge(&mut scope, &eur, cost)).expect("a charge");
        scope
    };
    let operation = OperationId::new(b"release-1").expect("an operation identity");
    let first = scope(1, 60);
    let held = ready(auth.hold(&first, operation.clone(), Value::Null, DEADLINE_DEFAULT)).expect("a hold");
    assert_eq!(
        (held.amount, held.settlement, held.approver.is_none()),
        (60, Settlement::Open, true)
    );
    // A second hold of the identity, from a new request, gives the first hold, and counts nothing more.
    let again = ready(auth.hold(&scope(2, 40), operation.clone(), Value::Null, DEADLINE_DEFAULT)).expect("a hold");
    assert_eq!(again, held);

    let captured = ready(auth.capture(&operation)).expect("a capture");
    assert_eq!(captured.settlement, Settlement::Captured);
    assert_eq!(ready(auth.capture(&operation)), Ok(captured.clone()));
    let refusal = Refusal::new(b"refusal:release-1").expect("a refusal");
    assert_eq!(
        ready(auth.void(&operation, refusal)),
        Err(rsauthnz::auth::Error::Grant(grant::Error::Settled))
    );
    assert_eq!(ready(auth.hold_outcome(&operation)), Ok(Some(captured)));
    // The capture kept the charge: 60 of 100 units, so 41 more refuse.
    let mut over = {
        let request = Request::post("https://app.example/docs/doc-1/publish")
            .body(Vec::new())
            .expect("a request");
        let request = site.signed(&key, &credential, request, 3);
        ready(site.routes.agent(&request, &action, &resource)).expect("a scope")
    };
    assert_eq!(
        ready(auth.charge(&mut over, &eur, 41)),
        Err(rsauthnz::auth::Error::Grant(grant::Error::Spent))
    );
}

/// Contract (`Ack_bad` of the publication model of Station): the revocation of a grant with an open hold replies
/// `Pending` with that hold and its deadline, so the human does not see the revocation as complete while the
/// application can still commit the effect. After the capture, and after the deadline of an unsettled hold, the lookup
/// replies `Done`. A new memory store loses its records at each start, so its acknowledgements wait 300 s after the
/// replay floor of the start.
#[test]
fn a_revocation_waits_for_each_open_hold_of_the_grant() {
    let site = Site::new("hold-acks");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, _) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let budget = r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":100}}"#;
    let (agent, credential) = site.granted(&mut alice, &key, budget);
    let agent = id::<Agent>(&agent);
    let auth = site.routes.auth();
    let access = access(&site, &alice);
    // The floor of the start: no hold, and a covered effect can still commit for 300 s.
    assert!(matches!(ready(auth.pending(&access, Some(&agent))), Ok(Ack::Pending { holds, .. }) if holds.is_empty()));
    site.advance(DEADLINE_MAX.as_secs());
    assert_eq!(ready(auth.pending(&access, Some(&agent))), Ok(Ack::Done));

    let (action, resource, eur) = (
        id::<Action>("test:doc.read"),
        id::<Resource>("test:doc-1"),
        id::<Unit>("iso4217:EUR"),
    );
    let hold = |nonce: u8, name: &[u8]| {
        let request = Request::post("https://app.example/docs/doc-1/publish")
            .body(Vec::new())
            .expect("a request");
        let request = site.signed(&key, &credential, request, nonce);
        let mut scope = ready(site.routes.agent(&request, &action, &resource)).expect("a scope");
        ready(auth.charge(&mut scope, &eur, 10)).expect("a charge");
        let operation = OperationId::new(name).expect("an operation identity");
        ready(auth.hold(&scope, operation, Value::Null, DEADLINE_DEFAULT)).expect("a hold")
    };
    let (captured, open) = (hold(1, b"release-1"), hold(2, b"release-2"));
    ready(auth.capture(&captured.operation)).expect("a capture");

    let pending = Ok(Ack::Pending {
        holds: vec![open.clone()],
        until: open.deadline,
    });
    assert_eq!(ready(auth.revoke_grant(&access, &agent)), pending);
    assert_eq!(ready(auth.pending(&access, Some(&agent))), pending);
    // The late capture of the application settles the hold, and the revocation is complete.
    ready(auth.capture(&open.operation)).expect("a capture");
    assert_eq!(ready(auth.pending(&access, Some(&agent))), Ok(Ack::Done));
}

/// Contract (`Policy_bad` of the publication model of Station): after a policy change, the acknowledgement names each
/// open hold that checked the earlier version, so the administrator does not see the change as complete while the
/// application can still commit such an effect. A hold of the current version does not hold it up. The change is a
/// server of the same store that starts with the next version.
#[test]
fn a_policy_change_waits_for_each_open_hold_of_the_earlier_version() {
    let site = Site::new("policy-acks");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, _) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let budget = r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":100}}"#;
    let (_, credential) = site.granted(&mut alice, &key, budget);
    // The floor of the start: past it, only open holds keep an acknowledgement pending.
    site.advance(DEADLINE_MAX.as_secs());
    let auth = site.routes.auth();
    let request = Request::post("https://app.example/docs/doc-1/publish")
        .body(Vec::new())
        .expect("a request");
    let request = site.signed(&key, &credential, request, 1);
    let mut scope = ready(site.routes.agent(&request, &id("test:doc.read"), &id("test:doc-1"))).expect("a scope");
    ready(auth.charge(&mut scope, &id::<Unit>("iso4217:EUR"), 10)).expect("a charge");
    let operation = OperationId::new(b"release-1").expect("an operation identity");
    let open = ready(auth.hold(&scope, operation, Value::Null, DEADLINE_DEFAULT)).expect("a hold");
    assert_eq!(
        ready(auth.policy_pending()),
        Ok(Ack::Done),
        "a hold of the current version"
    );

    // The policy change: a server of the same store with the next version.
    // A peer has a root generator of its own, so its operation identities differ.
    let custody = Arc::new(FileCustody::open(&site.dir, Isolation::User).expect("the custody of the site"));
    let version = AuthorityVersion::new(auth::authority(), &[2]).expect("a version");
    let changed = builder(2, Arc::clone(&custody)).authorization(Docs { version }).build(
        auth.store(),
        &*custody,
        clock(&site.seconds),
    );
    let changed = ready(changed).expect("a server with the next version");
    let pending = Ok(Ack::Pending {
        holds: vec![open.clone()],
        until: open.deadline,
    });
    assert_eq!(ready(changed.policy_pending()), pending);
    ready(changed.capture(&open.operation)).expect("a capture");
    assert_eq!(ready(changed.policy_pending()), Ok(Ack::Done));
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
    let encode = |value: &Value<'_>| cbor::encode(value, Limits::default()).expect("a CBOR form");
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
/// changed refuses, and a repeated one refuses at its replay record. Only the workload credential of the backend
/// settles, and its proof serves only the call that it covers.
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
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, _) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let budget = r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":100}}"#;
    let (_, agent_credential) = site.granted(&mut alice, &key, budget);
    site.advance(60);
    let now = || {
        Reading::new(
            Duration::from_secs(site.seconds.load(Ordering::SeqCst)),
            Some(Duration::from_secs(1)),
            ReadingSource::Caller,
        )
    };
    let target = "https://app.example/docs/doc-1/publish";
    let signed = |nonce: u8| {
        let request = Request::post(target).body(b"release 1".to_vec()).expect("a request");
        site.signed(&key, &agent_credential, request, nonce)
    };
    let post = |body: Vec<u8>| site.machine("/holds", "application/cbor", &body);

    let request = signed(1);
    let call = hold_call(&request, target, b"release-1", 60);
    let (status, held) = post(backend_call(&credential, &holder, &call, &call, now()));
    assert_eq!(status, StatusCode::OK, "{held}");
    assert!(
        held.contains(r#""amount":60"#) && held.contains(r#""settlement":"open""#),
        "{held}"
    );
    // The same signed request again, for another operation: its replay record refuses it.
    let again = hold_call(&request, target, b"release-2", 10);
    let (status, _) = post(backend_call(&credential, &holder, &again, &again, now()));
    assert_ne!(
        status,
        StatusCode::OK,
        "a repeated signed request of the agent took a second hold"
    );
    // A covered part of a new signed request changed on its way: the body.
    let mut altered = signed(2);
    *altered.body_mut() = b"release 2".to_vec();
    let altered = hold_call(&altered, target, b"release-3", 10);
    let (status, _) = post(backend_call(&credential, &holder, &altered, &altered, now()));
    assert_ne!(
        status,
        StatusCode::OK,
        "a forwarded request whose body changed took a hold"
    );

    let capture = Value::Array(vec![Value::Text("capture"), Value::Bytes(b"release-1")]);
    // The proof of the lookup serves no capture, and the credential of the agent settles nothing.
    let lookup = Value::Array(vec![Value::Text("lookup"), Value::Bytes(b"release-1")]);
    let (status, _) = post(backend_call(&credential, &holder, &lookup, &capture, now()));
    assert_ne!(status, StatusCode::OK, "a proof of another call captured a hold");
    let (status, _) = post(backend_call(&agent_credential, &holder, &capture, &capture, now()));
    assert_ne!(status, StatusCode::OK, "the credential of an agent captured a hold");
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
}
