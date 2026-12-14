//! The holds of a budget through `Auth`, for an application whose effect commits in its own store: the hold, the
//! capture or the void of the application, and the lookup after a lost reply.

use rsauthnz::cbor::Value;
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
