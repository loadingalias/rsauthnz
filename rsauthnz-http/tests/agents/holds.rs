//! The holds of a budget through `Auth`, for an application whose effect commits in its own store: the hold, the
//! capture or the void of the application, and the lookup after a lost reply.

use rsauthnz::cbor::Value;
use rsauthnz::grant::{self, DEADLINE_DEFAULT, Refusal, Settlement};
use rsauthnz::id::Unit;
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
