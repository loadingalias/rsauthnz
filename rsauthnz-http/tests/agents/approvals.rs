//! Operation approval through the route set: an agent asks for the approval of one operation, its owner reviews it and
//! approves it with a passkey, and the operation of the application consumes it in its own commit.

use rsauthnz::approval::{self, InstanceId};
use rsauthnz::cbor::Value;
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::OperationId;

use super::*;

/// The canonical description of the operation that the agent asks for.
const PUBLISH: &str = "publish doc-1 version 7 to production";

/// Contract: through the routes, an agent asks for the approval of one operation, its owner reviews it and approves it
/// with a passkey, the agent reads the status `approved`, and the operation of the application consumes the approval in
/// its own commit. A session of another account cannot review or approve the instance, a second approval refuses, a
/// changed description refuses, and the status of an unknown or consumed instance refuses with `restart`.
#[test]
fn an_agent_asks_its_owner_who_approves_with_a_passkey_and_the_operation_consumes_the_approval() {
    let site = Site::new("approvals");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let permissions = r#"{"resource":"test:doc-1","action":"test:doc.read","approval":true}"#;
    let (agent, credential) = site.granted(&mut alice, &key, permissions);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);

    let body = format!(r#"{{"resource":"test:doc-1","action":"test:doc.read","description":"{PUBLISH}"}}"#);
    let request = Request::post("https://app.example/approvals")
        .header("content-type", "application/json")
        .body(body.into_bytes())
        .expect("a request");
    let response = ready(site.routes.serve(site.signed(&key, &credential, request, 1)));
    let asked = String::from_utf8(response.into_body()).expect("text");
    let instance = member(&asked, "instance").to_owned();
    assert_eq!(
        member(&asked, "page"),
        format!("https://app.example/approve?instance={instance}"),
        "{asked}"
    );
    let status = |site: &Site| {
        let body = format!(r#"{{"instance":"{instance}"}}"#);
        site.machine("/approvals/status", "application/json", body.as_bytes())
    };
    assert_eq!(status(&site).1, r#"{"status":"pending"}"#);

    let other = Passkey::new(Algorithm::Ed25519, -8, 2);
    let (mut bob, bob_handle) = site.signed_in("bob", &other);
    let review = format!(r#"{{"instance":"{instance}"}}"#);
    let (refused, _) = site.send(&mut bob, "POST", "/approvals/review", review.as_bytes());
    assert_eq!(refused, StatusCode::FORBIDDEN, "another account reviews nothing");

    let reviewed = site.post(&mut alice, "/approvals/review", review.as_bytes());
    let shown = [
        member(&reviewed, "agent"),
        member(&reviewed, "action"),
        member(&reviewed, "resource"),
        member(&reviewed, "description"),
        member(&reviewed, "userVerification"),
    ];
    assert_eq!(
        shown,
        [agent.as_str(), "test:doc.read", "test:doc-1", PUBLISH, "required"]
    );
    let challenge = member(&reviewed, "challenge");
    let mut challenge_bytes = [0; 32];
    Url.decode(challenge.as_bytes(), &mut challenge_bytes)
        .expect("base64url");
    let approve = format!("/approvals/approve?instance={instance}");
    let by_bob = Get::new(&other, RP_ID, ORIGIN, challenge_bytes.to_vec(), bob_handle).json();
    let (refused, _) = site.send(&mut bob, "POST", &approve, &by_bob);
    assert_eq!(
        refused,
        StatusCode::FORBIDDEN,
        "a passkey of another account approves nothing"
    );
    let by_alice = Get::new(&passkey, RP_ID, ORIGIN, challenge_bytes.to_vec(), handle).json();
    assert_eq!(site.post(&mut alice, &approve, &by_alice), "{}");
    let (again, _) = site.send(&mut alice, "POST", &approve, &by_alice);
    assert_ne!(again, StatusCode::OK, "a second approval refuses");
    assert_eq!(status(&site).1, r#"{"status":"approved"}"#);

    // The route of the application: the check of the request of the agent, the consumption, and the commit.
    let request = Request::post("https://app.example/docs/doc-1/publish")
        .body(Vec::new())
        .expect("a request");
    let request = site.signed(&key, &credential, request, 2);
    let (action, resource) = (id::<Action>("test:doc.read"), id::<Resource>("test:doc-1"));
    let mut scope = ready(site.routes.agent(&request, &action, &resource)).expect("a scope");
    let auth = site.routes.auth();
    let id = InstanceId::parse(&instance).expect("an identity");
    let changed = ready(auth.approval_consume(&mut scope, &id, b"publish doc-1 version 8 to production"));
    assert_eq!(
        changed,
        Err(auth::Error::Approval(approval::Error::Operation)),
        "a changed operation refuses"
    );
    ready(auth.approval_consume(&mut scope, &id, PUBLISH.as_bytes())).expect("a consumption");
    let now = site.now();
    let operation = OperationId::new(b"publish-1").expect("an operation identity");
    let proposal = scope
        .propose(operation, Value::Text("publish"), now)
        .expect("a proposal");
    let mut slot = ready(auth.slot()).expect("a slot");
    ready(slot.commit(proposal, Plan::default(), now)).expect("the commit of the operation");
    drop(slot);

    let (ended, answer) = status(&site);
    assert_eq!(
        (ended, answer.as_str()),
        (StatusCode::CONFLICT, r#"{"recovery":"restart"}"#),
        "the operation consumed the approval"
    );
    let unknown = site.machine(
        "/approvals/status",
        "application/json",
        br#"{"instance":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
    );
    assert_eq!(unknown.0, StatusCode::CONFLICT);
}
