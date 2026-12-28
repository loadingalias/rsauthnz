//! Operation approval through the route set: an agent asks for the approval of each operation, its owner reviews a set
//! of them and approves the set with one passkey assertion, and each operation of the application consumes its own
//! approval in its own commit.

use core::pin::Pin;

use rsauthnz::approval::{self, Field, FieldKind, FieldValue, InstanceId, Operation, PENDING_MAX, Type};
use rsauthnz::authz::Granted;
use rsauthnz::cbor::Value;
use rsauthnz::grant::DEADLINE_DEFAULT;
use rsauthnz::id::{OperationType, Unit};
use rsauthnz::transition::{self, OperationId};

use super::*;

/// The type of a publication that the site declares: the document, its release, and its price in EUR, which is its
/// cost field.
pub(super) fn publish_type() -> Type {
    let fields = vec![
        Field::new("doc", "Document", FieldKind::Resource),
        Field::new("release", "Release", FieldKind::Text { max: 32 }),
        Field::new(
            "price",
            "Price",
            FieldKind::Amount {
                unit: id::<Unit>("iso4217:EUR"),
                decimals: 2,
            },
        ),
    ];
    Type::new(id::<OperationType>("test:publish"), 1, "Publish", fields, Some("price")).expect("a type")
}

/// The site `name` that declares [`publish_type`].
fn publishing(name: &str) -> Site {
    Site::with(name, |build| build.operation(publish_type()))
}

/// The body of the approval request of the publication of the release `release` of `doc-1` for `price` cents.
pub(super) fn publish(release: &str, price: u64) -> String {
    format!(
        r#"{{"resource":"test:doc-1","action":"test:doc.read","type":"test:publish","version":1,"values":{{"doc":"test:doc-1","release":"{release}","price":"{price}"}}}}"#
    )
}

/// The publication of [`publish`], as the route of the application builds it from its own inputs.
pub(super) fn published(auth: &rsauthnz::auth::Auth<Memory>, release: &str, price: u64) -> Operation {
    let declared = auth
        .operation_type(&id::<OperationType>("test:publish"), 1)
        .expect("the declared type");
    let values = vec![
        FieldValue::Text("test:doc-1".into()),
        FieldValue::Text(release.into()),
        FieldValue::Number(price),
    ];
    Operation::new(declared, values).expect("an operation")
}

/// The permission of an approval of the read of `doc-1`.
pub(super) const PERMISSIONS: &str = r#"{"resource":"test:doc-1","action":"test:doc.read","approval":true}"#;

/// The permission of the read of `doc-1` with a budget of 1000 cents of EUR, and an approval of each cost over 50.
pub(super) const THRESHOLD: &str =
    r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":1000,"threshold":50}}"#;

impl Site {
    /// The scope of a request of the agent with `key` and `credential` for the action on `doc-1`, signed with the nonce
    /// `nonce`.
    pub(super) fn limited(&self, key: &AgentKey, credential: &[u8], nonce: u8) -> Granted {
        let request = Request::post("https://app.example/docs/doc-1/publish").body(Vec::new());
        let request = self.signed(key, credential, request.expect("a request"), nonce);
        let (action, resource) = (id::<Action>("test:doc.read"), id::<Resource>("test:doc-1"));
        ready(self.routes.agent_limited(&request, &action, &resource)).expect("a scope")
    }

    /// Executes `operation` in `scope` under the identity `identity` with the approval `instance`. It gives `None` when
    /// the owner approves first, and else whether the receipt is the first one.
    pub(super) fn publish(
        &self,
        scope: &mut Granted,
        identity: &str,
        operation: &Operation,
        instance: Option<&InstanceId>,
    ) -> Result<Option<bool>, auth::Error<memory::Error>> {
        let identity = OperationId::new(identity.as_bytes()).expect("an operation identity");
        let receipt = ready(self.routes.auth().execute(scope, &identity, operation, instance))?;
        Ok(receipt.map(|receipt| receipt.is_first()))
    }

    /// The answer to the approval request `body` of the agent with `key` and `credential`, signed with the nonce `nonce`.
    pub(super) fn ask(&self, key: &AgentKey, credential: &[u8], body: String, nonce: u8) -> (StatusCode, String) {
        let request = Request::post("https://app.example/approvals")
            .header("content-type", "application/json")
            .body(body.into_bytes())
            .expect("a request");
        let response = ready(self.routes.serve(self.signed(key, credential, request, nonce)));
        let status = response.status();
        (status, String::from_utf8(response.into_body()).expect("text"))
    }
}

/// The path of the approval of the set of the review `reviewed`, and the challenge of its passkey assertion.
pub(super) fn approval(reviewed: &str) -> (String, Vec<u8>) {
    let path = format!("/approvals/approve?set={}", member(reviewed, "set"));
    (path, decoded(member(reviewed, "challenge")))
}

/// The output of `future` if it completes at this poll.
pub(super) fn poll<F: Future>(future: &mut Pin<Box<F>>) -> Option<F::Output> {
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// Contract: through the routes, an agent asks for the approval of two typed operations, its owner reviews their cards
/// from one page link and approves the set with one passkey assertion, the agent reads the status `approved` of each,
/// and each operation of the application consumes its own approval in its own commit. The same operation under the same
/// identity gets the receipt of the first commit, so a lost answer needs no second approval, and only the first receipt
/// says that it is the first. A value outside its kind, a number that is not a string of its digits, and a type that the
/// site does not declare refuse before any commit. A page link of more than [`PENDING_MAX`] instances refuses. A session
/// of another account cannot review or approve the set, a second approval refuses, a changed operation or another
/// identity refuses, and the status of an unknown or consumed instance refuses with `restart`.
#[test]
fn an_agent_asks_its_owner_who_approves_with_a_passkey_and_the_operation_consumes_the_approval() {
    let site = publishing("approvals");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (agent, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);

    let ask = |body, nonce| site.ask(&key, &credential, body, nonce);
    let unknown = publish("7", 0).replace(r#""version":1"#, r#""version":2"#);
    // A JavaScript agent rounds a JSON number above 2^53 − 1, so a number travels only as its digits.
    let rounded = publish("7", 0).replace(r#""price":"0""#, r#""price":0"#);
    for (body, nonce) in [(publish("7\\u202Elave", 0), 1), (unknown, 2), (rounded, 4)] {
        assert_eq!(
            ask(body, nonce),
            (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#.to_owned())
        );
    }
    let (_, asked) = ask(publish("7", 0), 3);
    let instance = member(&asked, "instance").to_owned();
    assert_eq!(
        member(&asked, "page"),
        format!("https://app.example/approve?instance={instance}"),
        "{asked}"
    );
    let (_, asked) = ask(publish("9", 0), 5);
    let second = member(&asked, "instance").to_owned();
    let status = |site: &Site, instance: &str| {
        let body = format!(r#"{{"instance":"{instance}"}}"#);
        site.machine("/approvals/status", "application/json", body.as_bytes())
    };
    assert_eq!(status(&site, &instance).1, r#"{"status":"pending"}"#);

    let other = Passkey::new(Algorithm::Ed25519, -8, 2);
    let (mut bob, bob_handle) = site.signed_in("bob", &other);
    let review = format!(r#"{{"query":"?instance={instance}&instance={second}"}}"#);
    let (refused, _) = site.send(&mut bob, "POST", "/approvals/review", review.as_bytes());
    assert_eq!(refused, StatusCode::FORBIDDEN, "another account reviews nothing");
    let over = vec![format!("instance={instance}"); PENDING_MAX + 1].join("&");
    let over = format!(r#"{{"query":"?{over}"}}"#);
    let (refused, answer) = site.send(&mut alice, "POST", "/approvals/review", over.as_bytes());
    assert_eq!(
        (refused, answer.as_str()),
        (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#)
    );

    let reviewed = site.post(&mut alice, "/approvals/review", review.as_bytes());
    let shown = [
        member(&reviewed, "agent"),
        member(&reviewed, "action"),
        member(&reviewed, "resource"),
        member(&reviewed, "title"),
        member(&reviewed, "userVerification"),
    ];
    assert_eq!(
        shown,
        [agent.as_str(), "test:doc.read", "test:doc-1", "Publish", "required"]
    );
    for field in [
        r#"{"name":"doc","label":"Document","kind":"resource","value":"test:doc-1"}"#,
        r#"{"name":"release","label":"Release","max":32,"kind":"text","value":"7"}"#,
        r#"{"name":"release","label":"Release","max":32,"kind":"text","value":"9"}"#,
        r#"{"name":"price","label":"Price","unit":"iso4217:EUR","decimals":2,"kind":"amount","value":"0"}"#,
    ] {
        assert!(reviewed.contains(field), "{reviewed}");
    }
    let (approve, challenge) = approval(&reviewed);
    let by_bob = Get::new(&other, RP_ID, ORIGIN, challenge.clone(), bob_handle).json();
    let (refused, _) = site.send(&mut bob, "POST", &approve, &by_bob);
    assert_eq!(
        refused,
        StatusCode::FORBIDDEN,
        "a passkey of another account approves nothing"
    );
    let by_alice = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
    assert_eq!(
        site.post(&mut alice, &approve, &by_alice),
        format!(r#"{{"instances":["{instance}","{second}"]}}"#)
    );
    let (again, _) = site.send(&mut alice, "POST", &approve, &by_alice);
    assert_ne!(again, StatusCode::OK, "a second approval refuses");
    for instance in [&instance, &second] {
        assert_eq!(status(&site, instance).1, r#"{"status":"approved"}"#);
    }

    // The route of the application: the check of the request of the agent, and the publication in one commit.
    let execute = |nonce, identity, release, instance| {
        let scope = &mut site.limited(&key, &credential, nonce);
        site.publish(scope, identity, &published(site.routes.auth(), release, 0), instance)
    };
    let first = InstanceId::parse(&instance).expect("an identity");
    let refused = |error| Err(auth::Error::Approval(error));
    assert_eq!(
        execute(6, "publish-1", "7", None),
        Ok(None),
        "no instance: ask the owner"
    );
    assert_eq!(
        execute(7, "publish-1", "8", Some(&first)),
        refused(approval::Error::Operation)
    );
    assert_eq!(execute(8, "publish-1", "7", Some(&first)), Ok(Some(true)));
    assert_eq!(execute(9, "publish-1", "7", Some(&first)), Ok(Some(false)), "a repeat");
    assert_eq!(
        execute(10, "publish-1", "7", None),
        Ok(Some(false)),
        "a repeat with no instance"
    );
    assert_eq!(
        execute(11, "publish-2", "7", Some(&first)),
        refused(approval::Error::Approval)
    );
    assert_eq!(
        execute(12, "publish-1", "9", Some(&first)),
        Err(auth::Error::Transition(transition::Error::Reuse))
    );

    let (ended, answer) = status(&site, &instance);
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

/// Contract: an owner finds each operation and each grant request that waits for their decision, with no identity from the
/// agent, and with what the review of each one shows. Another account finds none. An approval, a denial, and the end
/// of an operation each end its wait.
#[test]
fn an_owner_finds_each_decision_that_waits_and_only_those() {
    let site = publishing("decisions");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let (mut bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    let key = AgentKey::new(9);
    let (agent, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    site.advance(60);
    let list = |browser: &mut Browser| site.send(browser, "GET", "/approvals", b"").1;
    let nothing = r#"{"approvals":[],"requests":[]}"#;
    assert_eq!(list(&mut alice), nothing);

    let mut operations = Vec::new();
    for release in 1..=3 {
        let (_, asked) = site.ask(&key, &credential, publish(&release.to_string(), 0), release);
        let review = format!(r#"{{"query":"?instance={}"}}"#, member(&asked, "instance"));
        let reviewed = site.post(&mut alice, "/approvals/review", review.as_bytes());
        let (_, operation) = reviewed.split_once(r#""operations":["#).expect("the operations");
        let (operation, _) = operation.split_once(r#"],"options""#).expect("the options");
        operations.push((operation.to_owned(), reviewed));
        site.advance(1);
    }
    let ask = site.ask_body(&key, &agent, 4);
    let (_, asked) = site.machine("/grant-requests", "application/json", ask.as_bytes());
    let request = format!(r#"{{"request":"{}"}}"#, member(&asked, "request"));
    let review = site.post(&mut alice, "/grant-requests/review", request.as_bytes());
    let (asked, _) = review.split_once(r#","held""#).expect("the held permissions");
    let [(first, reviewed), (second, _), (third, _)] = operations.as_slice() else {
        panic!("three operations");
    };
    assert_eq!(
        list(&mut alice),
        format!(r#"{{"approvals":[{first},{second},{third}],"requests":[{asked}}}]}}"#)
    );
    assert_eq!(list(&mut bob), nothing);

    let (approve, challenge) = approval(reviewed);
    let assertion = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
    site.post(&mut alice, &approve, &assertion);
    let decided = site.now().estimate().as_secs();
    site.advance(1);
    site.post(&mut alice, "/grant-requests/deny", request.as_bytes());
    assert_eq!(
        list(&mut alice),
        format!(r#"{{"approvals":[{second},{third}],"requests":[]}}"#)
    );
    let decisions = [("approval.deny", decided + 1), ("approval.approve", decided)].map(|(action, time)| {
        format!(r#"{{"action":"rsauthnz:{action}","time":{time},"client":"A browser","agent":"{agent}"}}"#)
    });
    let activity = site.send(&mut alice, "GET", "/activity", b"").1;
    let newest = format!(r#"{{"activity":[{},"#, decisions.join(","));
    assert!(activity.starts_with(&newest), "{activity}");
    site.advance(approval::LIFETIME_MAX.as_secs());
    assert_eq!(list(&mut alice), nothing);
}

/// Contract: a request that serves nothing keeps no place of its owner. An agent and its child hold each of the 16
/// places, also with an approved operation, so another agent of the owner cannot ask. The end of the child, the end or a
/// change of the grant, the end of the agent, and the one stop each end the requests that they cover: the list of the
/// owner has none of them, and other agents ask at once in each freed place. A grant request serves while its agent does.
#[test]
fn the_end_of_an_agent_or_a_change_of_its_grant_frees_the_places_of_its_requests() {
    const JSON: &str = "application/json";
    // The requests that the agent with `key` and `credential` places until one refuses.
    let ask = |site: &Site, key: &AgentKey, credential: &[u8]| -> Vec<String> {
        let asked = (1..).map(|nonce| site.ask(key, credential, publish("1", 0), nonce));
        let placed = asked.map_while(|(status, asked)| (status == StatusCode::ACCEPTED).then_some(asked));
        placed.collect()
    };
    let others = |site: &Site, owner: &mut Browser, seeds: [u8; 2]| {
        let asked = seeds.map(|seed| {
            let key = AgentKey::new(seed);
            let (_, credential) = site.granted(owner, &key, PERMISSIONS);
            ask(site, &key, &credential).len()
        });
        asked.iter().sum::<usize>()
    };
    for (name, path, waits, freed) in [
        ("end-child", "/agents/child/end", [6, 1], 8),
        ("end-grant", "/grants/revoke", [0, 1], 15),
        ("change-grant", "/grants", [0, 1], 15),
        ("end-agent", "/agents/revoke", [0, 0], 16),
        ("end-agents", "/agents/stop", [0, 0], 16),
    ] {
        let site = publishing(name);
        let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
        let (mut alice, handle) = site.signed_in("alice", &passkey);
        let (key, worker) = (AgentKey::new(9), AgentKey::new(10));
        let (agent, _) = site.granted(&mut alice, &key, PERMISSIONS);
        let grant = format!(
            r#"{{"agent":"{agent}","deadline":{},"permissions":[{PERMISSIONS}],"allowance":{{"children":1,"depth":1,"approval":false}}}}"#,
            START + 3_600
        );
        site.post(&mut alice, "/grants", grant.as_bytes());
        let child = site.child_body(&key, &agent, &worker, grant::Approval::Required, 6);
        let (_, child) = site.machine("/agents/child", JSON, child.as_bytes());
        let child = member(&child, "agent");
        let [parent, worked] = [(&key, agent.as_str()), (&worker, child)]
            .map(|(key, agent)| decoded(member(&site.credential(key, agent, 7).1, "credential")));
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        site.advance(60);
        let (status, _) = site.machine("/grant-requests", JSON, site.ask_body(&key, &agent, 8).as_bytes());
        assert_eq!(status, StatusCode::OK);
        let asked = ask(&site, &key, &parent);
        assert_eq!((asked.len(), ask(&site, &worker, &worked).len()), (7, 8));
        assert_eq!(others(&site, &mut alice, [20, 21]), 0, "each place has a request");
        let review = format!(r#"{{"query":"?instance={}"}}"#, member(&asked[0], "instance"));
        let (approve, challenge) = approval(&site.post(&mut alice, "/approvals/review", review.as_bytes()));
        let assertion = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
        site.post(&mut alice, &approve, &assertion);

        if path == "/agents/child/end" {
            let (status, _) = site.machine(path, JSON, site.end_body(&key, &agent, child, 9).as_bytes());
            assert_eq!(status, StatusCode::OK);
        } else {
            let body = match path {
                "/grants" => grant,
                "/agents/stop" => "{}".to_owned(),
                _ => format!(r#"{{"agent":"{agent}"}}"#),
            };
            site.revoke(&mut alice, path, body.as_bytes());
        }
        let (_, list) = site.send(&mut alice, "GET", "/approvals", b"");
        let listed = [r#""title":"#, r#""reason":"#].map(|member| list.matches(member).count());
        assert_eq!(listed, waits, "{name}: {list}");
        assert_eq!(others(&site, &mut alice, [22, 23]), freed, "{name}");
    }
}

/// Contract: an approval page with no `/` at the start of its path would be on another host, and a query or a fragment in
/// the path would hide the identity of the request. The site refuses each such path at its build.
#[test]
fn a_page_path_that_loses_the_owner_refuses_at_the_build() {
    let site = Site::new("approval-page");
    let custody = Arc::new(FileCustody::open(&site.dir, Isolation::User).expect("a custody"));
    for path in ["approve", "/approve?tab=1", "/approve#top"] {
        let build = builder(2, Arc::clone(&custody)).approval_page(path);
        let build = build.build(site.routes.auth().store(), &*custody, clock(&site.seconds));
        let refused = Err(auth::Error::Approval(approval::Error::Page));
        assert_eq!(ready(build).map(drop), refused, "{path}");
    }
}

/// Contract: an approval takes a place of its passkey, as a sign-in does. While the one driver is busy, 8 approvals with
/// one passkey wait, the next one gets `503` at once, and an approval with another passkey waits for its turn. Each
/// waiting approval completes when the driver is free.
#[test]
fn the_approval_after_the_share_of_a_passkey_gets_503_and_another_passkey_waits() {
    let site = publishing("approval-share");
    let owners = [(1, "alice"), (2, "bob")].map(|(seed, name)| {
        let passkey = Passkey::new(Algorithm::Ed25519, -8, seed);
        let (mut browser, handle) = site.signed_in(name, &passkey);
        let key = AgentKey::new(seed);
        let (_, credential) = site.granted(&mut browser, &key, PERMISSIONS);
        (passkey, browser, handle, key, credential)
    });
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    // The browser, the path, and the body of the approval of the instance of the agent of each owner.
    let [alice, bob] = owners.map(|(passkey, mut browser, handle, key, credential)| {
        let (_, asked) = site.ask(&key, &credential, publish("7", 0), 1);
        let review = format!(r#"{{"query":"?instance={}"}}"#, member(&asked, "instance"));
        let (path, challenge) = approval(&site.post(&mut browser, "/approvals/review", review.as_bytes()));
        let body = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
        (browser, path, body)
    });
    let approve = |(browser, path, body): &(Browser, String, Vec<u8>)| {
        Box::pin(site.routes.serve(page(browser, "POST", path, body)))
    };

    let held = ready(site.routes.auth().slot()).expect("the one driver");
    let mut waiting: Vec<_> = (0..8).map(|_| approve(&alice)).collect();
    for request in &mut waiting {
        assert!(poll(request).is_none(), "an approval within the share waits");
    }
    let ninth = poll(&mut approve(&alice)).map(|response| response.status());
    assert_eq!(ninth, Some(StatusCode::SERVICE_UNAVAILABLE));
    let mut other = approve(&bob);
    assert!(poll(&mut other).is_none(), "an approval with another passkey waits");

    drop(held);
    // The first approval commits. Each later one finds no pending instance, because that approval consumed it.
    let statuses: Vec<_> = waiting.into_iter().map(|request| ready(request).status()).collect();
    assert_eq!(statuses[0], StatusCode::OK);
    assert!(
        statuses[1..].iter().all(|status| *status == StatusCode::CONFLICT),
        "{statuses:?}"
    );
    assert_eq!(ready(other).status(), StatusCode::OK);
}

/// Contract: through the routes, the owner grants a budget with a threshold, and the route charges the cost of each
/// operation. An operation at the threshold commits with no approval. An operation over it asks with a typed operation
/// whose cost field holds its cost, the review shows that field, and the approval serves the operation whose charge is
/// that cost. The hold of that operation consumes the approval, a repeated call gives the first hold with no second
/// approval, and another operation gets nothing under the same identity. The agents page gives the spent sum.
#[test]
fn a_budget_charges_each_operation_and_an_operation_over_its_threshold_asks_with_its_cost() {
    let site = publishing("budget");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (_, credential) = site.granted(&mut alice, &key, THRESHOLD);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let auth = site.routes.auth();
    let scope = |nonce| site.limited(&key, &credential, nonce);
    assert_eq!(
        site.publish(&mut scope(1), "publish-1", &published(auth, "6", 50), None),
        Ok(Some(true))
    );

    let hold = |scope: &mut Granted, approval| {
        let publication = OperationId::new(b"publish-2").expect("an operation identity");
        let eur = id::<Unit>("iso4217:EUR");
        ready(auth.hold(scope, publication, Value::Null, &eur, 60, DEADLINE_DEFAULT, approval))
    };
    let mut large = scope(2);
    let refused = grant::Error::Transition(transition::Error::Approval);
    assert_eq!(hold(&mut large, None), Err(auth::Error::Grant(refused)));
    assert!(large.needs_approval());
    let (_, asked) = site.ask(&key, &credential, publish("7", 60), 3);
    let instance = member(&asked, "instance");
    let review = format!(r#"{{"query":"?instance={instance}"}}"#);
    let reviewed = site.post(&mut alice, "/approvals/review", review.as_bytes());
    assert!(
        reviewed.contains(
            r#""name":"price","label":"Price","unit":"iso4217:EUR","decimals":2,"kind":"amount","value":"60""#
        ),
        "{reviewed}"
    );
    let (approve, challenge) = approval(&reviewed);
    let by_alice = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
    assert_eq!(
        site.post(&mut alice, &approve, &by_alice),
        format!(r#"{{"instances":["{instance}"]}}"#)
    );
    let id = InstanceId::parse(instance).expect("an identity");
    let [approved, other] = ["7", "8"].map(|release| published(auth, release, 60));
    let held = hold(&mut large, Some((&id, &approved))).expect("a hold");
    assert!(held.approver.is_some());
    assert_eq!(hold(&mut scope(4), Some((&id, &approved))), Ok(held));
    let reused = Err(auth::Error::Transition(transition::Error::Reuse));
    assert_eq!(hold(&mut scope(5), Some((&id, &other))), reused);

    let (status, list) = site.send(&mut alice, "GET", "/agents", b"");
    assert_eq!(status, StatusCode::OK);
    assert!(
        list.contains(r#""threshold":50"#) && list.contains(r#""sum":110"#),
        "{list}"
    );
}
