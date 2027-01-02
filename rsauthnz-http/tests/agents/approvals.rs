//! Operation approval through the route set: the site asks the owner about each operation that its agent sends, the
//! owner reviews a set of them and approves the set with one passkey assertion, and each operation consumes its own
//! approval in its own commit.

use core::future::poll_fn;
use core::pin::Pin;

use rsauthnz::approval::{self, Field, FieldKind, FieldValue, Operation, PENDING_MAX, Type, WAIT_DEFAULT, Waiting};
use rsauthnz::authz::Granted;
use rsauthnz::grant::DEADLINE_DEFAULT;
use rsauthnz::id::{OperationType, Unit};
use rsauthnz::transition;
use rsauthnz_http::TYPES;
use rsauthnz_http::routes::DECISION_WAITS_MAX;

use super::holds::operation;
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
pub(super) fn publishing(name: &str) -> Site {
    Site::with(name, |build| build.operation(publish_type()))
}

/// The publication of the release `release` of `doc-1` for `price` cents, as the route of the application builds it from
/// its own inputs.
pub(super) fn published(release: &str, price: u64) -> Operation {
    let values = vec![
        FieldValue::Text("test:doc-1".into()),
        FieldValue::Text(release.into()),
        FieldValue::Number(price),
    ];
    Operation::new(&publish_type(), values).expect("an operation")
}

/// The permission of an approval of the read of `doc-1`.
pub(super) const PERMISSIONS: &str = r#"{"resource":"test:doc-1","action":"test:doc.read","approval":true}"#;

/// The permission of the read of `doc-1` with a budget of 1000 cents of EUR, and an approval of each cost over 50.
pub(super) const THRESHOLD: &str =
    r#"{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":1000,"threshold":50}}"#;

/// The approval that the operation of `executed` waits for.
fn waits<T>(executed: Result<T, auth::Error<memory::Error>>) -> Option<Waiting> {
    match executed {
        Err(auth::Error::Waiting(waiting)) => Some(*waiting),
        _ => None,
    }
}

impl Site {
    /// The scope of a request of the agent with `key` and `credential` for the read of `doc-1`, signed with the nonce
    /// `nonce`.
    pub(super) fn limited(&self, key: &AgentKey, credential: &[u8], nonce: u8) -> Granted {
        let request = Request::post("https://app.example/docs/doc-1/publish").body(Vec::new());
        let request = self.signed(key, credential, request.expect("a request"), nonce);
        let (action, resource) = (id::<Action>("test:doc.read"), id::<Resource>("test:doc-1"));
        ready(self.routes.agent_limited(&request, &[(&action, &resource)])).expect("a scope")
    }

    /// Executes the publication of `release` for `price` cents in `scope` under the identity `identity`. It gives whether
    /// the receipt is the first one.
    pub(super) fn publish(
        &self,
        scope: &mut Granted,
        identity: &str,
        release: &str,
        price: u64,
    ) -> Result<bool, auth::Error<memory::Error>> {
        let (id, typed) = (operation(identity), published(release, price));
        Ok(ready(self.routes.auth().execute(scope, &id, &typed))?.is_first())
    }

    /// The approval that the publication of `release` for `price` cents waits for, after the request of the agent with
    /// `key` and `credential`, signed with the nonce `nonce`.
    pub(super) fn ask(&self, key: &AgentKey, credential: &[u8], release: &str, price: u64, nonce: u8) -> Waiting {
        let scope = &mut self.limited(key, credential, nonce);
        waits(self.publish(scope, release, release, price)).expect("a request to the owner")
    }

    /// The review of the operation that waits as `waiting`, by its owner of `browser`.
    pub(super) fn cards(&self, browser: &mut Browser, waiting: &Waiting) -> String {
        let query = format!(r#"{{"query":"?instance={}"}}"#, waiting.instance.text());
        self.post(browser, "/approvals/review", query.as_bytes())
    }

    /// The approval of the set of the review `reviewed` by its owner of `browser`, with the passkey and the user handle of
    /// `account`.
    pub(super) fn approve(&self, browser: &mut Browser, account: (&Passkey, [u8; 32]), reviewed: &str) {
        let (path, challenge) = approval(reviewed);
        let assertion = Get::new(account.0, RP_ID, ORIGIN, challenge, account.1).json();
        self.post(browser, &path, &assertion);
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

/// Contract: an operation that needs an approval refuses with the approval page, for the agent to give to its owner, and a
/// repeated request asks the owner once. The owner reviews the cards of two operations from one page link and approves
/// the set with one passkey assertion, the agent reads the status `approved` of each, and each operation consumes its
/// own approval in its own commit. The same operation under the same identity gets the receipt of the first commit, so a
/// lost answer needs no second approval, and only the first receipt says that it is the first. A page link of more than
/// [`PENDING_MAX`] instances refuses. A session of another account cannot review or approve the set, and a second approval
/// refuses. A changed operation waits for its own approval, and so does a second operation with the same content. The
/// status of an unknown or consumed instance refuses with `restart`.
#[test]
fn an_agent_asks_its_owner_who_approves_with_a_passkey_and_the_operation_consumes_the_approval() {
    let site = publishing("approvals");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (agent, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);

    let ask = |release, nonce| site.ask(&key, &credential, release, 0, nonce);
    let asked = ask("7", 1);
    let instance = asked.instance.text();
    let (page, expires) = (
        format!("https://app.example/approve?instance={instance}"),
        asked.expires.as_secs(),
    );
    assert_eq!(asked.page, page);
    let refused = auth::Error::<memory::Error>::Waiting(Box::new(asked.clone()));
    let refused = Problem::from(refused).response(site.routes.site());
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        String::from_utf8_lossy(refused.body()),
        format!(
            r#"{{"type":"{TYPES}approval-required","recovery":"refuse","instance":"{instance}","expires":{expires},"page":"{page}"}}"#
        )
    );
    site.advance(1);
    assert_eq!(ask("7", 2), asked, "a repeated request asks the owner once");
    let second = ask("9", 3).instance.text();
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
    let shown = ["agent", "title", "userVerification"].map(|name| member(&reviewed, name));
    assert_eq!(shown, [agent.as_str(), "Publish", "required"]);
    for field in [
        r#""permissions":[{"resource":"test:doc-1","action":"test:doc.read"}]"#,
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
    let execute = |nonce, identity, release| {
        let scope = &mut site.limited(&key, &credential, nonce);
        site.publish(scope, identity, release, 0)
    };
    assert!(waits(execute(4, "publish-1", "8")).is_some(), "a changed operation");
    assert_eq!(execute(5, "publish-1", "7"), Ok(true));
    assert_eq!(execute(6, "publish-1", "7"), Ok(false), "a repeat");
    assert_eq!(
        execute(7, "publish-1", "9"),
        Err(auth::Error::Transition(transition::Error::Reuse))
    );
    let (ended, answer) = status(&site, &instance);
    assert_eq!(
        (ended, answer.as_str()),
        (StatusCode::CONFLICT, r#"{"recovery":"restart"}"#),
        "the operation consumed the approval"
    );
    assert!(waits(execute(8, "publish-2", "7")).is_some(), "an approval serves once");
    assert_eq!(execute(9, "publish-3", "9"), Ok(true));
    let unknown = site.machine(
        "/approvals/status",
        "application/json",
        br#"{"instance":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
    );
    assert_eq!(unknown.0, StatusCode::CONFLICT);
}

/// Contract: an approval or a denial that a crash of the store stops before its commit changes nothing, and the next try
/// of the owner commits. Otherwise the owner cannot decide until the request ends.
#[test]
fn a_decision_that_a_crash_stops_before_its_commit_commits_at_the_next_try() {
    let site = publishing("decision-crash");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (_, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    site.advance(60);
    let [approved, denied] = [1, 2].map(|nonce| {
        let asked = site.ask(&key, &credential, &nonce.to_string(), 0, nonce);
        site.cards(&mut alice, &asked)
    });
    let (approve, challenge) = approval(&approved);
    let assertion = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
    let denial = format!(r#"{{"set":"{}"}}"#, member(&denied, "set"));
    for (path, body) in [(&*approve, &*assertion), ("/approvals/deny", denial.as_bytes())] {
        site.routes.auth().store().inject_application(Fault::CrashBeforeCommit);
        let (status, _) = site.send(&mut alice, "POST", path, body);
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
        site.post(&mut alice, path, body);
    }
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
        let asked = site.ask(&key, &credential, &release.to_string(), 0, release);
        let reviewed = site.cards(&mut alice, &asked);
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

    site.approve(&mut alice, (&passkey, handle), reviewed);
    let decided = site.now().estimate().as_secs();
    site.advance(1);
    site.post(&mut alice, "/grant-requests/deny", request.as_bytes());
    assert_eq!(
        list(&mut alice),
        format!(r#"{{"approvals":[{second},{third}],"requests":[]}}"#)
    );
    let activity = site.send(&mut alice, "GET", "/activity", b"").1;
    let mut items = activity.split(r#"{"key":""#).skip(1);
    for (action, time, decision) in [
        ("deny", decided + 1, "null}"),
        ("approve", decided, r#"{"status":"approved","instance":"#),
    ] {
        let (_, item) = items
            .next()
            .and_then(|item| item.split_once(r#"","#))
            .expect("a change");
        let expected = format!(
            r#""action":"rsauthnz:approval.{action}","time":{time},"client":"A browser","agent":"{agent}","name":"build-agent","decision":{decision}"#
        );
        assert!(item.starts_with(&expected), "{item}");
    }
    site.advance(WAIT_DEFAULT.as_secs());
    assert_eq!(list(&mut alice), nothing);
}

/// Contract: an agent gets the decision of its owner in two seconds or less, also when the owner decides at another server
/// of the site. Its request for the status stays open until then. With no decision, it ends after the time that it
/// prefers, at most 50 seconds, before a proxy ends it. Over 256 open requests, the next one has its answer at once, so the
/// requests that wait never take each connection of the host.
#[test]
fn an_open_request_for_a_status_gets_the_decision_that_another_server_takes() {
    let site = publishing("status-wait");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (_, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    site.advance(60);
    let peer = site.peer(2, |build| build.operation(publish_type()));
    // Each pause of the second server ends with the clock of the site.
    let seconds = Arc::clone(&site.seconds);
    let routes = peer.routes.clone().with_timer(move |pause: Duration| {
        let seconds = Arc::clone(&seconds);
        let end = seconds.load(Ordering::SeqCst) + pause.as_secs();
        poll_fn(move |_| match end.checked_sub(seconds.load(Ordering::SeqCst)) {
            None | Some(0) => Poll::Ready(()),
            Some(_) => Poll::Pending,
        })
    });
    let [approved, denied, pending] = [1, 2, 3].map(|nonce| site.ask(&key, &credential, &nonce.to_string(), 0, nonce));
    let open = |waiting: &Waiting, prefer: &[&str]| {
        let mut request = Request::post("/approvals/status").header("content-type", "application/json");
        for preference in prefer {
            request = request.header("prefer", *preference);
        }
        let body = format!(r#"{{"instance":"{}"}}"#, waiting.instance.text());
        Box::pin(routes.serve(request.body(body.into_bytes()).expect("a request")))
    };

    let mut waits = [&approved, &denied].map(|waiting| open(waiting, &["wait=50"]));
    for _ in 0..30 {
        assert!(waits.iter_mut().all(|open| poll(open).is_none()), "no decision");
        site.advance(1);
    }
    let reviewed = site.cards(&mut alice, &approved);
    site.approve(&mut alice, (&passkey, handle), &reviewed);
    let set = member(&site.cards(&mut alice, &denied), "set").to_owned();
    let denial = format!(r#"{{"set":"{set}","reason":"Never on a Friday."}}"#);
    site.post(&mut alice, "/approvals/deny", denial.as_bytes());
    site.advance(2);
    let decisions = waits.map(|mut open| {
        let answer = poll(&mut open).expect("the decision");
        String::from_utf8(answer.into_body()).expect("text")
    });
    assert_eq!(
        decisions,
        [
            r#"{"status":"approved"}"#,
            r#"{"status":"denied","reason":"Never on a Friday."}"#
        ]
    );

    let waited = |prefer: &[&str]| {
        let mut open = open(&pending, prefer);
        (0..60).find(|_| {
            let answer = poll(&mut open);
            let ended = answer.is_some_and(|answer| *answer.body() == br#"{"status":"pending"}"#);
            (!ended).then(|| site.advance(1)).is_none()
        })
    };
    for (prefer, seconds) in [
        (&[][..], 0),
        (&["wait=2"], 2),
        (&["respond-async, Wait = \"3\"; for=me"], 3),
        (&["return=minimal", "wait=1, wait=9"], 1),
        (&["wait=soon"], 0),
        (&["wait=600"], 50),
    ] {
        assert_eq!(waited(prefer), Some(seconds), "{prefer:?}");
    }
    let mut full: Vec<_> = (0..DECISION_WAITS_MAX).map(|_| open(&pending, &["wait=50"])).collect();
    assert!(full.iter_mut().all(|open| poll(open).is_none()));
    assert_eq!(waited(&["wait=2"]), Some(0), "too many others wait");
    full.pop();
    assert_eq!(waited(&["wait=2"]), Some(2), "one of them ended");
}

/// Contract: the agent gets the words that its owner gives with the denial of an operation or of a grant request. Words that
/// a page shows as another text refuse, and the request still waits. The program of the agent also reads them from the
/// refusal of the same operation.
#[test]
fn a_denial_gives_the_agent_the_reason_of_its_owner() {
    const JSON: &str = "application/json";
    let site = publishing("denial-reason");
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let (key, other) = (AgentKey::new(9), AgentKey::new(10));
    let (_, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    let (agent, _) = site.granted(&mut alice, &other, PERMISSIONS);
    site.advance(60);
    let asked = site.ask(&key, &credential, "7", 0, 1);
    let reviewed = site.cards(&mut alice, &asked);
    let (_, requested) = site.machine("/grant-requests", JSON, site.ask_body(&other, &agent, 2).as_bytes());
    let request = format!(r#""request":"{}""#, member(&requested, "request"));
    let instance = format!(r#""instance":"{}""#, asked.instance.text());
    let set = format!(r#""set":"{}""#, member(&reviewed, "set"));
    for (path, asks, denies) in [
        ("/approvals", instance, set),
        ("/grant-requests", request.clone(), request),
    ] {
        let status = || {
            let body = format!("{{{asks}}}");
            site.machine(&format!("{path}/status"), JSON, body.as_bytes()).1
        };
        let mut deny = |reason: &str| {
            let body = format!(r#"{{{denies},"reason":"{reason}"}}"#);
            site.send(&mut alice, "POST", &format!("{path}/deny"), body.as_bytes())
                .0
        };
        // A page shows the digits after the character from right to left.
        assert_eq!(deny("Pay \u{202e}001"), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(status(), r#"{"status":"pending"}"#, "{path}");
        assert_eq!(deny("Invoice 7 is paid."), StatusCode::OK, "{path}");
        let denied = r#"{"status":"denied","reason":"Invoice 7 is paid."}"#;
        assert_eq!(status(), denied, "{path}");
    }
    let scope = &mut site.limited(&key, &credential, 3);
    let refused = site.publish(scope, "publish-1", "7", 0).expect_err("a denial");
    let response = Problem::from(refused).response(site.routes.site());
    let problem = Problem::of(&response).expect("the problem of the site");
    let denied = ProblemKind::Caused(Recovery::Refuse, transition::Cause::ApprovalDenied);
    assert_eq!((problem.kind(), problem.reason()), (denied, Some("Invoice 7 is paid.")));
}

/// Contract: a request that serves nothing keeps no slot of its owner. An agent, its child, and three other agents hold
/// each of the 16 slots, so a sixth agent cannot ask. The end of the child, the end or a change of the grant, the end of
/// the agent, and the one stop each end the requests that they cover: the list of the owner has none of them, and other
/// agents ask at once in each freed slot. A grant request serves while its agent does.
#[test]
fn the_end_of_an_agent_or_a_change_of_its_grant_frees_the_slots_of_its_requests() {
    const JSON: &str = "application/json";
    // The requests that the agent with `key` and `credential` places until one refuses.
    let ask = |site: &Site, key: &AgentKey, credential: &[u8]| {
        let placed = (1..).take_while(|&nonce: &u8| {
            let scope = &mut site.limited(key, credential, nonce);
            waits(site.publish(scope, "publish-1", &nonce.to_string(), 0)).is_some()
        });
        placed.count()
    };
    // The requests that new agents of the owner of `owner` place, each with the key of a seed of `seeds`.
    let others = |site: &Site, owner: &mut Browser, seeds: core::ops::Range<u8>| {
        let asked = seeds.map(|seed| {
            let key = AgentKey::new(seed);
            let (_, credential) = site.granted(owner, &key, PERMISSIONS);
            ask(site, &key, &credential)
        });
        asked.sum::<usize>()
    };
    for (name, path, waits, freed) in [
        ("end-child", "/agents/child/end", [11, 1], 4),
        ("end-grant", "/grants/revoke", [4, 1], 11),
        ("change-grant", "/grants", [4, 1], 11),
        ("end-agent", "/agents/revoke", [4, 0], 12),
        ("end-agents", "/agents/stop", [0, 0], 16),
    ] {
        let site = publishing(name);
        let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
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
        let asked = [ask(&site, &key, &parent), ask(&site, &worker, &worked)];
        assert_eq!(asked, [7, 4], "each agent leaves slots for the next one");
        assert_eq!(
            others(&site, &mut alice, 20..24),
            4,
            "the last one of four agents finds no slot"
        );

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
        assert_eq!(others(&site, &mut alice, 30..35), freed, "{name}");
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

/// Contract: an approval takes a place of its passkey, as a sign-in does. While the one driver is busy, the approvals with
/// one passkey take half of the 64 places, and the next one gets `503` at once. An approval with another passkey waits for
/// one of them, not for each one. Each waiting approval completes when the driver is free.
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
        let asked = site.ask(&key, &credential, "7", 0, 1);
        let (path, challenge) = approval(&site.cards(&mut browser, &asked));
        let body = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
        (browser, path, body)
    });
    let approve = |(browser, path, body): &(Browser, String, Vec<u8>)| {
        Box::pin(site.routes.serve(page(browser, "POST", path, body)))
    };

    let held = ready(site.routes.auth().slot()).expect("the one driver");
    let mut waiting: Vec<_> = (0..32).map(|_| approve(&alice)).collect();
    for request in &mut waiting {
        assert!(poll(request).is_none(), "an approval within the share waits");
    }
    let late = poll(&mut approve(&alice)).map(|response| response.status());
    assert_eq!(late, Some(StatusCode::SERVICE_UNAVAILABLE));
    let mut other = approve(&bob);
    assert!(poll(&mut other).is_none(), "an approval with another passkey waits");

    drop(held);
    let mut statuses = waiting.into_iter().map(|request| ready(request).status());
    assert_eq!(statuses.next(), Some(StatusCode::OK));
    assert_eq!(ready(other).status(), StatusCode::OK);
    // The first approval consumed the instance, so each later one finds none that is pending.
    for status in statuses {
        assert_eq!(status, StatusCode::CONFLICT);
    }
}

/// Contract: through the routes, the owner grants a budget with a threshold, and the route charges the cost of each
/// operation. An operation at the threshold commits with no approval. An operation over it waits for the approval of a
/// typed operation whose cost field holds its cost, the review shows that field, and the approval serves the operation
/// whose charge is that cost. The hold of that operation consumes the approval, a repeated call gives the first hold with
/// no second approval, and another operation gets nothing under the same identity. The agents page gives the spent sum,
/// and what the agent can still spend with no approval.
#[test]
fn a_budget_charges_each_operation_and_an_operation_over_its_threshold_waits_with_its_cost() {
    let site = publishing("budget");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (_, credential) = site.granted(&mut alice, &key, THRESHOLD);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let auth = site.routes.auth();
    let scope = |nonce| site.limited(&key, &credential, nonce);
    assert_eq!(site.publish(&mut scope(1), "publish-1", "6", 50), Ok(true));

    let hold = |nonce, release| {
        let (id, typed) = (operation("publish-2"), published(release, 60));
        ready(auth.hold(&mut scope(nonce), &id, &typed, DEADLINE_DEFAULT))
    };
    let asked = waits(hold(2, "7")).expect("a request to the owner");
    let reviewed = site.cards(&mut alice, &asked);
    assert!(
        reviewed.contains(
            r#""name":"price","label":"Price","unit":"iso4217:EUR","decimals":2,"kind":"amount","value":"60""#
        ),
        "{reviewed}"
    );
    site.approve(&mut alice, (&passkey, handle), &reviewed);
    let held = hold(3, "7").expect("a hold");
    assert!(held.approver.is_some());
    assert_eq!(hold(4, "7"), Ok(held));
    let reused = Err(auth::Error::Transition(transition::Error::Reuse));
    assert_eq!(hold(5, "8"), reused);

    let (status, list) = site.send(&mut alice, "GET", "/agents", b"");
    assert_eq!(status, StatusCode::OK);
    let alone = r#""sum":110}],"alone":{"most":{"iso4217:EUR":"890"},"unlimited":[]}"#;
    assert!(list.contains(r#""threshold":50"#) && list.contains(alone), "{list}");
}
