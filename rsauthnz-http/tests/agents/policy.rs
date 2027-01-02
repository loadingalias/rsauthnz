//! The stored policy of `rsauthnz-policy` on an `Auth`, and the evaluation endpoints of AuthZEN. Each decision of
//! a person runs two ways, which must agree: the check of the session of the person in this process, and the
//! evaluation endpoint with the authentication of that session as the enforcement point states it.
//!
//! The interop run needs Go and `go-authzen` in a directory outside the repository:
//!
//! ```text
//! cd <dir> && go mod init interop && go get github.com/hstern/go-authzen@v0.1.1
//! RSAUTHNZ_AUTHZEN_CLIENT=<dir> cargo xtask test -p rsauthnz-http --run-ignored only --no-capture -E 'test(go_authzen)'
//! ```

use std::io::Write as _;
use std::process::{Command, Stdio};

use rsauthnz::authz::{Checked, Refusal, Stated, Undecided};
use rsauthnz::id::Principal;
use rsauthnz::transition;
use rsauthnz_http::routes::{DECISION_METADATA, EVALUATION, EVALUATIONS, EVALUATIONS_MAX};
use rsauthnz_policy::{By, Change, LINK_MAX, PATH_MAX, RULES_MAX, Relation, Rule, Rules, Stored, Tuple};

use super::approvals::publish_type;
use super::*;

/// The secret of the enforcement point of the site.
const SECRET: &str = "the-secret-of-the-enforcement-point-of-tests";

pub(super) fn relation(name: &str) -> Relation {
    Relation::new(name).expect("a relation")
}

/// A rule that gives `action` to `path`. A rule with `verified` requires a passkey sign-in in the last day.
fn rule(action: &str, path: &[&str], verified: bool) -> Rule {
    Rule {
        action: id(action),
        path: path.iter().map(|name| relation(name)).collect(),
        requires: if verified {
            Requirements::PASSKEY
        } else {
            Requirements::NONE
        },
        secret: false,
    }
}

/// The rules of the site: a viewer of a document or of its parent folder reads it, a viewer lists it with no
/// requirement, a viewer three folders above audits it, an owner of a document changes its viewers, and an
/// administrator of the site changes the rules.
pub(super) fn rules() -> Vec<Rule> {
    vec![
        rule("test:doc.read", &["viewer"], true),
        rule("test:doc.read", &["parent", "viewer"], true),
        rule("test:doc.list", &["viewer"], false),
        rule("test:doc.audit", &["parent", "parent", "parent", "viewer"], false),
        rule("rsauthnz.relation:viewer", &["owner"], true),
        rule("rsauthnz.policy:rules.change", &["admin"], true),
    ]
}

/// The console of the operator, which makes each change that no person makes.
fn console() -> Principal {
    Principal::Workload(id("test:console"))
}

/// `build` with the stored policy and one enforcement point.
pub(super) fn stored(build: auth::Builder) -> auth::Builder {
    let digest = rscrypto::Sha256::digest(SECRET.as_bytes());
    build.stored(Stored::load).enforcement(vec![digest])
}

impl Site {
    /// A site with the stored policy of [`rules`] and one enforcement point.
    fn stored(name: &str) -> Self {
        let site = Self::with(name, stored);
        site.changed(Change::Rules(&Rules::new(rules()).expect("the rules")));
        site
    }

    /// Commits `change` by `by`.
    fn change(&self, by: By<'_>, change: Change<'_>) -> Result<(), auth::Error<memory::Error>> {
        ready(rsauthnz_policy::change(self.routes.auth(), by, change))
    }

    /// Commits `change` by the console.
    pub(super) fn changed(&self, change: Change<'_>) {
        self.change(By::Host(&console()), change).expect("a commit");
    }

    /// The person of the session of `browser`.
    pub(super) fn person(&self, browser: &Browser) -> Principal {
        access(self, browser).session().evidence().subject().clone()
    }

    /// The check of the session of `browser` for `action` on `resource` in this process.
    pub(super) fn scope(
        &self,
        browser: &Browser,
        action: &str,
        resource: &str,
    ) -> Result<Checked, auth::Error<memory::Error>> {
        let access = access(self, browser);
        ready(
            self.routes
                .auth()
                .check(access.session().evidence(), &id(action), &id(resource)),
        )
    }

    /// The answer of the evaluation endpoint `path` to `body` from the enforcement point.
    fn evaluation(&self, path: &str, body: &str) -> (StatusCode, String) {
        let secret = format!("Bearer {SECRET}");
        self.machine_with(path, "application/json", body.as_bytes(), &[("authorization", &secret)])
    }

    /// The subject of the session of `browser` as its enforcement point states it.
    fn subject(&self, browser: &Browser) -> String {
        let access = access(self, browser);
        let evidence = access.session().evidence();
        let Principal::Human(human) = evidence.subject() else {
            panic!("a session is of a person");
        };
        format!(
            r#"{{"type":"human","id":"{human}","properties":{{"user_verified":{},"phishing_resistant":{},"auth_time":{}}}}}"#,
            evidence.user_verified(),
            evidence.phishing_resistant(),
            evidence.time().estimate().as_secs()
        )
    }

    /// Whether the person of `browser` holds `action` on `resource`: the check in this process and the evaluation
    /// endpoint, which must agree.
    fn decides(&self, browser: &Browser, action: &str, resource: &str) -> bool {
        let (namespace, value) = resource.split_once(':').expect("a text form");
        let body = format!(
            r#"{{"subject":{},"action":{{"name":"{action}"}},"resource":{{"type":"{namespace}","id":"{value}"}}}}"#,
            self.subject(browser)
        );
        let (status, answer) = self.evaluation(EVALUATION, &body);
        assert_eq!(status, StatusCode::OK, "{answer}");
        let decision = answer == r#"{"decision":true}"#;
        assert!(decision || answer == r#"{"decision":false}"#, "{answer}");
        let checked = self.scope(browser, action, resource);
        assert_eq!(
            checked.is_ok(),
            decision,
            "the endpoint answers as the check: {checked:?}"
        );
        decision
    }
}

/// Contract: a removed tuple refuses at the next check and at the next use of an earlier scope, and a commit whose
/// check read a tuple refuses after a change of that tuple. An owner changes the viewers of its document, a repeat of a
/// change ends no scope, and a scope of another action changes nothing.
#[test]
fn a_removed_tuple_refuses_the_next_check_the_next_use_and_the_commit_of_its_scope() {
    let site = Site::stored("policy-removed");
    let (alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let (bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Es256, -7, 2));
    let (alice_id, bob_id) = (site.person(&alice), site.person(&bob));
    let (doc, owner, viewer) = (id::<Resource>("test:doc-1"), relation("owner"), relation("viewer"));
    let tuple = |relation, principal| Tuple {
        resource: &doc,
        relation,
        principal,
    };
    site.changed(Change::Tuple(tuple(&owner, &alice_id), None));
    assert!(!site.decides(&bob, "test:doc.read", "test:doc-1"));

    // The owner makes bob a viewer. A scope of the read is no guard of the change.
    let guard = site
        .scope(&alice, "rsauthnz.relation:viewer", "test:doc-1")
        .expect("the guard");
    let give = Change::Tuple(tuple(&viewer, &bob_id), None);
    assert_eq!(site.change(By::Scope(&guard), give), Ok(()));
    assert!(site.decides(&bob, "test:doc.read", "test:doc-1"));
    let read = site.scope(&bob, "test:doc.read", "test:doc-1").expect("the read");
    let (action, auth) = (id::<Action>("test:doc.read"), site.routes.auth());
    assert_eq!(site.change(By::Scope(&guard), give), Ok(()), "a repeat");
    assert_eq!(ready(auth.enforce(&read, &action, &doc)), Ok(()));
    let taken = Change::Remove(tuple(&viewer, &bob_id));
    let scope = auth::Error::Authorization(Refusal::Scope);
    assert_eq!(site.change(By::Scope(&read), taken), Err(scope));

    // The owner loses the document between the check and the commit of its next change.
    site.changed(Change::Remove(tuple(&owner, &alice_id)));
    let late = site.change(By::Scope(&guard), taken);
    assert!(matches!(late, Err(auth::Error::Outcome(_))), "{late:?}");
    assert!(
        site.decides(&bob, "test:doc.read", "test:doc-1"),
        "the refused commit removed nothing"
    );

    site.changed(taken);
    let stale = auth::Error::Authorization(Refusal::Stale);
    assert_eq!(ready(auth.enforce(&read, &action, &doc)), Err(stale));
    assert!(!site.decides(&bob, "test:doc.read", "test:doc-1"));
}

/// Contract: a path through a link gives its action, a tuple ends at its end and hides no later rule that holds, a
/// cycle of links ends at the length of the path, and a decision over the read bounds refuses with its typed error. A
/// change over a declared bound refuses.
#[test]
fn a_path_follows_its_links_and_a_decision_over_a_bound_refuses_with_its_error() {
    let site = Site::stored("policy-paths");
    let (alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let alice_id = site.person(&alice);
    let (parent, viewer) = (relation("parent"), relation("viewer"));
    let link = |from: &str, to: &[&str]| {
        let to: Vec<Id<Resource>> = to.iter().map(|to| id(to)).collect();
        site.changed(Change::Link {
            from: &id(from),
            relation: &parent,
            to: &to,
        });
    };
    let folder = id::<Resource>("test:folder-1");
    let member = Tuple {
        resource: &folder,
        relation: &viewer,
        principal: &alice_id,
    };
    link("test:doc-2", &["test:folder-1"]);
    assert!(!site.decides(&alice, "test:doc.read", "test:doc-2"));
    site.changed(Change::Tuple(member, None));
    assert!(site.decides(&alice, "test:doc.read", "test:doc-2"));
    assert!(
        !site.decides(&alice, "test:doc.read", "test:doc-3"),
        "another document has no link"
    );

    // A tuple of the first rule that ends: alone on one document, and beside the link of another.
    for doc in ["test:doc-2", "test:doc-5"] {
        let direct = Tuple {
            resource: &id(doc),
            ..member
        };
        site.changed(Change::Tuple(direct, Some(Duration::from_secs(START + 600))));
    }
    assert!(site.decides(&alice, "test:doc.read", "test:doc-5"));
    site.advance(600);
    assert!(!site.decides(&alice, "test:doc.read", "test:doc-5"), "the tuple ended");
    assert!(
        site.decides(&alice, "test:doc.read", "test:doc-2"),
        "an ended tuple hides no rule that holds"
    );

    // A folder that is its own parent: the path of three links ends at the folder.
    link("test:loop", &["test:loop"]);
    assert!(!site.decides(&alice, "test:doc.audit", "test:loop"));
    let own = Tuple {
        resource: &id("test:loop"),
        ..member
    };
    site.changed(Change::Tuple(own, None));
    assert!(site.decides(&alice, "test:doc.audit", "test:loop"));

    // Four folders that each have four parents: the third relation needs 16 records, past the four reads.
    link("test:wide", &["test:a", "test:b", "test:c", "test:d"]);
    for folder in ["a", "b", "c", "d"] {
        let above: Vec<String> = (1..=4).map(|n| format!("test:{folder}{n}")).collect();
        link(
            &format!("test:{folder}"),
            &above.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }
    assert!(!site.decides(&alice, "test:doc.audit", "test:wide"));
    let bound = auth::Error::Authorization(Refusal::Undecided(Undecided::Bound));
    assert_eq!(
        site.scope(&alice, "test:doc.audit", "test:wide").err(),
        Some(bound.clone())
    );

    let by = By::Host(&console());
    let wide: Vec<Id<Resource>> = (0..=LINK_MAX).map(|n| id(&format!("test:f{n}"))).collect();
    let over = Change::Link {
        from: &folder,
        relation: &parent,
        to: &wide,
    };
    assert_eq!(site.change(by, over), Err(bound));
    let long = rule("test:doc.read", &["parent"; PATH_MAX + 1], false);
    assert_eq!(Rules::new(vec![long]).err(), Some(Undecided::Bound));
    let many = vec![rule("test:doc.read", &["viewer"], false); RULES_MAX + 1];
    assert_eq!(Rules::new(many).err(), Some(Undecided::Bound));
    let agent = Tuple {
        principal: &Principal::Agent(id("test:agent")),
        ..member
    };
    let refusal = auth::Error::Authorization(Refusal::Agent);
    assert_eq!(site.change(by, Change::Tuple(agent, None)), Err(refusal));
}

/// Contract: a rule of no relation gives its action to each person with no tuple, and to no workload.
#[test]
fn a_rule_of_no_relation_holds_for_each_person_and_for_no_workload() {
    let site = Site::with("policy-each", stored);
    let rules = Rules::new(vec![rule("test:orders.place", &[], true)]);
    site.changed(Change::Rules(&rules.expect("the rules")));
    let (alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    assert!(site.decides(&alice, "test:orders.place", "test:orders"));
    assert!(!site.decides(&alice, "test:orders.cancel", "test:orders"));

    let stated = Stated {
        user_verified: true,
        phishing_resistant: true,
        authenticated: Some(Duration::from_secs(START)),
    };
    let (action, orders) = (id::<Action>("test:orders.place"), id::<Resource>("test:orders"));
    let refused = auth::Error::Authorization(Refusal::Denied);
    let auth = site.routes.auth();
    assert_eq!(
        ready(auth.evaluate(&site.person(&alice), &action, &orders, stated)),
        Ok(())
    );
    assert_eq!(ready(auth.evaluate(&console(), &action, &orders, stated)), Err(refused));
}

/// Contract: a rule change by an administrator commits a new policy version. A scope and a commit of the earlier
/// version then refuse, and the `Auth` decides by the new rules with no new build.
#[test]
fn a_rule_change_refuses_the_earlier_version_and_the_auth_loads_the_new_rules() {
    let site = Site::stored("policy-rules");
    let (alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let alice_id = site.person(&alice);
    let (doc, admin, viewer) = (id::<Resource>("test:doc-1"), relation("admin"), relation("viewer"));
    let tuple = |resource, relation| Tuple {
        resource,
        relation,
        principal: &alice_id,
    };
    let site_resource = auth::invite_resource();
    site.changed(Change::Tuple(tuple(&doc, &viewer), None));
    site.changed(Change::Tuple(tuple(&site_resource, &admin), None));
    assert!(site.decides(&alice, "test:doc.read", "test:doc-1"));
    let read = site.scope(&alice, "test:doc.read", "test:doc-1").expect("the read");

    // The new rules give the read to an owner only.
    let mut next = rules();
    next[0] = rule("test:doc.read", &["owner"], true);
    let next = Rules::new(next).expect("the rules");
    let guard = site
        .scope(&alice, "rsauthnz.policy:rules.change", "rsauthnz:site")
        .expect("the guard");
    assert_eq!(site.change(By::Scope(&guard), Change::Rules(&next)), Ok(()));
    let first = Rules::new(rules()).expect("the rules");
    assert_eq!(
        site.change(By::Scope(&guard), Change::Rules(&first)),
        Err(auth::Error::Transition(transition::Error::Changed)),
        "a commit of the earlier version"
    );

    let (action, auth) = (id::<Action>("test:doc.read"), site.routes.auth());
    assert!(
        ready(auth.enforce(&read, &action, &doc)).is_err(),
        "a scope of the earlier version"
    );
    assert!(!site.decides(&alice, "test:doc.read", "test:doc-1"));
    site.changed(Change::Tuple(tuple(&doc, &relation("owner")), None));
    assert!(
        site.decides(&alice, "test:doc.read", "test:doc-1"),
        "the new rules decide"
    );
}

/// Contract: a restore from a snapshot before a rule change and a removal keeps the new rules and brings back no removed
/// tuple. It keeps no tuple from after the snapshot.
#[test]
fn a_restore_keeps_the_rules_and_brings_back_no_removed_tuple() {
    use rsauthnz_conformance::suite::Subject as _;

    let site = Site::stored("policy-restore");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let alice_id = site.person(&alice);
    let (viewer, owner) = (relation("viewer"), relation("owner"));
    // Writes the tuple of alice, or removes it for `held` of `false`.
    let tuple = |resource: &str, relation, held: bool| {
        let tuple = Tuple {
            resource: &id(resource),
            relation,
            principal: &alice_id,
        };
        site.changed(if held {
            Change::Tuple(tuple, None)
        } else {
            Change::Remove(tuple)
        });
    };
    tuple("test:doc-1", &viewer, true);
    tuple("test:doc-2", &owner, true);
    assert!(site.decides(&alice, "test:doc.list", "test:doc-1"));
    assert!(!site.decides(&alice, "test:doc.read", "test:doc-2"));
    let store = site.routes.auth().store();
    let snapshot = store.snapshot();
    site.advance(1);

    // After the snapshot: the read goes to an owner, alice loses the first document, and gets a third.
    let mut next = rules();
    next[0] = rule("test:doc.read", &["owner"], true);
    site.changed(Change::Rules(&Rules::new(next).expect("the rules")));
    tuple("test:doc-1", &viewer, false);
    tuple("test:doc-3", &owner, true);

    let restored = site.restored(&snapshot, stored);
    restored.advance(10);
    restored.sign_in(&mut alice, &passkey, handle);
    assert!(
        restored.decides(&alice, "test:doc.read", "test:doc-2"),
        "the new rules decide"
    );
    assert!(
        !restored.decides(&alice, "test:doc.list", "test:doc-1"),
        "the removed tuple stays removed"
    );
    assert!(
        !restored.decides(&alice, "test:doc.read", "test:doc-3"),
        "a tuple from after the snapshot"
    );
}

/// Contract: a grant under the stored policy keeps only what its owner holds, and a request of its agent refuses after
/// the owner loses the relation. A tuple change of another person stops no grant.
#[test]
fn a_grant_under_the_stored_policy_refuses_beyond_the_authority_of_its_owner() {
    let site = Site::stored("policy-grant");
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let (bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Es256, -7, 2));
    let (alice_id, bob_id) = (site.person(&alice), site.person(&bob));
    let (doc, viewer) = (id::<Resource>("test:doc-1"), relation("viewer"));
    let tuple = |principal| Tuple {
        resource: &doc,
        relation: &viewer,
        principal,
    };
    site.changed(Change::Tuple(tuple(&alice_id), None));
    let key = AgentKey::new(9);
    let permissions =
        r#"{"resource":"test:doc-1","action":"test:doc.read"},{"resource":"test:doc-2","action":"test:doc.read"}"#;
    let (_, credential) = site.granted(&mut alice, &key, permissions);
    let (_, list) = site.send(&mut alice, "GET", "/agents", b"");
    assert!(list.contains("test:doc-1") && !list.contains("test:doc-2"), "{list}");

    site.advance(60);
    let signed = |nonce: u8| {
        let request = Request::get("https://app.example/docs/doc-1").body(Vec::new());
        site.signed(&key, &credential, request.expect("a request"), nonce)
    };
    assert_eq!(site.agent(&signed(1)), Ok(()));
    site.changed(Change::Tuple(tuple(&bob_id), None));
    site.changed(Change::Remove(tuple(&bob_id)));
    assert_eq!(site.agent(&signed(2)), Ok(()), "a tuple change of another person");
    site.changed(Change::Remove(tuple(&alice_id)));
    assert!(site.agent(&signed(3)).is_err(), "the owner lost the relation");
}

/// Contract: a rule that demands the approval of the owner decides, not the agent or its owner. It marks each grant that
/// it permits, also when the agent asks for no mark. When the decision moves to such a rule after the grant, the next
/// request needs the approval, and the owner can give it.
#[test]
fn a_rule_that_demands_an_approval_marks_each_grant_and_holds_at_each_request() {
    let site = Site::with("policy-approval", |build| stored(build).operation(publish_type()));
    let mut demanding = rule("test:doc.read", &["parent", "viewer"], true);
    demanding.requires.approval = true;
    let rules = Rules::new(vec![rule("test:doc.read", &["viewer"], true), demanding]);
    site.changed(Change::Rules(&rules.expect("the rules")));
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let (alice_id, parent, viewer) = (site.person(&alice), relation("parent"), relation("viewer"));
    let folder = id::<Resource>("test:folder-1");
    let documents = ["test:doc-1", "test:doc-2"].map(id::<Resource>);
    for document in &documents {
        let link = Change::Link {
            from: document,
            relation: &parent,
            to: core::slice::from_ref(&folder),
        };
        site.changed(link);
    }
    let tuple = |resource| Tuple {
        resource,
        relation: &viewer,
        principal: &alice_id,
    };
    site.changed(Change::Tuple(tuple(&folder), None));
    site.changed(Change::Tuple(tuple(&documents[0]), None));
    let key = AgentKey::new(9);
    let permissions =
        r#"{"resource":"test:doc-1","action":"test:doc.read"},{"resource":"test:doc-2","action":"test:doc.read"}"#;
    let (_, credential) = site.granted(&mut alice, &key, permissions);
    let (_, list) = site.send(&mut alice, "GET", "/agents", b"");
    for marked in [
        r#""resource":"test:doc-1","action":"test:doc.read","approval":false"#,
        r#""resource":"test:doc-2","action":"test:doc.read","approval":true"#,
    ] {
        assert!(list.contains(marked), "{list}");
    }

    // The agent reads doc-1 by the first rule. With no tuple on the document, only the demanding rule permits it.
    site.advance(60);
    assert!(!site.limited(&key, &credential, 1).needs_approval());
    site.changed(Change::Remove(tuple(&documents[0])));
    let asked = site.ask(&key, &credential, "7", 0, 2);
    let reviewed = site.cards(&mut alice, &asked);
    site.approve(&mut alice, (&passkey, handle), &reviewed);
    let scope = &mut site.limited(&key, &credential, 3);
    assert_eq!(site.publish(scope, "publish-1", "7", 0), Ok(true));
}

/// Contract: the evaluation endpoints answer only an enforcement point of the site. An evaluation takes its missing
/// parts from the top level, the semantic of the request stops the evaluations, and a requirement of a rule refuses a
/// subject whose authentication the enforcement point does not state.
#[test]
fn the_evaluation_endpoints_answer_an_enforcement_point_with_the_decisions_of_the_policy() {
    let off = Site::new("policy-off");
    assert_eq!(
        off.machine(EVALUATION, "application/json", b"{}").0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        off.send(&mut Browser::default(), "GET", DECISION_METADATA, b"").0,
        StatusCode::NOT_FOUND
    );

    let site = Site::stored("policy-endpoints");
    let (alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let alice_id = site.person(&alice);
    let viewer = relation("viewer");
    site.changed(Change::Tuple(
        Tuple {
            resource: &id("test:doc-1"),
            relation: &viewer,
            principal: &alice_id,
        },
        None,
    ));
    let (_, metadata) = site.send(&mut Browser::default(), "GET", DECISION_METADATA, b"");
    assert_eq!(
        metadata,
        r#"{"policy_decision_point":"https://app.example","access_evaluation_endpoint":"https://app.example/access/v1/evaluation","access_evaluations_endpoint":"https://app.example/access/v1/evaluations"}"#
    );

    let request = |secret: Option<&str>| {
        let mut request = Request::post(EVALUATION)
            .header("content-type", "application/json")
            .header("x-request-id", "request-7");
        if let Some(secret) = secret {
            request = request.header("authorization", format!("Bearer {secret}"));
        }
        ready(site.routes.serve(request.body(b"{}".to_vec()).expect("a request")))
    };
    for secret in [None, Some("another-secret")] {
        let response = request(secret);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
    }
    let response = request(Some(SECRET));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "a body with no subject");
    assert_eq!(response.headers()["x-request-id"], "request-7");

    let subject = site.subject(&alice);
    let action = |name: &str| format!(r#""action":{{"name":"{name}"}}"#);
    let doc = |n: u8| format!(r#"{{"resource":{{"type":"test","id":"doc-{n}"}}}}"#);
    let evaluations = |semantic: &str| {
        let body = format!(
            r#"{{"subject":{subject},{},"evaluations":[{},{},{}],"options":{{"evaluations_semantic":"{semantic}"}}}}"#,
            action("test:doc.read"),
            doc(1),
            doc(2),
            doc(1)
        );
        site.evaluation(EVALUATIONS, &body)
    };
    let (yes, no) = (r#"{"decision":true}"#, r#"{"decision":false}"#);
    let answer = |decisions: &[&str]| {
        (
            StatusCode::OK,
            format!(r#"{{"evaluations":[{}]}}"#, decisions.join(",")),
        )
    };
    assert_eq!(evaluations("execute_all"), answer(&[yes, no, yes]));
    assert_eq!(evaluations("deny_on_first_deny"), answer(&[yes, no]));
    assert_eq!(evaluations("permit_on_first_permit"), answer(&[yes]));
    assert_eq!(evaluations("another").0, StatusCode::BAD_REQUEST);
    let many = |count: usize| {
        let items = vec![doc(1); count].join(",");
        let body = format!(
            r#"{{"subject":{subject},{},"evaluations":[{items}]}}"#,
            action("test:doc.read")
        );
        site.evaluation(EVALUATIONS, &body).0
    };
    assert_eq!(many(EVALUATIONS_MAX), StatusCode::OK);
    assert_eq!(many(EVALUATIONS_MAX + 1), StatusCode::BAD_REQUEST);

    // The enforcement point states no authentication: the read requires one, and the list requires none.
    let Principal::Human(human) = &alice_id else {
        panic!("a session is of a person");
    };
    let bare = |kind: &str, name: &str| {
        let body = format!(
            r#"{{"subject":{{"type":"{kind}","id":"{human}"}},{},"resource":{{"type":"test","id":"doc-1"}},"context":{{"ip":["::1"]}}}}"#,
            action(name)
        );
        site.evaluation(EVALUATION, &body)
    };
    assert_eq!(bare("human", "test:doc.list"), (StatusCode::OK, yes.into()));
    assert_eq!(bare("human", "test:doc.read"), (StatusCode::OK, no.into()));
    assert_eq!(bare("agent", "test:doc.list"), (StatusCode::OK, no.into()));
    let incomplete = format!(
        r#"{{"subject":{{"type":"human"}},{},"resource":{{"type":"test","id":"doc-1"}}}}"#,
        action("test:doc.list")
    );
    assert_eq!(site.evaluation(EVALUATION, &incomplete).0, StatusCode::BAD_REQUEST);
}

/// Contract: an independent AuthZEN client gets the answer of the check in this process for each case, from one
/// evaluation and from one evaluations request, after it accepts the metadata of the decision point.
#[test]
#[ignore = "an interop run: needs Go and go-authzen in RSAUTHNZ_AUTHZEN_CLIENT"]
fn go_authzen_gets_the_answer_of_the_check_for_each_case() {
    let dir = std::path::PathBuf::from(std::env::var("RSAUTHNZ_AUTHZEN_CLIENT").expect("the directory of the client"));
    std::fs::write(dir.join("client.go"), include_str!("authzen_client.go")).expect("the client program");
    let site = Site::stored("policy-interop");
    let (alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let (bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Es256, -7, 2));
    let (alice_id, bob_id) = (site.person(&alice), site.person(&bob));
    let (viewer, parent) = (relation("viewer"), relation("parent"));
    let tuple = |resource: &str, principal| {
        let resource = id(resource);
        site.changed(Change::Tuple(
            Tuple {
                resource: &resource,
                relation: &viewer,
                principal,
            },
            None,
        ));
    };
    tuple("test:doc-1", &alice_id);
    tuple("test:folder-1", &bob_id);
    site.changed(Change::Link {
        from: &id("test:doc-2"),
        relation: &parent,
        to: &[id("test:folder-1")],
    });
    // The removed relation: bob was a viewer of the first document.
    tuple("test:doc-1", &bob_id);
    site.changed(Change::Remove(Tuple {
        resource: &id("test:doc-1"),
        relation: &viewer,
        principal: &bob_id,
    }));

    let cases: Vec<(&Browser, &str, &str)> = [&alice, &bob]
        .into_iter()
        .flat_map(|person| {
            ["test:doc.read", "test:doc.list", "test:doc.audit"]
                .into_iter()
                .flat_map(move |action| ["doc-1", "doc-2", "doc-3"].map(|doc| (person, action, doc)))
        })
        .collect();
    let mut input = String::new();
    let mut expected = vec!["https://app.example/access/v1/evaluation".to_owned()];
    for (person, action, doc) in &cases {
        let access = access(&site, person);
        let evidence = access.session().evidence();
        let Principal::Human(human) = evidence.subject() else {
            panic!("a session is of a person");
        };
        let (verified, time) = (evidence.user_verified(), evidence.time().estimate().as_secs());
        input.push_str(&format!("{human} {verified} {time} {action} test {doc}\n"));
        expected.push(site.scope(person, action, &format!("test:{doc}")).is_ok().to_string());
    }
    let decisions = expected[1..].to_vec();
    assert!(decisions.contains(&"true".to_owned()) && decisions.contains(&"false".to_owned()));
    expected.extend(decisions);

    let output = host::serve(&site, |port| {
        let mut client = Command::new("go")
            .args(["run", "client.go", port, SECRET])
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("go");
        let mut cases = client.stdin.take().expect("stdin");
        cases.write_all(input.as_bytes()).expect("the cases");
        drop(cases);
        client.wait_with_output().expect("the client ends")
    });
    let answers = String::from_utf8(output.stdout).expect("text");
    println!("{answers}");
    assert!(output.status.success());
    assert_eq!(answers.lines().collect::<Vec<_>>(), expected);
}
