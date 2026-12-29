//! The short secret of an enrolled agent, for a standard client that sends only an `Authorization` field, such as
//! `docker push`.

use rsauthnz::authz::{Granted, PERMISSIONS_MAX};
use rsauthnz::grant::{DEADLINE_DEFAULT, SECRET_LIFETIME};
use rsauthnz_policy::{Change, Rule, Rules, Tuple};
use rscodec::base64::Profile::Standard;

use super::approvals::{THRESHOLD, published, publishing};
use super::holds::operation;
use super::policy::{relation, stored};
use super::*;

const READ: &str = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
const PUSH: &str = r#"{"resource":"test:doc-1","action":"test:doc.push"}"#;
const DELETE: &str = r#"{"resource":"test:doc-1","action":"test:doc.delete"}"#;

/// The answer to a client with a secret that ended.
const ENDED: ProblemKind = ProblemKind::Unauthorized { token: true };

impl Site {
    /// The answer to the request of a short secret for the permission items `permissions`, which the agent with `key`
    /// and `credential` signs with a nonce of the byte `nonce`.
    fn ask_secret(&self, key: &AgentKey, credential: &[u8], permissions: &str, nonce: u8) -> (StatusCode, String) {
        let body = format!(r#"{{"permissions":[{permissions}]}}"#);
        self.signed_post(key, credential, "/agents/secret", body, nonce)
    }

    /// The HTTP Basic credentials with a new short secret of [`Self::ask_secret`].
    pub(super) fn secret(&self, key: &AgentKey, credential: &[u8], permissions: &str, nonce: u8) -> String {
        let (status, issued) = self.ask_secret(key, credential, permissions, nonce);
        assert_eq!(status, StatusCode::OK, "{issued}");
        basic("agent", member(&issued, "secret"))
    }

    /// The scope of a request for `action` on `test:doc-1` whose only proof is the field `authorization`.
    pub(super) fn standard(&self, authorization: &str, action: &str) -> Result<Granted, ProblemKind> {
        let request = Request::put("https://app.example/v2/doc-1").header("authorization", authorization);
        let request = request.body(b"a layer".to_vec()).expect("a request");
        let (action, resource) = (id(action), id("test:doc-1"));
        kind(ready(self.routes.agent_limited(&request, &[(&action, &resource)])))
    }
}

/// The HTTP Basic credentials of the user name `user` and the password `password`.
fn basic(user: &str, password: &str) -> String {
    let pair = format!("{user}:{password}");
    let mut text = vec![0; Standard.encoded_len(pair.len()).expect("a short value")];
    Standard.encode(pair.as_bytes(), &mut text).expect("an encode");
    format!("Basic {}", String::from_utf8(text).expect("base64 text"))
}

/// The rules of a registry: a viewer of a document reads it, pushes it, and deletes it. A short secret serves the read,
/// and the push if `push`.
fn rules(push: bool) -> Rules {
    let rules = [
        ("test:doc.read", true),
        ("test:doc.push", push),
        ("test:doc.delete", false),
    ];
    let rules = rules.map(|(action, secret)| Rule {
        action: id(action),
        path: vec![relation("viewer")],
        requires: Requirements::NONE,
        secret,
    });
    Rules::new(rules.to_vec()).expect("the rules")
}

/// A site with the stored policy of [`rules`], and its viewer `alice`.
struct Registry {
    site: Site,
    alice: Browser,
}

/// An agent of `alice` with the read, the push, and the deletion of `test:doc-1`.
struct Pusher {
    key: AgentKey,
    agent: String,
    credential: Vec<u8>,
}

impl Registry {
    fn new(name: &str) -> Self {
        let site = Site::with(name, stored);
        let (alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
        site.changed(Change::Rules(&rules(true)));
        let registry = Self { site, alice };
        registry.view(true);
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        registry.site.advance(60);
        registry
    }

    /// Makes `alice` a viewer of `test:doc-1`, or ends that.
    fn view(&self, viewer: bool) {
        let tuple = Tuple {
            resource: &id("test:doc-1"),
            relation: &relation("viewer"),
            principal: &self.site.person(&self.alice),
        };
        self.site.changed(if viewer {
            Change::Tuple(tuple, None)
        } else {
            Change::Remove(tuple)
        });
    }

    /// A new agent with the key of `seed`.
    fn pusher(&mut self, seed: u8) -> Pusher {
        let (key, permissions) = (AgentKey::new(seed), [READ, PUSH, DELETE].join(","));
        let (agent, credential) = self.site.granted(&mut self.alice, &key, &permissions);
        Pusher { key, agent, credential }
    }

    /// Ends the grant of `agent`, the agent, or each agent, as `path` names it.
    fn end(&mut self, path: &str, agent: &str) {
        let body = format!(r#"{{"agent":"{agent}"}}"#);
        self.site.revoke(&mut self.alice, path, body.as_bytes());
    }
}

/// Contract: a client that sends only HTTP Basic, with any user name, or only a bearer token works as the agent until
/// the end of its secret, also after the end of the credential that signed the request of the secret. It has only the
/// permissions that this request named. It gets no other secret, and it sets no key of the agent.
#[test]
fn a_client_that_cannot_sign_works_within_the_permissions_of_its_secret() {
    let mut registry = Registry::new("secret");
    let pusher = registry.pusher(9);
    let site = &registry.site;
    site.advance(60);
    let (status, issued) = site.ask_secret(&pusher.key, &pusher.credential, PUSH, 1);
    assert_eq!(status, StatusCode::OK, "{issued}");
    let end = (site.now().estimate() + SECRET_LIFETIME).as_secs();
    assert!(issued.ends_with(&format!(r#""expires":{end}}}"#)), "{issued}");
    let secret = member(&issued, "secret");
    let named = |way: &str, action: &str| site.standard(way, action).map(|scope| scope.agent().to_string());
    let ways = [basic("", secret), basic("AWS", secret), format!("Bearer {secret}")];
    for way in &ways {
        assert_eq!(named(way, "test:doc.push"), Ok(pusher.agent.clone()));
        let refused = Err(ProblemKind::Recovery(Recovery::Refuse));
        assert_eq!(
            named(way, "test:doc.read"),
            refused,
            "the secret does not name the read"
        );
    }
    for (path, body) in [
        ("/agents/secret", format!(r#"{{"permissions":[{PUSH}]}}"#)),
        ("/agents/web-key", format!(r#"{{"key":"{}"}}"#, base64url(&[7; 32]))),
    ] {
        let field = ("authorization", ways[0].as_str());
        let (status, _) = site.machine_with(path, "application/json", body.as_bytes(), &[field]);
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    // The clock has a bound of one second.
    site.advance(SECRET_LIFETIME.as_secs() - 2);
    assert_eq!(named(&ways[0], "test:doc.push"), Ok(pusher.agent));
    site.advance(1);
    assert_eq!(named(&ways[0], "test:doc.push"), Err(ENDED));
}

/// Contract: a native session outlives the credential that opened it. After the end of that credential, it gets no
/// secret, and it sets no key of the agent.
#[test]
fn a_session_gets_no_secret_and_sets_no_key_after_the_end_of_its_credential() {
    let mut registry = Registry::new("secret-session");
    let pusher = registry.pusher(9);
    let (site, auth) = (&registry.site, registry.site.routes.auth());
    let session = site.native(&pusher.key, &pusher.credential);
    let (evidence, action, resource) = (session.evidence(), id("test:doc.push"), id("test:doc-1"));
    let secret = || ready(auth.agent_secret(evidence, &[(&action, &resource)])).map(drop);
    let web_key = |key| ready(auth.agent_web_key(evidence, [key; 32]));
    assert_eq!((secret(), web_key(1)), (Ok(()), Ok(())));
    let end = evidence.expires().expect("the end of the credential");
    site.advance(end.saturating_sub(site.now().estimate()).as_secs());
    let refused = (Err(grant::Error::Expired.into()), Err(agent::Error::Signature.into()));
    assert_eq!((secret(), web_key(2)), refused);
}

/// Contract: an action whose permit takes no secret gives none, also beside one whose permit takes it. A permission
/// outside the grant, no permission, and more than the most permissions give none.
#[test]
fn a_request_outside_the_permits_for_a_secret_gives_none() {
    let mut registry = Registry::new("secret-permit");
    let pusher = registry.pusher(9);
    for (nonce, (permissions, case)) in (1..).zip([
        (DELETE.to_owned(), "no permit for a secret"),
        ([PUSH, DELETE].join(","), "one action with no permit for a secret"),
        (PUSH.replace("doc-1", "doc-2"), "outside the grant"),
        (String::new(), "no permission"),
        ([PUSH; PERMISSIONS_MAX + 1].join(","), "too many permissions"),
    ]) {
        let (status, _) = registry
            .site
            .ask_secret(&pusher.key, &pusher.credential, &permissions, nonce);
        assert_eq!(status, StatusCode::FORBIDDEN, "{case}");
    }
}

/// Contract: each change that ends the signed requests of an agent refuses the next request with its secret too: of its
/// grant, its key, its identity, the rules of the site, and the permission of its owner.
#[test]
fn each_end_of_the_authority_of_an_agent_refuses_its_secret_at_the_next_request() {
    type End = fn(&mut Registry, &Pusher);
    let ends: [(&str, End); 7] = [
        ("a change of the grant", |registry, pusher| {
            let Registry { site, alice } = registry;
            site.grant(alice, &pusher.key, &pusher.agent, READ, 6);
        }),
        ("a rotation of the key", |registry, pusher| {
            let next = AgentKey::new(60);
            registry.site.rotated(&pusher.agent, [&pusher.key, &next], 1);
        }),
        ("a revocation of the grant", |registry, pusher| {
            registry.end("/grants/revoke", &pusher.agent);
        }),
        ("the end of the agent", |registry, pusher| {
            registry.end("/agents/revoke", &pusher.agent);
        }),
        ("a stop of each agent", |registry, _| registry.end("/agents/stop", "")),
        ("a change of the rules", |registry, _| {
            registry.site.changed(Change::Rules(&rules(false)));
        }),
        ("the end of the permission of the owner", |registry, _| {
            registry.view(false);
        }),
    ];
    let mut registry = Registry::new("secret-ends");
    for (seed, (case, end)) in (10..).zip(ends) {
        let pusher = registry.pusher(seed);
        let secret = registry.site.secret(&pusher.key, &pusher.credential, READ, 1);
        assert!(registry.site.standard(&secret, "test:doc.read").is_ok(), "{case}");
        end(&mut registry, &pusher);
        assert!(registry.site.standard(&secret, "test:doc.read").is_err(), "{case}");
    }
}

/// Contract: a restore ends each secret and keeps the grant of its agent. So the client refuses until the agent signs a
/// request for a new secret.
#[test]
fn a_restore_ends_each_secret_and_keeps_the_grant_of_its_agent() {
    let mut registry = Registry::new("secret-restore");
    let Pusher { key, credential, .. } = registry.pusher(9);
    let secret = registry.site.secret(&key, &credential, PUSH, 1);
    let snapshot = registry.site.routes.auth().store().snapshot();
    let site = registry.site.restored(&snapshot, stored);
    // Each signature of an agent comes after the replay floor of the restore.
    site.advance(60);
    assert_eq!(site.standard(&secret, "test:doc.push").map(|_| ()), Err(ENDED));
    let secret = site.secret(&key, &credential, PUSH, 2);
    site.standard(&secret, "test:doc.push").unwrap();
}

/// Contract: a child agent gets a secret of its own, and the revocation of the grant of its parent refuses it.
#[test]
fn the_end_of_a_parent_refuses_the_secret_of_its_child() {
    let site = Site::new("secret-child");
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let [key, worker] = [9, 10].map(AgentKey::new);
    let (parent, _) = site.granted(&mut alice, &key, READ);
    let grant = format!(
        r#"{{"agent":"{parent}","deadline":{},"permissions":[{READ}],"allowance":{{"children":1,"depth":1,"approval":false}}}}"#,
        START + 3_600
    );
    site.post(&mut alice, "/grants", grant.as_bytes());
    let body = site.child_body(&key, &parent, &worker, grant::Approval::NotRequired, 1);
    let (_, enrolled) = site.machine("/agents/child", "application/json", body.as_bytes());
    let child = member(&enrolled, "agent");
    let (_, released) = site.credential(&worker, child, 2);
    site.advance(60);
    let secret = site.secret(&worker, &decoded(member(&released, "credential")), READ, 3);
    let served = site.standard(&secret, "test:doc.read");
    assert_eq!(served.map(|scope| scope.agent().to_string()), Ok(child.to_owned()));
    site.revoke(
        &mut alice,
        "/grants/revoke",
        format!(r#"{{"agent":"{parent}"}}"#).as_bytes(),
    );
    site.standard(&secret, "test:doc.read").unwrap_err();
}

/// Contract: an operation and a hold of a client with a secret take the budget of the grant, and a cost over its
/// threshold still needs the owner. The audit record of each one and of the request to the owner names the secret, as
/// the audit record of its issue does. No record of the store and no `Debug` output has the text of the secret.
#[test]
fn the_audit_of_each_operation_names_its_secret_and_nothing_keeps_the_text() {
    let site = publishing("secret-audit");
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let (_, credential) = site.granted(&mut alice, &key, THRESHOLD);
    site.advance(60);
    let (_, issued) = site.ask_secret(&key, &credential, READ, 1);
    let (auth, secret) = (site.routes.auth(), member(&issued, "secret"));
    let scope = || {
        let scope = site.standard(&basic("agent", secret), "test:doc.read");
        scope.expect("a scope")
    };
    let publish = |identity, price| site.publish(&mut scope(), identity, "7", price);
    assert_eq!(publish("publish-1", 40), Ok(true));
    let refused = publish("publish-2", 60);
    assert!(matches!(refused, Err(auth::Error::Waiting(_))), "{refused:?}");
    let (mut held, name, release) = (scope(), operation("hold-1"), published("8", 10));
    ready(auth.hold(&mut held, &name, &release, DEADLINE_DEFAULT)).expect("a hold");

    let log = site.log();
    let records: Vec<_> = log
        .iter()
        .map(
            |(_, record)| match cbor::decode(&record.data, Limits::default()).expect("an audit form") {
                // The action, the keys of the changed records, and the secret.
                Value::Array(items) => [&items[3], &items[5], &items[9]].map(Clone::clone),
                _ => panic!("an audit form"),
            },
        )
        .collect();
    let issue = id::<Action>("rsauthnz:grant.secret");
    let issue = records.iter().find(|[action, ..]| *action == issue.to_cbor());
    let [_, Value::Array(issued), _] = issue.expect("the issue") else {
        panic!("an array of keys");
    };
    let named: Vec<_> = records
        .iter()
        .map(|[.., secret]| secret)
        .filter(|secret| **secret != Value::Null)
        .collect();
    assert_eq!(named, [&issued[0]; 3], "the publication, the request, and the hold");
    assert_eq!(
        ready(person::held(&auth.store(), &[("the secret", secret.as_bytes())])),
        [""; 0]
    );
    let evidence = ready(auth.secret_agent(secret)).expect("the evidence");
    let shown = format!("{evidence:?} {held:?}");
    assert!(!shown.contains(secret), "{shown}");
}
