//! The security events of a site: each committed change of access reaches each receiver, through the endpoints of
//! the Shared Signals Framework or a push of the host.
//!
//! The interop run needs Go and SSFgo in a directory outside the repository:
//!
//! ```text
//! cd <dir> && go mod init interop && go get github.com/idfoundry/ssfgo@v0.5.0
//! RSAUTHNZ_SSF_CLIENT=<dir> cargo xtask test -p rsauthnz-http --run-ignored only --no-capture -E 'test(ssfgo)'
//! ```

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::process::{Command, Stdio};

use rsauthnz::auth::issuer::Rotation;
use rsauthnz::event::{self, EVENTS_MAX, Push, Receiver, TYPES};
use rsauthnz::id::Principal;
use rsauthnz::store::Retention;
use rsauthnz_http::bridge::KEY_SET;
use rsauthnz_http::routes::TRANSMITTER_METADATA;
use rsauthnz_policy::{Change, Rules, Tuple};

use super::approvals::{PERMISSIONS, approval, publish_type};
use super::policy::{relation, rules, stored};
use super::*;

/// The receivers of the site, each with the algorithm that signs its events. The audience of a receiver is
/// `https://{name}.example`, and its secret is `secret-of-{name}`.
const RECEIVERS: [(&str, Algorithm); 4] = [
    ("composite", Algorithm::MlDsa65EcdsaP256),
    ("ml-dsa", Algorithm::MlDsa65),
    ("es256", Algorithm::Es256),
    ("ed25519", Algorithm::Ed25519),
];

/// The address of the receiver that gets pushed events.
const PUSH: &str = "https://push.example/events";

fn receiver(name: &str, algorithm: Algorithm, push: Option<&str>) -> Receiver {
    Receiver {
        audience: format!("https://{name}.example"),
        secret: rscrypto::Sha256::digest(format!("secret-of-{name}").as_bytes()),
        algorithm,
        push: push.map(Into::into),
    }
}

/// `build` with the receivers of [`RECEIVERS`].
pub(super) fn receivers(build: auth::Builder) -> auth::Builder {
    let receivers = RECEIVERS.map(|(name, algorithm)| receiver(name, algorithm, None));
    build.events(receivers.into())
}

impl Site {
    /// The answer of the endpoint `path` to the receiver `name` with the JSON `body`.
    fn signal(&self, name: &str, method: &str, path: &str, body: &str) -> (u16, String) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer secret-of-{name}"))
            .header("content-type", "application/json")
            .body(body.as_bytes().to_vec())
            .expect("a request");
        let response = ready(self.routes.serve(request));
        let status = response.status().as_u16();
        (status, String::from_utf8(response.into_body()).expect("text"))
    }

    /// Commits one event: a new recovery code of the account of `browser`. Gives the code.
    pub(super) fn recovery_code(&self, browser: &mut Browser) -> String {
        member(&self.post(browser, "/recovery-code", b"{}"), "code").to_owned()
    }

    /// The name of the one session of the account of `browser`.
    fn session_key(&self, browser: &mut Browser) -> String {
        member(&self.send(browser, "GET", "/sessions", b"").1, "key").to_owned()
    }
}

/// A receiver with a stream. It checks each event with the keys that it last read.
pub(super) struct Feed {
    name: &'static str,
    stream: String,
    keys: String,
    /// The events that the next poll of [`Self::next`] answers.
    answered: Vec<String>,
}

impl Feed {
    /// The receiver `name` of [`RECEIVERS`] with a new stream of the configuration `config`.
    pub(super) fn new(site: &Site, name: &'static str, config: &str) -> Self {
        let (status, stream) = site.signal(name, "POST", "/ssf/stream", config);
        assert_eq!(status, 201, "{stream}");
        Self {
            name,
            stream: member(&stream, "stream_id").to_owned(),
            keys: site.signal(name, "GET", KEY_SET, "").1,
            answered: Vec::new(),
        }
    }

    /// The answer to the poll `body`: the `jti` of each event and its claims from the subject on, and whether the stream
    /// has more events.
    pub(super) fn poll(&self, site: &Site, body: &str) -> (Vec<(String, String)>, bool) {
        let (status, answer) = site.signal(self.name, "POST", "/ssf/poll", body);
        assert_eq!(status, 200, "{answer}");
        let answer = answer.strip_prefix(r#"{"sets":{"#);
        let answer = answer.and_then(|rest| rest.split_once(r#"},"moreAvailable":"#));
        let (sets, more) = answer.expect("the answer of RFC 8936");
        let sets = sets.split(',').filter(|set| !set.is_empty()).map(|set| {
            let set = set.trim_matches('"').split_once(r#"":""#);
            let (jti, token) = set.expect("a token with its identifier");
            (jti.to_owned(), self.claims(site, jti, token))
        });
        (sets.collect(), more == "true}")
    }

    /// The claims of the Security Event Token `token` from the subject on, after a check of its signature, its type, and
    /// each claim before the subject.
    fn claims(&self, site: &Site, jti: &str, token: &str) -> String {
        let algorithm = RECEIVERS.iter().find(|(name, _)| *name == self.name);
        let (_, algorithm) = algorithm.expect("a receiver of the site");
        let audience = format!("https://{}.example", self.name);
        let profile = jose::Profile::new(*algorithm, jose::Kind::Jwt, ORIGIN, &audience, Limits::default());
        let profile = profile.and_then(|profile| profile.with_key_set(self.keys.as_bytes()));
        let token = profile
            .and_then(|profile| profile.verify(token))
            .expect("a signed token");
        assert_eq!(token.typ(), Some("secevent+jwt"));
        let (commit, _) = jti.rsplit_once('-').expect("the commit of the event");
        let start = format!(
            r#"{{"iss":"{ORIGIN}","aud":"{audience}","iat":{},"jti":"{jti}","txn":"{commit}","#,
            site.now().estimate().as_secs()
        );
        let claims = core::str::from_utf8(token.payload()).expect("JSON");
        claims.strip_prefix(&start).expect("the claims of RFC 8417").to_owned()
    }

    /// Each event of the stream, each answered by the next poll.
    fn next(&mut self, site: &Site) -> Vec<String> {
        let mut events = Vec::new();
        loop {
            let (got, more) = self.poll(site, &format!(r#"{{"ack":{:?}}}"#, self.answered));
            self.answered = got.iter().map(|(jti, _)| jti.clone()).collect();
            events.extend(got.into_iter().map(|(_, claims)| claims));
            if !more {
                return events;
            }
        }
    }
}

/// An event that a receiver must get: the members of its subject, its type, its claims, and the action of its audit.
type Expected<'a> = (&'a [(&'a str, &'a str)], &'a str, &'a [(&'a str, &'a str)], &'a str);

/// The claims of `expected` from the subject on, for a commit at `time`: a user alone is an `iss_sub` subject, no member
/// is the site, and more members are a complex subject (SSF 1.0, section 3, and RFC 9493).
fn claims((subject, kind, claims, action): &Expected<'_>, time: u64) -> String {
    let member = |(name, id): &(&str, &str)| match *name {
        "session" => format!(r#"{{"format":"opaque","id":"{id}"}}"#),
        _ => format!(r#"{{"format":"iss_sub","iss":"{ORIGIN}","sub":"{id}"}}"#),
    };
    let subject = match subject {
        [] => format!(r#"{{"format":"uri","uri":"{ORIGIN}"}}"#),
        [user] => member(user),
        members => {
            let members = members.iter().map(|each| format!(r#","{}":{}"#, each.0, member(each)));
            format!(r#"{{"format":"complex"{}}}"#, members.collect::<String>())
        }
    };
    let claims = claims.iter().map(|(name, text)| match *name {
        "expires" => format!(r#""expires":{text},"#),
        _ => format!(r#""{name}":"{text}","#),
    });
    let claims = claims.collect::<String>();
    format!(
        r#""sub_id":{subject},"events":{{"{}":{{{claims}"event_timestamp":{time},"reason_admin":{{"en":"{action}"}}}}}}}}"#,
        uri(kind)
    )
}

/// The `jti` of the Security Event Token `token`.
fn jti(token: &str) -> String {
    let payload = decoded(token.split('.').nth(1).expect("a payload"));
    member(&String::from_utf8(payload).expect("JSON"), "jti").to_owned()
}

/// The URI of the type `kind`: a type of CAEP 1.0 (`caep/…`) or of RISC 1.0 (`risc/…`), or a type of this library.
fn uri(kind: &str) -> String {
    match kind.split_once('/') {
        Some((profile, name)) => format!("https://schemas.openid.net/secevent/{profile}/event-type/{name}"),
        None => format!("https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#{kind}"),
    }
}

/// Contract: a receiver gets each event of each committed transition one time and in the order of the commits, also when
/// the response of the store is lost. It gets none of a refused commit or of a commit that did not land. A receiver that
/// asked for one type gets only that type. No event holds a secret, or a name that a person chose. The activity of the
/// person does name the agent of each change, also after the end of the agent.
#[test]
fn a_receiver_gets_each_event_of_a_journey_and_none_of_a_refused_commit() {
    let site = Site::with("events-journey", receivers);
    let auth = site.routes.auth();
    let mut feed = Feed::new(&site, "composite", "{}");
    let asked = format!(
        r#"{{"events_requested":["{}","https://other.example/type"]}}"#,
        uri("caep/session-revoked")
    );
    let mut revocations = Feed::new(&site, "es256", &asked);
    let mut all = Vec::new();
    let mut gives = |step: &str, expected: &[Expected<'_>]| {
        let time = site.now().estimate().as_secs();
        let expected: Vec<_> = expected.iter().map(|event| claims(event, time)).collect();
        assert_eq!(feed.next(&site), expected, "{step}");
        all.extend(expected);
    };
    let json = "application/json";

    let first = Passkey::new(Algorithm::Es256, -7, 1);
    let (mut browser, handle) = site.signed_in("alice", &first);
    let Principal::Human(alice) = site.person(&browser) else {
        panic!("a session is of a person");
    };
    let alice = alice.to_string();
    let user = ("user", alice.as_str());
    let session = site.session_key(&mut browser);
    let platform = [("credential_type", "fido2-platform"), ("change_type", "create")];
    gives(
        "a sign-up and a sign-in",
        &[
            (
                &[user],
                "caep/credential-change",
                &platform,
                "rsauthnz:passkey.register",
            ),
            (
                &[user, ("session", &session)],
                "caep/session-established",
                &[],
                "rsauthnz:passkey.sign-in",
            ),
        ],
    );

    let roaming = Passkey::new(Algorithm::Es256, -7, 2);
    let options = site.post(&mut browser, "/passkeys/add/options", b"{}");
    let challenge = authenticator::challenge(options.as_bytes());
    let added = Registration::new(&roaming, RP_ID, ORIGIN, challenge).json();
    let added = String::from_utf8(added)
        .expect("JSON")
        .replace(r#"["internal","hybrid"]"#, r#"["usb"]"#);
    site.post(&mut browser, "/passkeys/add/finish", added.as_bytes());
    let id_of_key = base64url(&roaming.id);
    let named = format!(r#"{{"id":"{id_of_key}","name":"desk key"}}"#);
    site.post(&mut browser, "/passkeys/rename", named.as_bytes());
    let removed = format!(r#"{{"id":"{id_of_key}"}}"#);
    site.post(&mut browser, "/passkeys/remove", removed.as_bytes());
    let roaming = |change| [("credential_type", "fido2-roaming"), ("change_type", change)];
    gives(
        "a passkey added, renamed, and removed",
        &[
            (
                &[user],
                "caep/credential-change",
                &roaming("create"),
                "rsauthnz:passkey.register",
            ),
            (
                &[user],
                "caep/credential-change",
                &roaming("revoke"),
                "rsauthnz:passkey.remove",
            ),
        ],
    );

    let (key, next) = (AgentKey::new(9), AgentKey::new(10));
    let pair = |browser: &mut Browser, key: &AgentKey| {
        let offered = site.post(browser, "/agents/offer", b"{}");
        let code = member(&offered, "code").to_owned();
        let body = format!(
            r#"{{"code":"{code}","key":"{}","name":"build-agent"}}"#,
            base64url(&key.public)
        );
        let (status, paired) = site.machine("/agents/pair", json, body.as_bytes());
        assert_eq!(status, StatusCode::OK, "{paired}");
        let (status, _) = site.machine("/agents/pair", json, body.as_bytes());
        assert_eq!(status, StatusCode::CONFLICT, "a code pairs once");
        (member(&paired, "agent").to_owned(), code)
    };
    let (agent, code) = pair(&mut browser, &key);
    let agent = agent.as_str();
    let subject = [user, ("application", agent)];
    gives(
        "a pairing and the refused second use of its code",
        &[(&subject, "agent-enrolled-1", &[], "rsauthnz:agent.pair")],
    );
    for hours in [2, 1] {
        let draft = format!(
            r#"{{"agent":"{agent}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}],"allowance":{{"children":1,"depth":1,"approval":false}}}}"#,
            START + hours * 3_600
        );
        site.post(&mut browser, "/grants", draft.as_bytes());
    }
    let (status, released) = site.credential(&key, agent, 1);
    assert_eq!(status, StatusCode::OK, "{released}");
    gives(
        "a grant, its change, and a credential",
        &[
            (&subject, "grant-issued-1", &[], "rsauthnz:grant.issue"),
            (&subject, "grant-changed-1", &[], "rsauthnz:grant.change"),
        ],
    );
    let worker = AgentKey::new(11);
    let (status, enrolled) = site.machine(
        "/agents/child",
        json,
        site.child_body(&key, agent, &worker, grant::Approval::NotRequired, 2)
            .as_bytes(),
    );
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let child = member(&enrolled, "agent");
    let end = site.end_body(&key, agent, child, 3);
    let (status, ended) = site.machine("/agents/child/end", json, end.as_bytes());
    assert_eq!(status, StatusCode::OK, "{ended}");
    let of_child = [user, ("application", child)];
    gives(
        "a child and its end",
        &[
            (
                &of_child,
                "agent-enrolled-1",
                &[("parent", agent)],
                "rsauthnz:agent.child",
            ),
            (&of_child, "grant-issued-1", &[], "rsauthnz:agent.child"),
            (&of_child, "agent-revoked-1", &[], "rsauthnz:agent.child.end"),
        ],
    );
    site.rotated(agent, [&key, &next], 1);
    let named = format!(r#"{{"agent":"{agent}"}}"#);
    site.revoke(&mut browser, "/grants/revoke", named.as_bytes());
    site.revoke(&mut browser, "/agents/revoke", named.as_bytes());
    let agent_key = [("credential_type", "agent-key"), ("change_type", "update")];
    gives(
        "a new key of an agent, the end of its grant, and its own end",
        &[
            (&subject, "caep/credential-change", &agent_key, "rsauthnz:agent.rotate"),
            (&subject, "grant-revoked-1", &[], "rsauthnz:grant.revoke"),
            (&subject, "agent-revoked-1", &[], "rsauthnz:agent.revoke"),
        ],
    );
    let (second, _) = pair(&mut browser, &AgentKey::new(12));
    site.revoke(&mut browser, "/agents/stop", b"{}");
    gives(
        "the stop of each agent",
        &[
            (
                &[user, ("application", &second)],
                "agent-enrolled-1",
                &[],
                "rsauthnz:agent.pair",
            ),
            (&[user], "agents-stopped-1", &[], "rsauthnz:agent.stop"),
        ],
    );
    let (_, activity) = site.send(&mut browser, "GET", "/activity", b"");
    let changes = [
        ("agent.child", "worker"),
        ("agent.child.end", "worker"),
        ("agent.pair", "build-agent"),
        ("agent.pair", "build-agent"),
        ("agent.revoke", "build-agent"),
        ("agent.rotate", "build-agent"),
        ("grant.change", "build-agent"),
        ("grant.issue", "build-agent"),
        ("grant.revoke", "build-agent"),
    ];
    let changes = changes.map(|(action, name)| format!("rsauthnz:{action} of {name}"));
    assert_eq!(
        agent_changes(&activity),
        changes,
        "the name of the agent at each change"
    );

    let (cli, credential) = site.cli(&browser, &AgentKey::new(13));
    ready(auth.disconnect_cli(&access(&site, &browser), cli.serial)).expect("a disconnection");
    let cli = |change| [("credential_type", "cli"), ("change_type", change)];
    gives(
        "a CLI and its end",
        &[
            (&[user], "caep/credential-change", &cli("create"), "rsauthnz:cli.bind"),
            (
                &[user],
                "caep/credential-change",
                &cli("revoke"),
                "rsauthnz:cli.disconnect",
            ),
        ],
    );

    let lead = Duration::from_secs(60);
    ready(auth.rotate_issuer(&access(&site, &browser), Rotation::Routine { lead })).expect("a rotation");
    let retired = Retirement {
        primitive: Primitive::Ed25519,
        compromise: None,
    };
    ready(auth.retire(&access(&site, &browser), retired)).expect("a retirement");
    let authority = auth.authority().to_string();
    let authority = ("authority", authority.as_str());
    gives(
        "a new issuer key and a retired algorithm",
        &[
            (
                &[],
                "issuer-rotated-1",
                &[authority, ("rotation", "routine")],
                "rsauthnz:issuer.rotate",
            ),
            (
                &[],
                "algorithm-retired-1",
                &[authority, ("algorithm", "ed25519")],
                "rsauthnz:algorithm.retire",
            ),
        ],
    );

    auth.store().inject_application(Fault::CrashBeforeCommit);
    let (status, _) = site.send(&mut browser, "POST", "/recovery-code", b"{}");
    assert_ne!(status, StatusCode::OK);
    gives("a commit that did not land", &[]);
    auth.store().inject_application(Fault::LostResponse);
    let (status, _) = site.send(&mut browser, "POST", "/recovery-code", b"{}");
    assert_eq!(status, StatusCode::CONFLICT, "the commit landed, and its code is lost");
    let recovery = site.recovery_code(&mut browser);
    let changed: Expected<'_> = (
        &[user],
        "risc/recovery-information-changed",
        &[],
        "rsauthnz:recovery.issue",
    );
    gives(
        "a commit whose response was lost, and the next one",
        &[changed, changed],
    );
    let new = Passkey::new(Algorithm::Es256, -7, 3);
    let mut phone = Browser::default();
    let body = format!(r#"{{"name":"alice","code":"{recovery}"}}"#);
    let options = site.post(&mut phone, "/recover/options", body.as_bytes());
    let challenge = authenticator::challenge(options.as_bytes());
    let body = Registration::new(&new, RP_ID, ORIGIN, challenge).json();
    site.post(&mut phone, "/recover/finish", &body);
    let recovered = site.session_key(&mut phone);
    gives(
        "a recovery, which ends each earlier session",
        &[
            (&[user], "risc/recovery-activated", &[], "rsauthnz:recovery.use"),
            (&[user], "caep/session-revoked", &[], "rsauthnz:recovery.use"),
            (&[user], "caep/credential-change", &platform, "rsauthnz:recovery.use"),
            (
                &[user, ("session", &recovered)],
                "caep/session-established",
                &[],
                "rsauthnz:recovery.use",
            ),
        ],
    );
    let cookies = [browser.0, phone.0.clone()];
    site.sign_in(&mut phone, &new, handle);
    let session = site.session_key(&mut phone);
    site.post(&mut phone, "/sign-out", b"{}");
    gives(
        "a sign-in in the place of the session, and a sign-out",
        &[
            (
                &[user, ("session", &recovered)],
                "caep/session-revoked",
                &[],
                "rsauthnz:passkey.sign-in",
            ),
            (
                &[user, ("session", &session)],
                "caep/session-established",
                &[],
                "rsauthnz:passkey.sign-in",
            ),
            (
                &[user, ("session", &session)],
                "caep/session-revoked",
                &[],
                "rsauthnz:session.revoke",
            ),
        ],
    );

    let ended: Vec<_> = all
        .iter()
        .filter(|event| event.contains("session-revoked"))
        .cloned()
        .collect();
    assert_eq!((revocations.next(&site), ended.len()), (ended, 3));
    let [old, recovered] = cookies.map(|cookie| cookie.expect("a cookie"));
    let private = [
        old,
        recovered,
        recovery,
        code,
        member(&released, "credential").into(),
        base64url(&credential),
        "alice".into(),
        "build-agent".into(),
        "worker".into(),
        "laptop".into(),
        "desk key".into(),
    ];
    for text in private {
        assert!(all.iter().all(|event| !event.contains(&text)), "an event holds {text}");
    }
}

/// Contract: a late use of a copy of an earlier cookie gives the end of its session to a receiver. The renewal and the
/// first use of the new cookie give no event.
#[test]
fn a_late_use_of_a_copied_cookie_gives_the_end_of_its_session() {
    let site = Site::with("events-reuse", receivers);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let Principal::Human(alice) = site.person(&browser) else {
        panic!("a session is of a person");
    };
    let (alice, session) = (alice.to_string(), site.session_key(&mut browser));
    let mut feed = Feed::new(&site, "composite", "{}");
    let mut copy = Browser(browser.0.clone());
    site.advance(30 * 60);
    site.post(&mut browser, "/sessions/renew", b"{}");
    assert_eq!(site.session_key(&mut browser), session);
    site.advance(60);
    assert_eq!(site.send(&mut copy, "GET", "/session", b"").0, StatusCode::FORBIDDEN);
    let subject = [("user", alice.as_str()), ("session", session.as_str())];
    let ended = (&subject[..], "caep/session-revoked", &[][..], "rsauthnz:session.reuse");
    let time = site.now().estimate().as_secs();
    assert_eq!(feed.next(&site), [claims(&ended, time)]);
}

/// Contract: a change of the stored policy and a change of a relation each give the event of their type.
#[test]
fn a_change_of_the_policy_and_of_a_relation_gives_its_event() {
    let site = Site::with("events-policy", |build| receivers(stored(build)));
    let mut feed = Feed::new(&site, "composite", "{}");
    site.changed(Change::Rules(&Rules::new(rules()).expect("the rules")));
    let tuple = Tuple {
        resource: &id("test:doc-1"),
        relation: &relation("viewer"),
        principal: &Principal::Workload(id("test:reader")),
    };
    site.changed(Change::Tuple(tuple, None));
    let time = site.now().estimate().as_secs();
    let expected = [
        claims(&(&[], "policy-changed-1", &[], "rsauthnz.policy:rules.change"), time),
        claims(&(&[], "relation-changed-1", &[], "rsauthnz.relation:viewer"), time),
    ];
    assert_eq!(feed.next(&site), expected);
}

/// Contract: each operation that waits for the approval of its owner gives one event, and so does each grant request, also
/// after a second send. A receiver that polls and a receiver of pushed events each get it. It holds the identity, the end,
/// the title of the operation, and the address of the approval page of the site, and no nonce, challenge, value, or reason.
/// The address approves nothing: in the session of the owner, another passkey refuses, and the passkey of the owner
/// approves. An approval, a denial, and the end of the grant each give one event with their outcome, so a notice can go
/// away. It has no reason of a denial, and only a decision of the owner is in their activity.
#[test]
fn a_request_that_waits_gives_one_event_whose_page_needs_the_passkey_of_the_owner() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::clone(&sent);
    let site = Site::with("events-waiting", |build| {
        let polls = receiver("composite", Algorithm::MlDsa65EcdsaP256, None);
        let pushed = receiver("es256", Algorithm::Es256, Some(PUSH));
        let build = build.operation(publish_type()).approval_page("/agents/decide");
        build.events(vec![polls, pushed]).push_events(move |push: Push| {
            host.lock().expect("a lock").push(push.token);
            async { Some((202, Vec::new())) }
        })
    });
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (agent, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let mut polls = Feed::new(&site, "composite", "{}");
    let push = format!(r#"{{"delivery":{{"method":"urn:ietf:rfc:8935","endpoint_url":"{PUSH}"}}}}"#);
    let pushed = Feed::new(&site, "es256", &push);

    let asked = site.ask(&key, &credential, "7", 0, 1);
    let instance = asked.instance.text();
    let body = site.ask_body(&key, &agent, 2);
    let send = || site.machine("/grant-requests", "application/json", body.as_bytes()).1;
    let requested = send();
    assert_eq!(send(), requested, "a second send of the request");
    let Principal::Human(owner) = site.person(&alice) else {
        panic!("a session is of a person");
    };
    let owner = owner.to_string();
    let subject = [("user", owner.as_str()), ("application", agent.as_str())];
    let time = site.now().estimate().as_secs();
    // An operation waits for 5 minutes, and a grant request until the end of its grant, at most 24 hours.
    let expected = [
        (
            [&*instance, &*asked.page],
            "instance",
            time + 300,
            "approval-requested-1",
            "approval.request",
        ),
        (
            ["request", "page"].map(|name| member(&requested, name)),
            "request",
            START + 3_600,
            "grant-requested-1",
            "approval.ask",
        ),
    ]
    .map(|([id, page], name, end, kind, action)| {
        let end = end.to_string();
        assert_eq!(page, format!("{ORIGIN}/agents/decide?{name}={id}"));
        let mut members = vec![(name, id), ("page", page), ("expires", &end)];
        if name == "instance" {
            members.insert(2, ("title", "Publish"));
        }
        claims(&(&subject, kind, &members, &format!("rsauthnz:{action}")), time)
    });
    assert_eq!(polls.next(&site), expected);
    assert_eq!(
        ready(site.routes.auth().push_events("https://es256.example")),
        Ok(false)
    );
    let sent: Vec<_> = {
        let sent = sent.lock().expect("a lock");
        let claims = sent.iter().map(|token| pushed.claims(&site, &jti(token), token));
        claims.collect()
    };
    assert_eq!(sent, expected);
    let waiting = site.ask(&key, &credential, "8", 0, 3);
    assert_eq!(polls.next(&site).len(), 1);

    let (_, query) = member(&expected[0], "page").split_once('?').expect("a query");
    let review = format!(r#"{{"query":"?{query}"}}"#);
    let (approve, challenge) = approval(&site.post(&mut alice, "/approvals/review", review.as_bytes()));
    let by = |passkey| Get::new(passkey, RP_ID, ORIGIN, challenge.clone(), handle).json();
    let other = Passkey::new(Algorithm::Ed25519, -8, 2);
    let (refused, _) = site.send(&mut alice, "POST", &approve, &by(&other));
    assert_ne!(refused, StatusCode::OK, "another passkey approves nothing");
    let approved = format!(r#"{{"instances":["{instance}"]}}"#);
    assert_eq!(site.post(&mut alice, &approve, &by(&passkey)), approved);

    let request = member(&requested, "request");
    let denial = format!(r#"{{"request":"{request}","reason":"Ask Bob."}}"#);
    site.post(&mut alice, "/grant-requests/deny", denial.as_bytes());
    site.revoke(
        &mut alice,
        "/grants/revoke",
        format!(r#"{{"agent":"{agent}"}}"#).as_bytes(),
    );
    let waiting = waiting.instance.text();
    let expected = [
        ("instance", &*instance, "approved", "approve"),
        ("request", request, "denied", "deny"),
        ("instance", &*waiting, "ended", "end"),
    ]
    .map(|(name, id, outcome, action)| {
        let members = [(name, id), ("outcome", outcome)];
        let action = format!("rsauthnz:approval.{action}");
        claims(&(&subject, "approval-ended-1", &members, &action), time)
    });
    let mut ended = polls.next(&site);
    ended.retain(|event| event.contains("approval-ended-1"));
    assert_eq!(ended, expected);
    let (_, activity) = site.send(&mut alice, "GET", "/activity", b"");
    let decided = ["approval.approve", "approval.deny", "approval.end"].map(|action| activity.contains(action));
    assert_eq!(decided, [true, true, false], "{activity}");
}

/// Contract: an event with no answer comes again with its identifier, from each server of the site. An answer to a later
/// event loses none before it. One answer holds at most [`EVENTS_MAX`] events and at most the events that the receiver
/// asks for, and a receiver that takes one at a time gets each one.
#[test]
fn an_event_comes_again_with_its_identifier_until_the_receiver_answers_it() {
    let site = Site::with("events-repeat", receivers);
    let peer = site.peer(2, receivers);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let feed = Feed::new(&site, "composite", "{}");
    for _ in 0..EVENTS_MAX + 2 {
        site.recovery_code(&mut browser);
    }
    let (first, more) = feed.poll(&site, r#"{"maxEvents":1000,"returnImmediately":true}"#);
    assert_eq!((first.len(), more), (EVENTS_MAX, true));
    assert_eq!(feed.poll(&peer, "{}").0, first, "no event has an answer");
    let answer = format!(
        r#"{{"ack":["{}"],"setErrs":{{"{}":{{"err":"invalid_request","description":"no such user"}}}}}}"#,
        first[0].0, first[2].0
    );
    let (rest, _) = feed.poll(&site, &answer);
    assert_eq!((&rest[0], &rest[1]), (&first[1], &first[3]));

    let (mut got, mut answered) = (Vec::new(), String::new());
    loop {
        let server = if got.len() % 2 == 0 { &site } else { &peer };
        let (one, more) = feed.poll(server, &format!(r#"{{"ack":["{answered}"],"maxEvents":1}}"#));
        let [(jti, _)] = one.as_slice() else {
            panic!("one event for each poll: {one:?}");
        };
        answered.clone_from(jti);
        got.push(answered.clone());
        if !more {
            break;
        }
    }
    assert_eq!(got.len(), EVENTS_MAX + 1, "each event after the first one");
    assert!(got.is_sorted_by(|one, next| one < next), "{got:?}");
    let last = format!(r#"{{"ack":["{answered}"],"maxEvents":0}}"#);
    assert_eq!(feed.poll(&site, &last), (vec![], false));
    assert_eq!(feed.poll(&peer, "{}"), (vec![], false));
}

/// Contract: a stream whose place left the audit log gives `events-lost-1` before each later event, until its receiver
/// answers it. A receiver that polls more often than the retention gets no such event, also from a site with no change.
#[test]
fn a_stream_behind_the_retention_gives_a_gap_and_a_stream_that_polls_gives_none() {
    let time = Duration::from_secs(1_000);
    let retention = Retention {
        audit: time,
        outcome: time,
    };
    let site = Site::on(
        Memory::new(Schedule::None).with_retention(retention),
        "events-gap",
        receivers,
    );
    let mut late = Feed::new(&site, "composite", "{}");
    let mut regular = Feed::new(&site, "es256", "{}");
    for _ in 0..8 {
        site.advance(900);
        assert_eq!(regular.next(&site), Vec::<String>::new());
        // Each use of a driver starts an expiry pass.
        drop(ready(site.routes.auth().slot()).expect("a driver"));
    }
    let _browser = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let events = regular.next(&site);
    assert!(
        events.len() == 2 && events[0].contains("credential-change"),
        "{events:?}"
    );

    let gap = format!(
        r#""sub_id":{{"format":"uri","uri":"{ORIGIN}"}},"events":{{"{}":{{}}}}}}"#,
        uri("events-lost-1")
    );
    let (first, _) = late.poll(&site, "{}");
    assert_eq!(first[0].1, gap);
    assert_eq!(late.poll(&site, "{}").0, first, "the gap has no answer");
    let expected = [vec![gap], events].concat();
    assert_eq!(late.next(&site), expected);
    assert_eq!(late.next(&site), Vec::<String>::new());
}

/// Contract: a move of the site keeps the place of a stream: the destination gives each event with no answer with its
/// identifier, and no gap. A restore of the store can lose events, so the stream then gives `events-lost-1`.
#[test]
fn a_move_keeps_the_place_of_a_stream_and_a_restore_gives_a_gap() {
    let site = Site::with("events-source", receivers);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let mut feed = Feed::new(&site, "composite", "{}");
    site.recovery_code(&mut browser);
    let snapshot = site.routes.auth().store().snapshot();
    site.recovery_code(&mut browser);
    let (events, _) = feed.poll(&site, "{}");
    assert_eq!(events.len(), 2);

    let restored = site.restored(&snapshot, receivers);
    let time = site.now().estimate().as_secs();
    let lost: Expected<'_> = (&[], "events-lost-1", &[], "rsauthnz:store.replay-floor");
    let expected = [events[0].1.clone(), claims(&lost, time)];
    let (after, _) = feed.poll(&restored, "{}");
    assert_eq!(after[0].0, events[0].0);
    assert_eq!(
        after.iter().map(|(_, claims)| claims.clone()).collect::<Vec<_>>(),
        expected
    );

    let custody = |dir: &std::path::Path| FileCustody::open(dir, Isolation::User).expect("a custody");
    let moved = restored.moved("events-moved", custody, receivers);
    assert_eq!(feed.poll(&moved, "{}").0, after);
    feed.next(&moved);
    assert_eq!(feed.next(&moved), Vec::<String>::new());
}

/// Contract: a paused stream gives no event and keeps each one. A disabled stream drops each event until its receiver
/// enables it again.
#[test]
fn a_paused_stream_keeps_its_events_and_a_disabled_stream_drops_them() {
    let site = Site::with("events-status", receivers);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let mut feed = Feed::new(&site, "composite", "{}");
    for (status, kept) in [("paused", 1), ("disabled", 0)] {
        for (status, events) in [(status, 0), ("enabled", kept)] {
            let body = format!(r#"{{"stream_id":"{}","status":"{status}"}}"#, feed.stream);
            assert_eq!(site.signal("composite", "POST", "/ssf/status", &body), (200, body));
            if events == 0 && status != "enabled" {
                site.recovery_code(&mut browser);
            }
            assert_eq!(feed.next(&site).len(), events, "{status}");
        }
    }
    site.recovery_code(&mut browser);
    assert_eq!(feed.next(&site).len(), 1);
}

/// Contract: a push sends the events in their order to the address of the receiver, with its `Authorization` value. An
/// event comes again with its identifier until the receiver takes it, or refuses it as an invalid event. The answer of
/// another failure loses no event.
#[test]
fn a_push_sends_an_event_again_until_the_receiver_takes_or_refuses_it() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let answers = Arc::new(Mutex::new(VecDeque::new()));
    let host = (Arc::clone(&sent), Arc::clone(&answers));
    let site = Site::with("events-push", |build| {
        let receiver = receiver("push", Algorithm::Es256, Some(PUSH));
        build.events(vec![receiver]).push_events(move |push: Push| {
            assert!(
                !format!("{push:?}").contains("secret"),
                "the output of a push holds no secret"
            );
            host.0.lock().expect("a lock").push(push);
            let answer = host.1.lock().expect("a lock").pop_front();
            async move { answer.expect("an answer for each push") }
        })
    });
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let pass = |next: Vec<Option<(u16, &str)>>| {
        let next = next.into_iter();
        let next = next.map(|answer| answer.map(|(status, body)| (status, body.as_bytes().to_vec())));
        answers.lock().expect("a lock").extend(next);
        ready(site.routes.auth().push_events("https://push.example"))
    };
    assert_eq!(pass(vec![]), Ok(false), "no stream");
    let config = format!(
        r#"{{"delivery":{{"method":"urn:ietf:rfc:8935","endpoint_url":"{PUSH}","authorization_header":"Basic secret"}}}}"#
    );
    assert_eq!(site.signal("push", "POST", "/ssf/stream", &config).0, 201);
    for _ in 0..3 {
        site.recovery_code(&mut browser);
    }
    let failed = |status| Err(auth::Error::Event(event::Error::Push(status)));
    assert_eq!(pass(vec![None]), failed(None));
    assert_eq!(pass(vec![Some((202, "")), Some((503, ""))]), failed(Some(503)));
    let refused = r#"{"err":"authentication_failed","description":"no such token"}"#;
    assert_eq!(pass(vec![Some((400, refused))]), failed(Some(400)));
    let refused = r#"{"err":"invalid_request","description":"no such user"}"#;
    assert_eq!(pass(vec![Some((400, refused)), Some((202, ""))]), Ok(false));
    assert_eq!(pass(vec![]), Ok(false), "each event has an answer");

    let sent = sent.lock().expect("a lock");
    let mut order = Vec::new();
    let pushed = sent.iter().map(|push| {
        let field = push.authorization.as_ref().expect("an Authorization value");
        assert_eq!((push.address.as_str(), field.as_bytes()), (PUSH, &b"Basic secret"[..]));
        let jti = jti(&push.token);
        if !order.contains(&jti) {
            order.push(jti.clone());
        }
        order.iter().position(|other| *other == jti).expect("an event") + 1
    });
    assert_eq!(pushed.collect::<Vec<_>>(), [1, 1, 2, 2, 2, 3]);
    assert!(order.is_sorted(), "{order:?}");
}

/// Contract: the endpoints answer as the Shared Signals Framework 1.0 states. A receiver finds each endpoint in the
/// metadata, has one stream, can put back the configuration that it read, and never reads its `Authorization` value.
#[test]
fn the_endpoints_follow_the_shared_signals_framework() {
    let site = Site::with("events-endpoints", |build| {
        let push = receiver("push", Algorithm::Es256, Some(PUSH));
        let build = build.push_events(|_| async { None });
        build.events(vec![push, receiver("other", Algorithm::Es256, None)])
    });
    let call = |method: &str, path: &str, body: &str| site.signal("push", method, path, body);
    let metadata = call("GET", TRANSMITTER_METADATA, "").1.replace('\n', "");
    assert_eq!(
        metadata,
        concat!(
            r#"{"spec_version":"1_0","issuer":"https://app.example","jwks_uri":"https://app.example/.well-known/jwks.json","#,
            r#""configuration_endpoint":"https://app.example/ssf/stream","#,
            r#""status_endpoint":"https://app.example/ssf/status","#,
            r#""verification_endpoint":"https://app.example/ssf/verify","#,
            r#""delivery_methods_supported":["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"],"#,
            r#""authorization_schemes":[{"spec_urn":"urn:ietf:rfc:6750"}],"#,
            r#""critical_subject_members":["user", "session", "application"],"default_subjects":"ALL"}"#
        )
    );
    assert_eq!(site.signal("stranger", "GET", "/ssf/stream", "").0, 401);
    for (method, path, body) in [
        ("GET", "/ssf/stream?stream_id=x", ""),
        ("PATCH", "/ssf/stream", r#"{"stream_id":"x"}"#),
        ("DELETE", "/ssf/stream?stream_id=x", ""),
        ("POST", "/ssf/verify", r#"{"stream_id":"x"}"#),
        ("POST", "/ssf/poll", "{}"),
        ("POST", "/ssf/subjects:add", "{}"),
    ] {
        assert_eq!(
            call(method, path, body),
            (404, String::new()),
            "{method} {path} with no stream"
        );
    }
    assert_eq!(call("GET", "/ssf/stream", ""), (200, "[]".into()));

    let types = |types: &[&str]| format!("{types:?}").replace(", ", ",");
    let stream = |id: &str, asked: &[&str], delivery: &str, rest: &str| {
        let (all, asked) = (types(TYPES), types(asked));
        format!(
            r#"{{"stream_id":"{id}","iss":"{ORIGIN}","aud":"https://push.example","events_supported":{all},"events_requested":{asked},"events_delivered":{asked},"delivery":{delivery},"min_verification_interval":60{rest}}}"#
        )
    };
    let poll = r#"{"method":"urn:ietf:rfc:8936","endpoint_url":"https://app.example/ssf/poll"}"#;
    let push = format!(r#"{{"method":"urn:ietf:rfc:8935","endpoint_url":"{PUSH}"}}"#);
    let secret = push.replace('}', r#","authorization_header":"Basic secret"}"#);
    let revoked = uri("caep/session-revoked");
    let one = [revoked.as_str()];
    let config = format!(
        r#"{{"events_requested":{},"delivery":{secret},"description":"a \"wiki\""}}"#,
        types(&one)
    );
    let (status, created) = call("POST", "/ssf/stream", &config);
    let id = member(&created, "stream_id").to_owned();
    let description = r#","description":"a \"wiki\"""#;
    assert_eq!((status, &created), (201, &stream(&id, &one, &push, description)));
    assert_eq!(call("POST", "/ssf/stream", "{}").0, 409, "a receiver has one stream");
    assert_eq!(call("GET", "/ssf/stream", ""), (200, format!("[{created}]")));
    let path = format!("/ssf/stream?stream_id={id}");
    assert_eq!(call("GET", &path, ""), (200, created.clone()));
    assert_eq!(
        site.signal("other", "GET", &path, "").0,
        404,
        "the stream of another receiver"
    );
    assert_eq!(call("POST", "/ssf/poll", "{}").0, 404, "a stream that the host pushes");
    assert_eq!(
        call("PUT", "/ssf/stream", &created),
        (200, created.clone()),
        "a value that it read"
    );

    for wrong in [
        r#"{"description":"no stream"}"#.to_owned(),
        created.replace("https://push.example\"", "https://other.example\""),
        created.replace(&types(TYPES), &types(&one)),
        created.replace(":60", ":1"),
        created.replace(PUSH, "https://push.example/other"),
        created.replace("urn:ietf:rfc:8935", "urn:ietf:rfc:1"),
        created.replace(r#"a \"wiki\""#, &"a".repeat(257)),
        "[]".to_owned(),
    ] {
        assert_eq!(call("PUT", "/ssf/stream", &wrong), (400, String::new()), "{wrong}");
    }
    let patch = format!(r#"{{"stream_id":"{id}","delivery":{poll}}}"#);
    assert_eq!(
        call("PATCH", "/ssf/stream", &patch),
        (200, stream(&id, &one, poll, description))
    );
    let put = format!(r#"{{"stream_id":"{id}"}}"#);
    assert_eq!(call("PUT", "/ssf/stream", &put), (200, stream(&id, TYPES, poll, "")));

    let verify = format!(r#"{{"stream_id":"{id}","state":"a \"state\""}}"#);
    assert_eq!(call("POST", "/ssf/verify", &verify), (204, String::new()));
    assert_eq!(call("POST", "/ssf/verify", &verify), (429, String::new()));
    let status = format!(r#"{{"stream_id":"{id}","status":"enabled"}}"#);
    assert_eq!(
        call("GET", &path.replace("stream?", "status?"), ""),
        (200, status.clone())
    );
    assert_eq!(call("POST", "/ssf/status", &status.replace("enabled", "off")).0, 400);
    let (_, answer) = call("POST", "/ssf/poll", "{}");
    let token = answer.split('.').nth(1).expect("the payload of one event");
    let payload = String::from_utf8(decoded(token)).expect("JSON");
    let verified = format!(
        r#""sub_id":{{"format":"opaque","id":"{id}"}},"events":{{"https://schemas.openid.net/secevent/ssf/event-type/verification":{{"state":"a \"state\""}}}}}}"#
    );
    assert!(payload.ends_with(&verified), "{payload}");

    assert_eq!(call("DELETE", &path, ""), (204, String::new()));
    assert_eq!(call("GET", &path, "").0, 404);
    let (status, next) = call("POST", "/ssf/stream", "{}");
    assert!(status == 201 && member(&next, "stream_id") != id, "{next}");
    assert_eq!(
        call("POST", "/ssf/poll", "{}").1,
        r#"{"sets":{},"moreAvailable":false}"#
    );

    let bare = Site::new("events-off");
    for path in [TRANSMITTER_METADATA, "/ssf/stream"] {
        assert_eq!(
            bare.signal("push", "GET", path, ""),
            (404, String::new()),
            "no receiver"
        );
    }
}

/// Contract: the key of each algorithm rotates with the issuer key. A receiver that read the key set in the lead of a
/// routine rotation checks the first event of the next key. After an emergency rotation, the set holds the replaced key
/// no more, and the new key signs each event.
#[test]
fn a_receiver_checks_the_first_event_of_a_new_key_with_the_set_of_its_lead() {
    let site = Site::with("events-keys", receivers);
    let (browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let signer = |name: &str| {
        let (_, answer) = site.signal(name, "POST", "/ssf/poll", "{}");
        let header = answer.rsplit(r#"":""#).next().and_then(|token| token.split('.').next());
        let header = decoded(header.expect("the header of the last event"));
        member(&String::from_utf8(header).expect("JSON"), "kid").to_owned()
    };
    let feeds = RECEIVERS.map(|(name, _)| Feed::new(&site, name, "{}"));
    let owner = access(&site, &browser);
    let rotate = |rotation| ready(site.routes.auth().rotate_issuer(&owner, rotation)).expect("a rotation");
    // Reads the key set again. Gives the feed and the key that signs now.
    let read = |mut feed: Feed| {
        feed.keys = site.signal(feed.name, "GET", KEY_SET, "").1;
        let signer = signer(feed.name);
        (feed, signer)
    };
    let lead = Duration::from_secs(10);
    rotate(Rotation::Routine { lead });
    let feeds = feeds.map(read);
    site.advance(lead.as_secs() + 2);
    let feeds = feeds.map(|(feed, old)| {
        assert_eq!(feed.poll(&site, "{}").0.len(), 1, "the routine rotation");
        let new = signer(feed.name);
        assert_ne!(new, old, "{} has a new key", feed.name);
        (feed, new)
    });
    let compromise = site.now().estimate();
    rotate(Rotation::Emergency { compromise });
    for (feed, replaced) in feeds {
        let (feed, _) = read(feed);
        assert!(!feed.keys.contains(&replaced), "{} trusts the replaced key", feed.name);
        let (events, _) = feed.poll(&site, "{}");
        assert!(events[1].1.contains(r#""rotation":"emergency""#), "{events:?}");
    }
}

/// Contract: a site refuses to start with a receiver that could get no event: a second receiver with one audience, a
/// push address with no push of the host or with no TLS, and an algorithm that no key of the site can have.
#[test]
fn a_receiver_that_could_get_no_event_refuses_at_the_build() {
    let site = Site::new("events-build");
    let custody = Arc::new(FileCustody::open(&site.dir, Isolation::User).expect("a custody"));
    let es256 = |push| receiver("one", Algorithm::Es256, push);
    let build = |receivers, pushes: bool| {
        let build = builder(2, Arc::clone(&custody)).events(receivers);
        let build = if pushes {
            build.push_events(|_| async { None })
        } else {
            build
        };
        let build = build.build(site.routes.auth().store(), &*custody, clock(&site.seconds));
        ready(build).map(drop)
    };
    assert_eq!(build(vec![es256(Some(PUSH))], true), Ok(()));
    let refused = Err(auth::Error::Event(event::Error::Receiver));
    assert_eq!(build(vec![es256(None), es256(None)], true), refused);
    assert_eq!(build(vec![es256(Some(PUSH))], false), refused);
    assert_eq!(build(vec![es256(Some("http://push.example/events"))], true), refused);
    assert_eq!(build(vec![receiver("one", Algorithm::Rs256, None)], true), refused);
}

/// Contract: the URI of each type of this library is the address of its heading on the events page, and each such heading
/// names a type. A receiver reads the page from the URI, so a type with no heading leaves it with no documentation.
#[test]
fn each_type_of_this_library_has_its_heading_on_the_events_page() {
    let page = include_str!("../../../docs/content/events.md");
    let headings = page.lines().filter_map(|line| line.strip_prefix("### "));
    let headings: Vec<_> = headings.filter(|name| name.ends_with("-1")).map(uri).collect();
    let types: Vec<_> = TYPES.iter().copied().filter(|uri| uri.contains('#')).collect();
    assert_eq!(headings, types);
}

/// Sends `push` to the program at `port` of this machine, and gives its answer.
fn post(port: &str, push: &Push) -> Option<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).ok()?;
    let head = format!(
        "POST /events HTTP/1.1\r\nhost: push.example\r\nconnection: close\r\naccept: application/json\r\n\
         content-type: application/secevent+jwt\r\ncontent-length: {}\r\nauthorization: ",
        push.token.len()
    );
    let secret = push.authorization.as_ref()?.as_bytes();
    let request = [head.as_bytes(), secret, b"\r\n\r\n", push.token.as_bytes()].concat();
    stream.write_all(&request).ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    Some((head.split(' ').nth(1)?.parse().ok()?, body.into()))
}

/// Contract: an independent receiver finds the endpoints in the metadata, and makes, finds again, and ends its stream. It
/// gets each event of a journey one time and none of a refused commit, and the verification event that it asks for. This
/// holds for a poll and for a push.
#[test]
#[ignore = "an interop run: needs Go and SSFgo in RSAUTHNZ_SSF_CLIENT"]
fn ssfgo_gets_each_event_of_a_journey_and_none_of_a_refused_commit() {
    ssfgo("events-interop-poll", "");
    ssfgo("events-interop-push", PUSH);
}

/// The journey of the site `name` with SSFgo as its receiver, which polls, or gets each event at the address `push`.
fn ssfgo(name: &str, push: &str) {
    let dir = std::path::PathBuf::from(std::env::var("RSAUTHNZ_SSF_CLIENT").expect("the directory of the client"));
    std::fs::write(dir.join("client.go"), include_str!("ssf_client.go")).expect("the client program");
    let endpoint = Arc::new(Mutex::new(String::new()));
    let port = Arc::clone(&endpoint);
    let site = Site::with(name, |build| {
        let push = Some(push).filter(|push| !push.is_empty());
        build
            .events(vec![receiver("ssfgo", Algorithm::Es256, push)])
            .push_events(move |push| {
                let answer = post(&port.lock().expect("a lock"), &push);
                async { answer }
            })
    });
    let deliver = || while ready(site.routes.auth().push_events("https://ssfgo.example")) == Ok(true) {};
    let time = site.now().estimate().as_secs().to_string();
    host::serve(&site, |port| {
        let mut client = Command::new("go")
            .args(["run", "client.go", port, "https://ssfgo.example"])
            .args(["secret-of-ssfgo", &time, push])
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("go");
        let mut lines = BufReader::new(client.stdout.take().expect("stdout")).lines();
        let mut line = || lines.next().map(|line| line.expect("a line of the client"));
        if !push.is_empty() {
            *endpoint.lock().expect("a lock") = line().expect("the port of the client");
        }
        let stream = line().expect("the stream of the client");

        let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
        let Principal::Human(alice) = site.person(&browser) else {
            panic!("a session is of a person");
        };
        let session = site.session_key(&mut browser);
        let offered = site.post(&mut browser, "/agents/offer", b"{}");
        let (code, key) = (member(&offered, "code"), base64url(&AgentKey::new(9).public));
        let pair = format!(r#"{{"code":"{code}","key":"{key}","name":"build-agent"}}"#);
        let (_, paired) = site.machine("/agents/pair", "application/json", pair.as_bytes());
        let (status, _) = site.machine("/agents/pair", "application/json", pair.as_bytes());
        assert_eq!(status, StatusCode::CONFLICT, "a code pairs once");
        site.routes.auth().store().inject_application(Fault::CrashBeforeCommit);
        assert_ne!(
            site.send(&mut browser, "POST", "/recovery-code", b"{}").0,
            StatusCode::OK
        );
        site.recovery_code(&mut browser);
        site.post(&mut browser, "/sign-out", b"{}");
        deliver();
        let mut input = client.stdin.take().expect("stdin");
        input.write_all(b"\n").expect("the end of the journey");
        assert_eq!(line(), Some(format!("{stream} enabled")));
        deliver();
        drop(input);

        let expected = [
            format!("{} {alice}", uri("caep/credential-change")),
            format!("{} {alice} {session}", uri("caep/session-established")),
            format!("{} {alice} {}", uri("agent-enrolled-1"), member(&paired, "agent")),
            format!("{} {alice}", uri("risc/recovery-information-changed")),
            format!("{} {alice} {session}", uri("caep/session-revoked")),
            format!("{} {stream}", uri("ssf/verification")),
        ];
        assert_eq!(core::iter::from_fn(line).collect::<Vec<_>>(), expected);
        assert!(client.wait().expect("the client ends").success());
    });
    assert_eq!(site.signal("ssfgo", "GET", "/ssf/stream", ""), (200, "[]".into()));
}
