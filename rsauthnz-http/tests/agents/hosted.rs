//! The workload route of hosted agents: a hosted agent enrolls through the route set with a token of a platform of the
//! site, and the review of its request gives its verified workload. Or its owner approves the workload one time, and
//! each run gets a credential for its own key.

use std::sync::Mutex;

use rsauthnz::agent::{Binding, Platform};
use rsauthnz::trust::{Freshness, KeySet};
use rscrypto::auth::EcdsaP256SecretKey;

use super::thumbprint::thumbprint;
use super::*;

/// The trust domain of the platform, and the audience of its tokens.
const DOMAIN: &str = "spiffe://prod.example";
const AUDIENCE: &str = "https://app.example/agent";
const WORKLOAD: &str = "spiffe://prod.example/ns/ci/sa/builder";

/// A key set ends 10 minutes after the start of its fetch, a refresh is due after 5 minutes, and a fetch that failed
/// waits 60 seconds for the next one.
const FRESHNESS: Freshness = Freshness {
    max_age: Duration::from_secs(600),
    uncertainty: Duration::from_secs(1),
    propagation: Duration::from_secs(660),
    retry: Duration::from_secs(60),
};

/// A SPIFFE trust domain: the ES256 key of its JWT bundle, and the name of the key.
struct Domain {
    key: EcdsaP256SecretKey,
    kid: &'static str,
}

impl Domain {
    fn new(seed: u8) -> Self {
        let key = EcdsaP256SecretKey::from_bytes([seed; 32]).expect("a scalar");
        Self { key, kid: "jwt-1" }
    }

    /// The JWT bundle of the trust domain, as its bundle endpoint serves it.
    fn bundle(&self) -> String {
        let point = self.key.public_key().to_sec1_bytes();
        let (kid, x, y) = (self.kid, base64url(&point[1..33]), base64url(&point[33..]));
        format!(
            r#"{{"keys":[{{"use":"jwt-svid","kty":"EC","crv":"P-256","kid":"{kid}","x":"{x}","y":"{y}"}}],"spiffe_sequence":1}}"#
        )
    }

    /// The JWT-SVID of `sub` for the agent key `key`, which ends `ends` seconds past [`START`].
    fn svid(&self, sub: &str, key: &AgentKey, ends: u64) -> String {
        self.svid_with(sub, key, ends, "")
    }

    /// The JWT-SVID of [`Self::svid`] with the claims `more` too.
    fn svid_with(&self, sub: &str, key: &AgentKey, ends: u64, more: &str) -> String {
        let aud = Binding::Key.audience(AUDIENCE, &key.public);
        let claims = format!(r#"{{"sub":"{sub}","aud":["{aud}"],"exp":{}{more}}}"#, START + ends);
        let input = jose::signing_input(Algorithm::Es256, Some(self.kid), Some("JWT"), claims.as_bytes())
            .expect("a signing input");
        let signature = self.key.try_sign(input.as_bytes()).expect("a signature");
        jose::compact(&input, &signature.to_bytes())
    }
}

/// The body that serves each fetch of the key set, or `None` for a failed fetch, and the count of the fetches.
#[derive(Default)]
struct Bundle {
    body: Mutex<Option<String>>,
    fetches: AtomicU64,
}

impl Bundle {
    fn serve(&self, body: Option<String>) {
        *self.body.lock().expect("the lock") = body;
    }

    fn fetches(&self) -> u64 {
        self.fetches.load(Ordering::SeqCst)
    }
}

/// The site with the platform of [`DOMAIN`], whose key set each fetch takes from `bundle`.
fn site(name: &str, bundle: &Arc<Bundle>) -> Site {
    let profile = jose::Profile::new(Algorithm::Es256, jose::Kind::Svid, DOMAIN, AUDIENCE, Limits::default());
    let keys = KeySet::new(profile.expect("a profile"), FRESHNESS).expect("a key set");
    let platform = Platform {
        keys,
        binding: Binding::Key,
    };
    let bundle = Arc::clone(bundle);
    let fetch = move || {
        bundle.fetches.fetch_add(1, Ordering::SeqCst);
        let body = bundle.body.lock().expect("the lock").clone();
        async move { body.map(String::into_bytes) }
    };
    Site::with(name, |build| build.platform(platform, fetch))
}

/// The answer to the enrollment request of `key` with the token `token`.
fn enroll(site: &Site, key: &AgentKey, token: &str) -> (StatusCode, String) {
    let body = format!(
        r#"{{"name":"builder","key":"{}","token":"{token}"}}"#,
        base64url(&key.public)
    );
    site.machine("/agents/enroll", "application/json", body.as_bytes())
}

/// Contract: a hosted agent enrolls through the route set with a JWT-SVID of the platform for its own key, and the
/// review gives the verified workload and the route. Its owner approves, and the finish needs no redirect code. A token
/// of another trust domain, of another agent key, or past its end refuses. One fetch serves each request until a
/// refresh is due.
#[test]
fn a_hosted_agent_enrolls_with_a_token_of_its_platform_and_the_review_gives_its_workload() {
    let (domain, bundle) = (Domain::new(5), Arc::new(Bundle::default()));
    bundle.serve(Some(domain.bundle()));
    let site = site("hosted", &bundle);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);

    let (status, started) = enroll(&site, &key, &domain.svid(WORKLOAD, &key, 300));
    assert_eq!(status, StatusCode::OK, "{started}");
    let (agent, code, device) = (
        member(&started, "agent"),
        member(&started, "user_code"),
        member(&started, "device_code"),
    );
    let shown = site.post(
        &mut browser,
        "/agents/request",
        format!(r#"{{"code":"{code}"}}"#).as_bytes(),
    );
    let workload = format!(r#""workload":{{"issuer":"{DOMAIN}","subject":"{WORKLOAD}","claims":{{}}}}"#);
    assert!(
        shown.contains(&workload) && shown.contains(r#""route":"workload""#),
        "{shown}"
    );
    let approve = format!(r#"{{"code":"{code}","accountId":"{}"}}"#, member(&shown, "accountId"));
    assert_eq!(site.post(&mut browser, "/agents/approve", approve.as_bytes()), "{}");
    let finish = format!(r#"{{"user_code":"{code}","device_code":"{device}"}}"#);
    let (status, finished) = site.machine("/agents/finish", "application/json", finish.as_bytes());
    assert_eq!((status, finished.as_str()), (StatusCode::OK, "{}"));
    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    let fingerprint = base64url(&thumbprint(&key.public));
    let entry =
        format!(r#""agent":"{agent}",{workload},"name":"builder","fingerprint":"{fingerprint}","route":"workload""#);
    assert!(list.contains(&entry), "{list}");

    let other = Domain::new(6).svid("spiffe://other.example/ns/ci/sa/builder", &key, 300);
    let crossed = Domain::new(6).svid(WORKLOAD, &key, 300);
    let stolen = domain.svid(WORKLOAD, &AgentKey::new(10), 300);
    let ended = domain.svid(WORKLOAD, &key, 20);
    site.advance(20);
    for (token, case) in [
        (&other, "another trust domain"),
        (&crossed, "another key of the trust domain"),
        (&stolen, "another agent key"),
        (&ended, "past its end"),
    ] {
        assert_eq!(enroll(&site, &key, token).0, StatusCode::FORBIDDEN, "{case}");
    }
    assert_eq!(bundle.fetches(), 1);
}

/// Contract: an owner approves a workload one time, and each run of it gets a credential for its own new key with no
/// other prompt, within the one grant, also at another ref of the approved workflow file. A token of another workflow
/// file, with no environment, or of another subject refuses with the cause. A token of another key refuses, and so does
/// a request with no run. Each run gets a short secret. The end of the agent ends each run and each secret.
///
/// A start inside a name refuses at the approval, and so does a start of one part, because each of them also names the
/// workloads of others. So does an issuer of no platform, and an allowance, which an agent with no key cannot use.
#[test]
fn an_owner_approves_a_workload_once_and_each_run_gets_a_credential_for_its_own_key() {
    let (domain, bundle) = (Domain::new(5), Arc::new(Bundle::default()));
    bundle.serve(Some(domain.bundle()));
    let site = site("standing", &bundle);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let (subject, claims) = (
        "spiffe://prod.example/ns/ci/*",
        r#"{"workflow_ref":"octo/app/release.yml@*","environment":"release"}"#,
    );
    let approval = |issuer: &str, subject: &str, more: &str| {
        format!(
            r#"{{"name":"release","issuer":"{issuer}","subject":"{subject}","claims":{claims},"deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]{more}}}"#,
            START + 3_600
        )
    };
    let allowance = r#","allowance":{"children":1,"depth":1}"#;
    for (body, case) in [
        (
            approval(DOMAIN, "spiffe://prod.example/ns/ci*", ""),
            "a start inside a name",
        ),
        (approval(DOMAIN, "repo:*", ""), "each repository of a platform"),
        (approval("spiffe://other.example", subject, ""), "no platform"),
        (approval(DOMAIN, subject, allowance), "an allowance"),
    ] {
        let (status, _) = site.send(&mut browser, "POST", "/agents/workload", body.as_bytes());
        assert_eq!(status, StatusCode::FORBIDDEN, "{case}");
    }
    let body = approval(DOMAIN, subject, "");
    let granted = site.post(&mut browser, "/agents/workload", body.as_bytes());
    let agent = member(&granted, "agent");
    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    let entry = format!(
        r#""agent":"{agent}","workload":{{"issuer":"{DOMAIN}","subject":"{subject}","claims":{claims}}},"name":"release","fingerprint":null,"route":"workload""#
    );
    assert!(list.contains(&entry), "{list}");

    let workflow = |file: &str| format!(r#","workflow_ref":"octo/app/{file}""#);
    let environment = r#","environment":"release""#;
    let run = |key: &AgentKey, token: &str, nonce: u8| {
        let token = format!(r#"{{"token":"{token}","#);
        let body = site.credential_body(key, agent, nonce).replacen('{', &token, 1);
        site.machine("/agents/credential", "application/json", body.as_bytes())
    };
    let runs = [(11, "refs/tags/v1"), (12, "refs/heads/main")].map(|(seed, at)| {
        let (key, more) = (
            AgentKey::new(seed),
            workflow(&format!("release.yml@{at}")) + environment,
        );
        let (status, released) = run(&key, &domain.svid_with(WORKLOAD, &key, 300, &more), seed);
        assert_eq!(status, StatusCode::OK, "{released}");
        (key, decoded(member(&released, "credential")))
    });

    let (key, right) = (AgentKey::new(13), workflow("release.yml@refs/tags/v1") + environment);
    let others = [
        (WORKLOAD, workflow("other.yml@refs/tags/v1") + environment),
        (WORKLOAD, workflow("release.yml@refs/tags/v1")),
        ("spiffe://prod.example/ns/web/sa/app", right.clone()),
    ];
    for (nonce, (subject, more)) in (13..).zip(others) {
        let (status, refused) = run(&key, &domain.svid_with(subject, &key, 300, &more), nonce);
        assert_eq!(status, StatusCode::FORBIDDEN, "{subject} {more}");
        assert!(refused.contains("#workload-mismatch"), "{refused}");
    }
    let stolen = domain.svid_with(WORKLOAD, &runs[0].0, 300, &right);
    assert_eq!(run(&key, &stolen, 16).0, StatusCode::FORBIDDEN, "the key of a thief");
    assert_eq!(site.credential(&key, agent, 17).0, StatusCode::FORBIDDEN, "no run");

    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let serves = |action: &str, nonce: u8| {
        runs.each_ref().map(|(key, credential)| {
            let request = Request::get("https://app.example/docs/doc-1").body(Vec::new());
            let request = site.signed(key, credential, request.expect("a request"), nonce);
            let (action, resource) = (id(action), id("test:doc-1"));
            ready(site.routes.agent(&request, &[(&action, &resource)])).is_ok()
        })
    };
    assert_eq!(serves("test:doc.read", 1), [true; 2]);
    assert_eq!(serves("test:doc.write", 2), [false; 2], "no wider than the grant");
    let read = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let secrets = runs
        .each_ref()
        .map(|(key, credential)| site.secret(key, credential, read, 4));
    let secrets = || {
        secrets
            .each_ref()
            .map(|secret| site.standard(secret, "test:doc.read").is_ok())
    };
    assert_eq!(secrets(), [true; 2]);
    let revoke = format!(r#"{{"agent":"{agent}"}}"#);
    site.revoke(&mut browser, "/agents/revoke", revoke.as_bytes());
    assert_eq!((serves("test:doc.read", 3), secrets()), ([false; 2], [false; 2]));
    let token = domain.svid_with(WORKLOAD, &key, 300, &right);
    assert_eq!(run(&key, &token, 18).0, StatusCode::FORBIDDEN);
}

/// Contract: a token with a new key of its platform takes one more fetch of the key set, so a key rotation refuses no
/// agent. A key that the platform does not have takes at most one fetch in each retry time.
#[test]
fn a_token_with_a_new_key_of_its_platform_takes_one_more_fetch() {
    let bundle = Arc::new(Bundle::default());
    let site = site("hosted-rotated", &bundle);
    let enroll = |domain: &Domain, seed: u8| {
        let key = AgentKey::new(seed);
        enroll(&site, &key, &domain.svid(WORKLOAD, &key, 300)).0
    };
    let [old, new, unknown] = [(5, "jwt-1"), (6, "jwt-2"), (7, "jwt-3")].map(|(seed, kid)| Domain {
        kid,
        ..Domain::new(seed)
    });
    bundle.serve(Some(old.bundle()));
    assert_eq!(enroll(&old, 9), StatusCode::OK);
    bundle.serve(Some(new.bundle()));
    site.advance(60);
    assert_eq!(enroll(&new, 10), StatusCode::OK, "the new key");
    for seed in [11, 12] {
        assert_eq!(enroll(&unknown, seed), StatusCode::FORBIDDEN, "no key of the platform");
    }
    assert_eq!(bundle.fetches(), 2);
}

/// Contract: a missing or stale key set refuses with `503`, so the agent asks again later. A failed fetch holds the next
/// one for the retry time, and the request that finds the key set due after it fetches again.
#[test]
fn a_missing_or_stale_key_set_refuses_until_a_fetch_installs_one() {
    let (domain, bundle) = (Domain::new(5), Arc::new(Bundle::default()));
    let site = site("hosted-stale", &bundle);
    let key = AgentKey::new(9);
    let token = domain.svid(WORKLOAD, &key, 3_600);

    let (status, refused) = enroll(&site, &key, &token);
    assert_eq!(
        (status, refused.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, r#"{"recovery":"restart"}"#)
    );
    bundle.serve(Some(domain.bundle()));
    assert_eq!(enroll(&site, &key, &token).0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(bundle.fetches(), 1, "a failed fetch holds the next one");
    site.advance(60);
    assert_eq!(enroll(&site, &key, &token).0, StatusCode::OK);
    assert_eq!(bundle.fetches(), 2);

    bundle.serve(None);
    site.advance(600);
    assert_eq!(enroll(&site, &key, &token).0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(bundle.fetches(), 3);
}
