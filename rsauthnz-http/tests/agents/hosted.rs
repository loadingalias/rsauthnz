//! The workload route of hosted agents: a hosted agent enrolls through the route set with a token of a platform of the
//! site, and the review of its request gives its verified workload.

use std::sync::Mutex;

use rsauthnz::agent::{Binding, Platform};
use rsauthnz::jose;
use rsauthnz::trust::{Freshness, KeySet};
use rscrypto::Sha256;
use rscrypto::auth::EcdsaP256SecretKey;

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

/// A SPIFFE trust domain: the ES256 key of its JWT bundle.
struct Domain(EcdsaP256SecretKey);

impl Domain {
    fn new(seed: u8) -> Self {
        Self(EcdsaP256SecretKey::from_bytes([seed; 32]).expect("a scalar"))
    }

    /// The JWT bundle of the trust domain, as its bundle endpoint serves it.
    fn bundle(&self) -> String {
        let point = self.0.public_key().to_sec1_bytes();
        let (x, y) = (base64url(&point[1..33]), base64url(&point[33..]));
        format!(
            r#"{{"keys":[{{"use":"jwt-svid","kty":"EC","crv":"P-256","kid":"jwt-1","x":"{x}","y":"{y}"}}],"spiffe_sequence":1}}"#
        )
    }

    /// The JWT-SVID of `sub` for the agent key `key`, which ends `ends` seconds past [`START`].
    fn svid(&self, sub: &str, key: &AgentKey, ends: u64) -> String {
        let aud = Binding::Key.audience(AUDIENCE, &key.public);
        let claims = format!(r#"{{"sub":"{sub}","aud":["{aud}"],"exp":{}}}"#, START + ends);
        let input = jose::signing_input(Algorithm::Es256, Some("jwt-1"), Some("JWT"), claims.as_bytes())
            .expect("a signing input");
        let signature = self.0.try_sign(input.as_bytes()).expect("a signature");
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
    let workload = format!(r#""workload":{{"issuer":"{DOMAIN}","subject":"{WORKLOAD}"}}"#);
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
    let fingerprint = base64url(&Sha256::digest(&key.public));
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
