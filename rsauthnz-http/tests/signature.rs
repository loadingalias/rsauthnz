//! The `http` mapping of the HTTP message signatures of an agent: a request that the agent signs verifies at the server
//! over HTTP/1.1 and HTTP/2, also after a proxy changes its authority.

#[path = "../../tests/support/credential.rs"]
mod fixture;

use core::time::Duration;

use fixture::{issued, keypair, trusted};
use http::{Request, Version};
use rsauthnz::credential::{self, Claims, Serial, Subject};
use rsauthnz::httpsig::{Error, LIFETIME_DEFAULT, Profile};
use rsauthnz::id::Id;
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::store::driver::Stamp;
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_http::{BodyDigest, add_signature, signature_draft, verify_signature};

/// The agent signs a change with an absolute target, and the server receives it with an origin-form target and `Host`
/// over HTTP/1.1, and with the authority of its target over HTTP/2. Each verifies. A proxy that sends the name of the
/// upstream as `Host`, as nginx does by default, or another authority, or no `Host`, changes no covered part, so the
/// request verifies too. Another query refuses. The server can check an upload before it reads the body: the digest that
/// the request states verifies in place of the bytes, and a digest that the agent did not sign refuses.
#[test]
fn a_signed_request_verifies_over_each_http_version_and_after_a_proxy_changes_its_authority() {
    let now = Reading::new(
        Duration::from_secs(1_800_000_000),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    );
    let claims = Claims::new(
        Id::new("acme", "authority").unwrap(),
        Id::new("acme", "api").unwrap(),
        Subject::Workload(Id::new("acme", "runner-7").unwrap()),
        Id::new("acme", "workload").unwrap(),
        Serial(Stamp { clock: 1, identity: 1 }),
        Duration::from_secs(1_800_000_900),
    );
    let (holder, agent) = keypair(2);
    let credential = issued(&claims, &holder, now);

    let body = br#"{"label":"ready"}"#.to_vec();
    let mut sent = Request::post("https://API.example/repos/repo-x/labels?ref=main")
        .header("content-type", "application/json")
        .body(body.clone())
        .unwrap();
    let draft = signature_draft(&trusted(&holder), &credential, &sent, &[9; 16], LIFETIME_DEFAULT, now).unwrap();
    let signature = agent.sign_deterministic(draft.to_be_signed(), &[]).unwrap();
    let signed = draft
        .finish(signature.as_bytes(), &mut SignatureBudget::new(&Limits::default()))
        .unwrap();
    add_signature(sent.headers_mut(), &signed);
    // An HTTP/2 encoder never indexes a sensitive field: each value changes, and the credential is longer than the
    // default table.
    assert!(sent.headers().iter().filter(|(_, value)| value.is_sensitive()).count() == 4);

    let credentials = credential::Profile::new(
        trusted(&keypair(1).0),
        claims.issuer.clone(),
        claims.audience.clone(),
        claims.purpose,
        Limits::default(),
    )
    .unwrap();
    let profile = Profile::new(credentials);
    let received = |uri: &str, version: Version, hosts: &[&str]| {
        let mut request = Request::post(uri).version(version);
        for host in hosts {
            request = request.header("host", *host);
        }
        let mut request = request.body(body.clone()).unwrap();
        for (name, value) in sent.headers() {
            request.headers_mut().append(name, value.clone());
        }
        request
    };
    let http1 = received("/repos/repo-x/labels?ref=main", Version::HTTP_11, &["api.example"]);
    let _checked = verify_signature(&profile, &http1, now).expect("a check");
    let http2 = received("https://api.example/repos/repo-x/labels?ref=main", Version::HTTP_2, &[]);
    let _checked = verify_signature(&profile, &http2, now).expect("a check");

    let proxied = [
        received("/repos/repo-x/labels?ref=main", Version::HTTP_11, &["backend:8080"]),
        received(
            "http://10.0.0.7:8080/repos/repo-x/labels?ref=main",
            Version::HTTP_2,
            &[],
        ),
        received("/repos/repo-x/labels?ref=main", Version::HTTP_11, &[]),
    ];
    for request in &proxied {
        let _checked = verify_signature(&profile, request, now).expect("a check");
    }
    let digest = BodyDigest::stated(http1.headers()).expect("a digest");
    assert_eq!(digest.0, rscrypto::Sha256::digest(&body));
    let _checked = verify_signature(&profile, &http1.map(|_| digest), now).expect("a check");
    let mut altered = http2.map(|_| BodyDigest([0; 32]));
    assert_eq!(verify_signature(&profile, &altered, now).err(), Some(Error::Digest));
    let stated = format!("sha-256=:{}=:", "A".repeat(43));
    altered.headers_mut().insert("content-digest", stated.parse().unwrap());
    assert_eq!(verify_signature(&profile, &altered, now).err(), Some(Error::Signature));
    let other_path = received("/repos/repo-x/labels?ref=dev", Version::HTTP_11, &["api.example"]);
    assert_eq!(
        verify_signature(&profile, &other_path, now).err(),
        Some(Error::Signature)
    );
}
