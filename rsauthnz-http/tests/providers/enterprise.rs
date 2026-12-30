//! Enterprise assertions: a client of the bearer bridge gets a token with an ID-JAG of a trusted identity provider
//! (draft-ietf-oauth-identity-assertion-authz-grant-06), and a client assertion of its configured keys.

use core::sync::atomic::Ordering;
use core::time::Duration;

use rsauthnz::auth::{self, Builder, Error};
use rsauthnz::authz::{Permit, Policy, Request, Requirements};
use rsauthnz::bridge::{
    self, CLIENT_NAMESPACE, Client, Enterprise, Format, PREAPPROVE, Resource as BridgeResource, Scope,
};
use rsauthnz::grant::{Approval, Permission};
use rsauthnz::id::{Action, AuthorityVersion, Id, Resource};
use rscrypto::auth::Ed25519SecretKey;

use super::{A, B, Browser, FORM, SIGN_UP, Site, audits, b64, configured, ready};

const CLIENT: &str = "enterprise-app";
const RESOURCE: &str = "https://app.example/mcp";
/// The seed of the Ed25519 key of the client assertions of the client.
const CLIENT_SEED: u8 = 9;

/// Each human holds `test:repo.read` on `test:repo-1`, not `test:repo.write`. With `preapprove`, each human may
/// pre-approve the client for one hour.
struct Repos {
    version: AuthorityVersion,
    preapprove: bool,
}

impl Policy for Repos {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        let read = request.action.value() == "repo.read" && request.resource.value() == "repo-1";
        let client = Id::<Resource>::new(CLIENT_NAMESPACE, CLIENT).expect("a resource");
        let preapprove = self.preapprove
            && *request.action == Id::<Action>::new("rsauthnz", PREAPPROVE).expect("an action")
            && *request.resource == client;
        (read || preapprove).then(|| Permit {
            requires: Requirements::NONE,
            expires: Duration::from_secs(1_800_003_600),
            ..request.permit(&self.version)
        })
    }
}

fn permission(action: &str) -> Permission {
    Permission {
        resource: Id::new("test", "repo-1").expect("a resource"),
        action: Id::new("test", action).expect("an action"),
        approval: Approval::NotRequired,
        budget: None,
    }
}

/// The site with the bridge and its configured client with keys. B is trusted with a pre-approval of `repo.read` and
/// `repo.write`, and A is trusted with none.
fn enterprise(preapprove: bool) -> impl FnOnce(Builder) -> Builder {
    move |builder| {
        let key = b64(&Ed25519SecretKey::from_bytes([CLIENT_SEED; 32]).public_key().to_bytes());
        let client = Client {
            id: CLIENT.into(),
            name: "An enterprise app".into(),
            redirects: Vec::new(),
            jwks: Some(format!(
                r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"c","x":"{key}"}}]}}"#
            )),
        };
        let resource = BridgeResource {
            uri: RESOURCE.into(),
            audience: auth::audience(),
            format: Format::Native,
        };
        let scope = |name: &str| Scope {
            name: name.into(),
            action: Id::new("test", name).expect("an action"),
        };
        let version = AuthorityVersion::new(auth::authority(), &[1]).expect("a version");
        builder
            .authorization(Repos { version, preapprove })
            .bridge(
                vec![client],
                vec![resource],
                vec![scope("repo.read"), scope("repo.write")],
            )
            .enterprise(Enterprise {
                issuer: B.into(),
                preapproval: Some(vec![permission("repo.read"), permission("repo.write")]),
            })
            .enterprise(Enterprise {
                issuer: A.into(),
                preapproval: None,
            })
    }
}

/// A JWT with the header `header` and the claims `claims`, which the Ed25519 key of `seed` signs.
fn jws(seed: u8, header: &str, claims: &str) -> String {
    let input = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
    let key = Ed25519SecretKey::from_bytes([seed; 32]);
    rsauthnz::jose::compact(&input, &key.sign(input.as_bytes()).to_bytes())
}

/// An ID-JAG of `issuer`, which its key `k<seed>` signs, for the subject `user`, with the `jti` `jti` and `scope`.
fn id_jag(site: &Site, issuer: &str, seed: u8, jti: &str, scope: &str) -> String {
    let now = site.seconds.load(Ordering::SeqCst);
    let header = format!(r#"{{"alg":"EdDSA","kid":"k{seed}","typ":"oauth-id-jag+jwt"}}"#);
    let claims = format!(
        r#"{{"iss":"{issuer}","sub":"user","aud":"{}","client_id":"{CLIENT}","jti":"{jti}","iat":{now},"exp":{},"resource":"{RESOURCE}","scope":"{scope}"}}"#,
        super::ORIGIN,
        now + 300
    );
    jws(seed, &header, &claims)
}

/// The token request of the JWT bearer grant with `assertion`, and a client assertion with the `jti` `jti`, or no
/// client assertion with no `jti`.
fn request(site: &Site, assertion: &str, jti: Option<&str>) -> String {
    let mut body = format!("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}");
    if let Some(jti) = jti {
        let now = site.seconds.load(Ordering::SeqCst);
        let claims = format!(
            r#"{{"iss":"{CLIENT}","sub":"{CLIENT}","aud":"{}","jti":"{jti}","iat":{now},"exp":{}}}"#,
            super::ORIGIN,
            now + 60
        );
        let client = jws(CLIENT_SEED, r#"{"alg":"EdDSA","kid":"c"}"#, &claims);
        body.push_str("&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer");
        body.push_str(&format!("&client_assertion={client}"));
    }
    body
}

/// The JSON of the token response to `body`, or the refusal of the bridge.
fn token(site: &Site, body: &str) -> Result<String, bridge::Error> {
    let answer = ready(site.routes.auth().token(body.as_bytes(), None)).map_err(|error| match error {
        Error::Bridge(error) => Ok(error),
        other => Err(other),
    });
    match answer {
        Ok(token) => Ok(String::from_utf8(token.json().expect("the JSON")).expect("UTF-8")),
        Err(refusal) => Err(refusal.expect("the token request refused in the bridge")),
    }
}

/// Signs up the human `bob` with the subject `user` of B, and gives the browser of the session. Then the clock passes
/// the replay floor of the start and the skew of an ID-JAG, as on a site that runs: an ID-JAG from before the floor
/// refuses.
fn sign_up(site: &Site, host: &std::sync::Mutex<super::Provider>) -> Browser {
    let mut browser = Browser::default();
    let address = site.post(&mut browser, "/provider/sign-up", SIGN_UP);
    let data = host.lock().expect("the provider").authorize(&address);
    site.post(&mut browser, FORM, data.as_bytes());
    assert!(browser.0.is_some(), "the sign-up opened a session");
    site.seconds.fetch_add(120, Ordering::SeqCst);
    browser
}

fn preapprovals(site: &Site) -> usize {
    let preapprove = Id::<Action>::new("rsauthnz", PREAPPROVE).expect("an action");
    audits(site).iter().filter(|action| **action == preapprove).count()
}

/// Contract: an ID-JAG of a trusted provider gets an access token with no refresh token, within the grant. The policy
/// pre-approves the first grant, which holds only what the owner holds. The next ID-JAG uses that grant, each ID-JAG
/// serves one request, and the client with keys must send its assertion.
#[test]
fn an_id_jag_of_a_trusted_provider_gets_a_token_within_its_grant_and_serves_once() {
    let (site, host, dir) = configured(enterprise(true));
    sign_up(&site, &host);
    let first = id_jag(&site, B, 3, "jag-1", "repo.read repo.write");
    let json = token(&site, &request(&site, &first, Some("client-1"))).expect("a token from the pre-approval");
    assert!(
        !json.contains("refresh_token"),
        "an ID-JAG gives no refresh token: {json}"
    );
    assert!(
        json.contains(r#""scope":"repo.read""#),
        "the owner holds no write: {json}"
    );
    assert_eq!(preapprovals(&site), 1);

    let again = token(&site, &request(&site, &first, Some("client-2")));
    assert_eq!(again, Err(bridge::Error::IdJagUsed));

    let second = id_jag(&site, B, 3, "jag-2", "repo.read");
    let json = token(&site, &request(&site, &second, Some("client-3"))).expect("a token from the live grant");
    assert!(json.contains(r#""scope":"repo.read""#));
    assert_eq!(preapprovals(&site), 1, "the live grant serves the second ID-JAG");

    let third = id_jag(&site, B, 3, "jag-3", "repo.read");
    let unauthenticated = token(&site, &request(&site, &third, None));
    assert!(matches!(unauthenticated, Err(bridge::Error::Assertion(_))));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Contract: the issuer and the subject of an ID-JAG find the account, so a trusted provider cannot act for the user of
/// another provider with the same subject. A provider that the bridge does not trust refuses.
#[test]
fn an_id_jag_finds_its_account_by_issuer_and_subject() {
    let (site, host, dir) = configured(enterprise(true));
    sign_up(&site, &host);
    let jag = id_jag(&site, B, 3, "jag-b", "repo.read");
    token(&site, &request(&site, &jag, Some("client-b"))).expect("bob has a live grant");

    let other = id_jag(&site, A, 1, "jag-a", "repo.read");
    assert_eq!(
        token(&site, &request(&site, &other, Some("client-a"))),
        Err(bridge::Error::Unlinked)
    );

    let untrusted = id_jag(&site, "https://c.example", 3, "jag-c", "repo.read");
    let refused = token(&site, &request(&site, &untrusted, Some("client-c")));
    assert_eq!(refused, Err(bridge::Error::IdJag(rsauthnz::jose::Error::Issuer)));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Contract: an ID-JAG with a new key of its issuer takes one more fetch of the key set, so a key rotation refuses no
/// client. A key that the issuer does not have refuses the grant, and it takes at most one fetch in each retry time.
#[test]
fn an_id_jag_with_a_new_key_of_its_issuer_takes_one_more_fetch() {
    let (site, host, dir) = configured(enterprise(true));
    sign_up(&site, &host);
    let answer = |seed: u8, jti: &str| {
        let jag = id_jag(&site, A, seed, jti, "repo.read");
        token(&site, &request(&site, &jag, Some(jti)))
    };
    // A verified ID-JAG of A finds no account.
    assert_eq!(answer(1, "jag-1"), Err(bridge::Error::Unlinked));
    site.seconds.fetch_add(60, Ordering::SeqCst);
    assert_eq!(answer(2, "jag-2"), Err(bridge::Error::Unlinked), "the new key");
    for jti in ["jag-3", "jag-4"] {
        let refused = Err(bridge::Error::IdJag(rsauthnz::jose::Error::Key));
        assert_eq!(answer(3, jti), refused, "no key of the issuer");
    }
    assert_eq!(host.lock().expect("the provider").keys, 2);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Contract: with no live grant and no pre-approval of the policy, the refusal names the interactive approval.
#[test]
fn with_no_grant_and_no_preapproval_the_refusal_names_the_interactive_approval() {
    let (site, host, dir) = configured(enterprise(false));
    sign_up(&site, &host);
    let jag = id_jag(&site, B, 3, "jag-1", "repo.read");
    let refused = token(&site, &request(&site, &jag, Some("client-1")));
    assert_eq!(refused, Err(bridge::Error::Denied));
    assert!(bridge::Error::Denied.to_string().contains("authorization code flow"));
    assert_eq!(preapprovals(&site), 0);
    std::fs::remove_dir_all(dir).unwrap();
}
