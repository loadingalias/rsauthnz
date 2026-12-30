//! Two OpenID providers. The first uses discovery, PAR and DPoP. The second uses static keys and form_post. A third
//! registration has the issuer of Google.

mod api;
mod enterprise;
mod federation;
mod keycloak;
mod logout;

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use http::{Request, StatusCode};
use rsauthnz::auth::{Auth, Builder, ProviderReply, ProviderRequest};
use rsauthnz::cbor::{self, Value};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody as _, FileCustody, Isolation, KeyId};
use rsauthnz::id::{Action, Id};
use rsauthnz::oidc::{Config, FetchError, Security};
use rsauthnz::store::{Kind, Store as _};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Cause, Recovery};
use rsauthnz::trust::Freshness;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_conformance::suite::Fault;
use rsauthnz_http::{Problem, ProblemKind, Routes};
use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;

use super::provider::{B, b64, config, field, id_token, set, signed};
use super::{Browser, ORIGIN, Passkey, Site, ready};

const A: &str = "https://a.example";
const GOOGLE: &str = "https://accounts.google.com";
const QUERY: &str = "/provider/callback/a";
const FORM: &str = "/provider/callback/b";
const SIGN_UP: &[u8] = br#"{"issuer":"https://b.example","name":"bob"}"#;
const SIGN_IN: &[u8] = br#"{"issuer":"https://b.example"}"#;
const PAIR: &[u8] = br#"{"issuer":"https://b.example","subject":"user"}"#;
const DISCOVERY: &str = r#"{
 "issuer":"https://a.example","authorization_endpoint":"https://a.example/auth",
 "token_endpoint":"https://a.example/token","jwks_uri":"https://a.example/keys",
 "backchannel_logout_supported":true,
 "pushed_authorization_request_endpoint":"https://a.example/par",
 "id_token_signing_alg_values_supported":["EdDSA"],"authorization_response_iss_parameter_supported":true,
 "token_endpoint_auth_methods_supported":["private_key_jwt"],
 "token_endpoint_auth_signing_alg_values_supported":["EdDSA"],
 "dpop_signing_alg_values_supported":["ES256"],"response_modes_supported":["query"]
}"#;

fn token(issuer: &str, seed: u8, nonce: &str, now: u64) -> String {
    id_token(issuer, seed, nonce, now, None)
}

/// The claims of the compact token `token`.
fn claims(token: &str) -> String {
    let part = token.split('.').nth(1).expect("claims").as_bytes();
    let mut bytes = vec![0; Url.decoded_len(part).expect("claims length")];
    Url.decode(part, &mut bytes).expect("claims");
    String::from_utf8(bytes).expect("JSON")
}

#[derive(Default)]
struct Provider {
    state: String,
    nonce: String,
    sid: Option<String>,
    tokens: usize,
    keys: usize,
    refreshes: usize,
    user_info: Option<&'static str>,
    /// The scopes that the next token reply names.
    scope: Option<&'static str>,
    delay_next_reply: bool,
    /// Each fetch of a document fails.
    down: bool,
}

impl Provider {
    fn authorize(&mut self, parameters: &str) -> String {
        self.state = field(parameters, "state");
        self.nonce = field(parameters, "nonce");
        format!("state={}&code=one&iss=https%3A%2F%2Fb.example", self.state)
    }

    fn send(&mut self, request: ProviderRequest<'_>, now: u64) -> Result<ProviderReply, FetchError> {
        let body = match request {
            ProviderRequest::Get(_) if self.down => return Err(FetchError::Transport),
            ProviderRequest::Get("https://a.example/.well-known/openid-configuration") => DISCOVERY.to_owned(),
            ProviderRequest::Get("https://a.example/keys") => {
                self.keys += 1;
                set(if self.keys == 1 { 1 } else { 2 })
            }
            ProviderRequest::Post(request) if request.url() == "https://a.example/par" => {
                let input = core::str::from_utf8(request.body()).expect("form");
                assert!(input.contains("client_assertion=") && input.contains("dpop_jkt="));
                self.authorize(input);
                let body = br#"{"request_uri":"urn:example:push","expires_in":60}"#;
                return Ok(ProviderReply::new(201, body.to_vec(), None));
            }
            ProviderRequest::Post(request) => {
                if request.body().starts_with(b"grant_type=refresh_token&") {
                    assert!(!format!("{request:?}").contains(api::REFRESH));
                    let body = core::str::from_utf8(request.body()).expect("a refresh form");
                    if request.url() == "https://a.example/token" {
                        assert!(body.contains("client_assertion="));
                        // RFC 9449 section 8: the refusal of a proof with no nonce runs no grant.
                        if !claims(request.dpop().expect("proof")).contains(r#""nonce":"refresh""#) {
                            let body = br#"{"error":"use_dpop_nonce"}"#;
                            return Ok(ProviderReply::new(400, body.to_vec(), Some("refresh".into())));
                        }
                    }
                    // RFC 6749 appendix A.17: a refresh token can hold a space.
                    let current = if self.refreshes == 0 {
                        api::REFRESH
                    } else {
                        "re+placement"
                    };
                    if !body.contains(&format!("refresh_token={current}")) {
                        let body = br#"{"error":"invalid_grant"}"#;
                        return Ok(ProviderReply::new(400, body.to_vec(), None));
                    }
                    self.refreshes += 1;
                    if self.refreshes == 2 {
                        return Err(FetchError::Transport);
                    }
                    let body = br#"{"token_type":"DPoP","access_token":"rotated","refresh_token":"re placement","expires_in":60}"#;
                    return Ok(ProviderReply::new(200, body.to_vec(), None));
                }
                self.tokens += 1;
                let (issuer, seed, kind) = if request.url() == "https://a.example/token" {
                    let proof = request.dpop().expect("proof");
                    if self.tokens == 1 {
                        let body = br#"{"error":"use_dpop_nonce"}"#;
                        return Ok(ProviderReply::new(400, body.to_vec(), Some("challenge".into())));
                    }
                    if self.tokens == 2 {
                        assert!(claims(proof).contains(r#""nonce":"challenge""#));
                    }
                    (A, 2, "DPoP")
                } else {
                    assert_eq!(request.url(), "https://b.example/token");
                    assert!(request.dpop().is_none() && request.authorization().is_some());
                    (B, 3, "Bearer")
                };
                let token = id_token(issuer, seed, &self.nonce, now, self.sid.as_deref());
                let scope = self.scope.take();
                let scope = scope.map_or_else(String::new, |scope| format!(r#","scope":"{scope}""#));
                use core::fmt::Write as _;
                let mut response = String::with_capacity(2048);
                write!(response, r#"{{"token_type":"{kind}","access_token":"{}","refresh_token":"{}","expires_in":60,"id_token":"{token}"{scope}}}"#, api::ACCESS, api::REFRESH).expect("write the token response");
                response
            }
            ProviderRequest::UserInfo(request) => {
                assert_eq!(request.url(), "https://b.example/userinfo");
                assert!(request.authorization() == format!("Bearer {}", api::ACCESS).as_bytes());
                self.user_info
                    .take()
                    .expect("one GET after a verified ID token")
                    .to_owned()
            }
            ProviderRequest::Get(_) | ProviderRequest::Api(..) => return Err(FetchError::Transport),
        };
        Ok(ProviderReply::new(200, body.into_bytes(), None))
    }
}

fn builder(
    dir: &std::path::Path,
    seconds: &Arc<AtomicU64>,
    provider: &Arc<Mutex<Provider>>,
    seed: u8,
) -> rsauthnz::auth::Builder {
    let keys = FileCustody::open(dir, Isolation::User).expect("custody");
    let mut random = ChaCha20Rng::from_seed([seed; 32]);
    let client = ready(keys.key(KeyId::from_bytes([1; 16]), Algorithm::Ed25519, &mut random)).expect("client");
    let dpop = ready(keys.key(KeyId::from_bytes([2; 16]), Algorithm::Es256, &mut random)).expect("dpop");
    let work = Config::discovery(
        A,
        "app",
        "https://app.example/provider/callback/a",
        Security::fapi2(&client, &dpop),
        &[Algorithm::Ed25519],
        Freshness::within(Duration::from_secs(301), Duration::from_secs(1)),
    );
    let set = set(3);
    let google = Config {
        issuer: GOOGLE,
        redirect_uri: "https://app.example/provider/callback/google",
        ..config(&set)
    };
    let host = Arc::clone(provider);
    let time = Arc::clone(seconds);
    Auth::builder(ORIGIN, "Example")
        .random(random)
        .identity_providers(&[work, config(&set), google], keys, move |request| {
            let mut host = host.lock().expect("provider");
            let result = host.send(request, time.load(Ordering::SeqCst));
            let mut delay = core::mem::take(&mut host.delay_next_reply);
            Box::pin(async move {
                core::future::poll_fn(|cx| {
                    if core::mem::take(&mut delay) {
                        cx.waker().wake_by_ref();
                        core::task::Poll::Pending
                    } else {
                        core::task::Poll::Ready(())
                    }
                })
                .await;
                result
            })
        })
        .expect("providers")
        .issuer(FileCustody::open(dir, Isolation::User).expect("issuer custody"))
}

fn site() -> (Site, Arc<Mutex<Provider>>, std::path::PathBuf) {
    configured(core::convert::identity)
}

fn configured(configure: impl FnOnce(Builder) -> Builder) -> (Site, Arc<Mutex<Provider>>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("provider-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    let custody = FileCustody::open(&dir, Isolation::User).expect("custody");
    let seconds = Arc::new(AtomicU64::new(1_800_000_000));
    let clock = clock(&seconds);
    let store = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
    let provider = Arc::new(Mutex::new(Provider::default()));
    let builder = configure(builder(&dir, &seconds, &provider, 8));
    let routes = Routes::new(ready(builder.build(store, &custody, clock)).expect("site")).expect("routes");
    seconds.fetch_add(10, Ordering::SeqCst);
    (Site { routes, seconds }, provider, dir)
}

fn clock(seconds: &Arc<AtomicU64>) -> impl Fn() -> Reading + Clone + use<> {
    let now = Arc::clone(seconds);
    move || {
        Reading::new(
            Duration::from_secs(now.load(Ordering::SeqCst)),
            Some(Duration::from_secs(1)),
            ReadingSource::Caller,
        )
    }
}

fn audits(site: &Site) -> Vec<Id<Action>> {
    let key = Kind::Audit.key(&[]).expect("prefix");
    let page = ready(
        site.routes
            .auth()
            .store()
            .range(&key, None, NonZeroUsize::new(128).expect("page")),
    )
    .expect("audit");
    assert!(page.len() < 128);
    page.iter()
        .map(|(_, record)| {
            let fields = match cbor::decode(&record.data, site.routes.auth().limits()).expect("audit record") {
                Value::Array(fields) => Some(fields),
                _ => None,
            }
            .expect("audit array");
            Id::from_cbor(&fields[3]).expect("audit action")
        })
        .collect()
}

/// The browser receives the query or form without site cookies, then submits the page's bytes from the site.
fn page(site: &Site, path: &str, data: &str) {
    let request = if path == FORM {
        Request::post(path)
            .header("origin", B)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(data.to_owned())
    } else {
        Request::get(format!("{path}?{data}")).body(String::new())
    }
    .expect("request");
    let response = ready(site.routes.serve(request));
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("set-cookie").is_none());
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = core::str::from_utf8(response.body()).expect("page");
    assert!(body.contains(&format!(r#"content="{}""#, b64(data.as_bytes()))));
    assert!(body.contains("/rsauthnz-provider.js"));
}

#[test]
fn user_info_requires_a_verified_id_token_and_the_same_subject_before_sign_up() {
    let (site, host, dir) = configured(|builder| {
        builder
            .provider_user_info(B, "https://b.example/userinfo", &["profile"])
            .unwrap()
    });
    let mut browser = Browser::default();
    for reply in [
        None,
        Some(r#"{"id":7}"#),
        Some(r#"{"sub":"other"}"#),
        Some(r#"{"sub":"user","sub":"user"}"#),
    ] {
        let address = site.post(&mut browser, "/provider/sign-up", SIGN_UP);
        assert_eq!(field(&address, "scope"), "openid+profile");
        let data = {
            let mut provider = host.lock().unwrap();
            let data = provider.authorize(&address);
            provider.user_info = reply;
            if reply.is_none() {
                provider.nonce = "wrong".into();
            }
            data
        };
        let before = audits(&site);
        assert!(
            !site
                .send(&mut browser, "POST", FORM, data.as_bytes())
                .status()
                .is_success()
        );
        assert!(browser.0.is_none() && host.lock().unwrap().user_info.is_none());
        assert_eq!(audits(&site), before);
    }
    let address = site.post(&mut browser, "/provider/sign-up", SIGN_UP);
    let data = host.lock().unwrap().authorize(&address);
    host.lock().unwrap().user_info = Some(r#"{"sub":"us\u0065r","id":7}"#);
    site.post(&mut browser, FORM, data.as_bytes());
    assert!(browser.0.is_some() && host.lock().unwrap().user_info.is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn provider_callback_needs_the_starting_browser_and_signs_in_once_after_a_lost_reply() {
    let (site, host, dir) = site();
    let (mut owner, mut visitor) = (Browser::default(), Browser::default());
    site.post(&mut visitor, "/provider/sign-in", SIGN_IN);
    let address = site.post(&mut owner, "/provider/sign-up", SIGN_UP);
    let data = host.lock().unwrap().authorize(&address);
    let before = audits(&site);
    page(&site, FORM, &data);
    for (media, origin) in [
        ("application/x-www-form-urlencoded", A),
        ("application/octet-stream", B),
    ] {
        let request = Request::post(FORM)
            .header("origin", origin)
            .header("sec-fetch-site", "cross-site")
            .header("content-type", media)
            .header("cookie", format!("__Host-provider={}", owner.3.as_ref().unwrap()))
            .body(data.as_bytes())
            .unwrap();
        assert_eq!(ready(site.routes.serve(request)).status(), StatusCode::FORBIDDEN);
    }
    let mixed = data.replace("b.example", "a.example");
    let wrong = data.replace("state=", "state=wrong");
    for bad in [mixed, wrong] {
        let response = site.send(&mut owner, "POST", FORM, bad.as_bytes());
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.body(), br#"{"recovery":"restart"}"#);
    }
    let other = site.send(&mut visitor, "POST", FORM, data.as_bytes());
    assert_eq!(
        other.status(),
        StatusCode::CONFLICT,
        "another browser cannot accept the owner's valid state"
    );
    assert!(visitor.0.is_none());
    assert_eq!(host.lock().unwrap().tokens, 0);
    assert_eq!(audits(&site), before);
    site.post(&mut owner, FORM, data.as_bytes());
    assert!(owner.0.is_some() && owner.3.is_none());
    assert_eq!(host.lock().unwrap().tokens, 1);
    assert_eq!(
        site.send(&mut owner, "POST", "/provider/unlink", PAIR).status(),
        StatusCode::FORBIDDEN
    );
    site.post(&mut owner, "/sign-out", b"{}");
    let address = site.post(&mut owner, "/provider/sign-in", SIGN_IN);
    let data = host.lock().unwrap().authorize(&address);
    let mut original = Browser(owner.0.clone(), owner.1.clone(), owner.2, owner.3.clone());
    site.routes.auth().store().inject_application(Fault::LostResponse);
    site.post(&mut owner, FORM, data.as_bytes());
    let actions = audits(&site);
    // A transport can deliver the same POST again when it loses the HTTP response.
    assert_eq!(
        site.send(&mut original, "POST", FORM, data.as_bytes()).status(),
        StatusCode::CONFLICT
    );
    assert!(original.0.is_none());
    assert_eq!(host.lock().unwrap().tokens, 2);
    assert_eq!(audits(&site), actions);
    assert_eq!(
        actions.iter().filter(|action| action.value() == "oidc.sign-in").count(),
        1,
        "{actions:?}"
    );
    let session = site.send(&mut owner, "GET", "/session", b"");
    assert!(
        core::str::from_utf8(session.body())
            .unwrap()
            .contains(r#""name":"bob""#)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Contract: a person who signs in at a provider before they have an account learns that no account has the identity. With
/// only the recovery `restart`, a page can only ask them to try the same sign-in again.
#[test]
fn a_sign_in_with_the_identity_of_no_account_says_so() {
    let (site, host, dir) = site();
    let mut browser = Browser::default();
    let address = site.post(&mut browser, "/provider/sign-in", SIGN_IN);
    let data = host.lock().unwrap().authorize(&address);
    let refused = site.send(&mut browser, "POST", FORM, data.as_bytes());
    let kind = Problem::of(&refused).map(|problem| problem.kind());
    assert_eq!(kind, Some(ProblemKind::Caused(Recovery::Restart, Cause::NoAccount)));
    assert!(browser.0.is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Contract: while the metadata host of a provider is down, a sign-in starts with the installed documents until their
/// end. Then it refuses, and it works again after the outage.
#[test]
fn an_outage_of_the_metadata_host_refuses_no_sign_in_while_the_documents_serve() {
    let (site, host, dir) = site();
    let mut browser = Browser::default();
    let mut start = |seconds: u64| {
        site.seconds.fetch_add(seconds, Ordering::SeqCst);
        let body = br#"{"issuer":"https://a.example"}"#;
        site.send(&mut browser, "POST", "/provider/sign-in", body).status()
    };
    assert_eq!(start(0), StatusCode::OK);
    host.lock().unwrap().down = true;
    // A refresh is due at 150 seconds, and the documents end at 300.
    assert_eq!([start(200), start(1)], [StatusCode::OK; 2]);
    let refused = [StatusCode::CONFLICT, StatusCode::SERVICE_UNAVAILABLE];
    assert_eq!(
        [start(100), start(1)],
        refused,
        "a failed fetch, and the wait for the next one"
    );
    host.lock().unwrap().down = false;
    assert_eq!(start(10), StatusCode::OK);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn fedcm_sign_in_binds_the_token_to_one_browser_transaction() {
    const OPTIONS: &str = "/provider/fedcm/options";
    const FINISH: &str = "/provider/fedcm/finish";
    let (site, host, dir) = configured(|builder| builder.fedcm(B, "https://b.example/fedcm.json").expect("FedCM"));
    let (mut browser, mut other) = (Browser::default(), Browser::default());
    let address = site.post(&mut browser, "/provider/sign-up", SIGN_UP);
    let data = host.lock().unwrap().authorize(&address);
    site.post(&mut browser, FORM, data.as_bytes());
    site.post(&mut browser, "/sign-out", b"{}");

    // A protected issuer still requires a pushed authorization request.
    let fallback = site.post(&mut other, OPTIONS, br#"{"issuer":"https://a.example"}"#);
    assert!(fallback.contains("request_uri=urn%3Aexample%3Apush"));

    let now = site.seconds.load(Ordering::SeqCst);
    let redirect = site.post(&mut browser, "/provider/sign-in", SIGN_IN);
    let from_code = token(B, 3, &field(&redirect, "nonce"), now);
    assert_eq!(
        site.send(&mut browser, "POST", FINISH, from_code.as_bytes()).status(),
        StatusCode::CONFLICT
    );

    let options = site.post(&mut browser, OPTIONS, SIGN_IN);
    assert!(options.contains(r#""configURL":"https://b.example/fedcm.json""#));
    assert!(options.contains(r#""clientId":"app""#) && options.contains(r#""max_age":300"#));
    let nonce = options.split_once(r#""nonce":""#).unwrap().1.split('"').next().unwrap();
    let signed = token(B, 3, nonce, now);
    site.post(&mut other, OPTIONS, SIGN_IN);
    let before = audits(&site);
    assert_eq!(
        site.send(&mut other, "POST", FINISH, signed.as_bytes()).status(),
        StatusCode::CONFLICT,
        "FedCM refuses a token from another transaction"
    );
    assert!(other.0.is_none());
    assert_eq!(audits(&site), before);

    other.3.clone_from(&browser.3);
    site.post(&mut browser, FINISH, signed.as_bytes());
    assert!(browser.0.is_some() && browser.3.is_none());
    assert_eq!(
        site.send(&mut other, "POST", FINISH, signed.as_bytes()).status(),
        StatusCode::CONFLICT
    );
    assert_eq!(host.lock().unwrap().tokens, 1, "only sign-up exchanges a code");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn provider_link_requires_fresh_verification_and_handles_a_nonce_and_a_rotated_key() {
    let (site, host, dir) = site();
    let mut browser = Browser::default();
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let handle = site.register(&mut browser, &passkey);
    site.sign_in(&mut browser, &passkey, handle);
    let issuer = br#"{"issuer":"https://a.example"}"#;
    let address = site.post(&mut browser, "/provider/link", issuer);
    assert!(address.contains("request_uri=urn%3Aexample%3Apush") && !address.contains("state="));
    let data = format!(
        "state={}&code=one&iss=https%3A%2F%2Fa.example",
        host.lock().unwrap().state
    );
    page(&site, QUERY, &data);
    site.seconds.fetch_add(10, Ordering::SeqCst);
    let original = browser.0.clone();
    site.post(&mut browser, QUERY, data.as_bytes());
    assert_eq!(browser.0, original);
    {
        let calls = host.lock().unwrap();
        assert_eq!((calls.tokens, calls.keys), (2, 2));
    }
    let links = site.send(&mut browser, "GET", "/provider/links", b"");
    let item = r#""links":[{"issuer":"https://a.example","subject":"user"}]"#;
    assert_eq!(links.body(), format!("{{{item}}}").as_bytes());
    let export = site.post(&mut browser, "/account/export", b"{}");
    assert!(export.contains(item), "{export}");
    let link = br#"{"issuer":"https://a.example","subject":"user"}"#;
    site.seconds.fetch_add(301, Ordering::SeqCst);
    assert_eq!(
        site.send(&mut browser, "POST", "/provider/link", issuer).status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        site.send(&mut browser, "POST", "/provider/unlink", link).status(),
        StatusCode::FORBIDDEN
    );
    site.sign_in(&mut browser, &passkey, handle);
    site.post(&mut browser, "/provider/unlink", link);
    assert_eq!(
        site.send(&mut browser, "GET", "/provider/links", b"").body(),
        br#"{"links":[]}"#
    );
    std::fs::remove_dir_all(dir).unwrap();
}
