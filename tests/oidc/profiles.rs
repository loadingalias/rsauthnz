//! Provider profiles exercise the actual code exchange and evidence checks.

#[path = "../support/jwk.rs"]
mod jwk;
#[path = "../residue/scan.rs"]
mod scan;

use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rsauthnz::account::{FRESH_MAX, Fresh, Name};
use rsauthnz::auth::{Auth, ProviderAction, ProviderReply, ProviderRequest};
use rsauthnz::client::Client;
use rsauthnz::oidc::{Assertion, SignIn, USER_INFO_BYTES_MAX};
use rscrypto::{RsaPkcs1v15Profile, RsaPrivateKey, RsaPrivateKeyParts, RsaPublicKeyPolicy};

use super::{
    Algorithm, Callback, ChaCha20Rng, Config, Error, Exchange, FRESHNESS, FetchError, Fetched, Issuer, Limits, Memory,
    REDIRECT_A, Refresh, START, Schedule, World, at, client_key, custody, discovery, field, jose, ready, response,
};

const TENANT: &str = "01234567-1234-4321-8765-0123456789ab";
const ENTRA: &str = "https://login.microsoftonline.com/01234567-1234-4321-8765-0123456789ab/v2.0";
const OTHER: &str = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0";
const TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const GOOGLE: &str = "https://accounts.google.com";
const APPLE: &str = "https://appleid.apple.com";
const GITHUB: &str = "https://github.com";
const TOKEN: &[u8] = br#"{"token_type":"bearer","access_token":"opaque-provider-credential"}"#;

fn signer() -> RsaPrivateKey {
    let part = |name| jwk::member(jwk::RS256_PRIVATE, name);
    let parts = RsaPrivateKeyParts {
        modulus: &part("n"),
        public_exponent: 65537,
        private_exponent: &part("d"),
        prime_p: &part("p"),
        prime_q: &part("q"),
        exponent_p: &part("dp"),
        exponent_q: &part("dq"),
        coefficient: &part("qi"),
    };
    RsaPrivateKey::from_components_with_policy(parts, &RsaPublicKeyPolicy::MODULUS_2048_TO_8192).unwrap()
}

fn fetched(body: &[u8]) -> Fetched<'_> {
    Fetched {
        status: 200,
        body,
        presented: None,
    }
}

fn install(world: &mut World, issuer: &str, url: &str, body: &str) -> Result<(), Error> {
    let Refresh::Fetch(fetch) = world.rp.refresh(issuer, at(0))? else {
        panic!("a document is due")
    };
    assert_eq!(fetch.url(), url);
    world.give(fetch, Ok(body), 0)
}

fn oidc(config: &Config<'_>, issuer: &str) -> World {
    let mut world = World::with(vec![Issuer::new(config, Limits::default()).unwrap()]);
    let (base, expected) = if issuer == ENTRA {
        ("https://login.microsoftonline.com/common/v2.0", TEMPLATE)
    } else {
        (issuer, issuer)
    };
    let doc = discovery(expected, r#""RS256""#);
    install(
        &mut world,
        issuer,
        &format!("{base}/.well-known/openid-configuration"),
        &doc,
    )
    .unwrap();
    let key =
        |kid: &str, scope: &str| jwk::RS256_KEY.replacen('{', &format!(r#"{{"kid":"{kid}","issuer":"{scope}","#), 1);
    let keys = [
        key("shared", TEMPLATE),
        key("tenant", ENTRA),
        key("other", OTHER),
        jwk::RS256_KEY.to_owned(),
    ];
    install(
        &mut world,
        issuer,
        super::JWKS_A,
        &format!(r#"{{"keys":[{}]}}"#, keys.join(",")),
    )
    .unwrap();
    world
}

#[test]
fn signed_web_profiles_check_the_callback_nonce_audience_and_tenant_before_sign_in() {
    let rsa = signer();
    let key = client_key(b"apple-client-key", Algorithm::Es256);
    let google = Config::google("client", REDIRECT_A, "private", FRESHNESS);
    let apple = Config::apple("client", REDIRECT_A, "ABC123TEAM", "ABCD123456", &key, FRESHNESS);
    let entra = Config::entra(ENTRA, "client", REDIRECT_A, "private", FRESHNESS);
    let custom = Config::discovery(
        "https://new.example",
        "client",
        REDIRECT_A,
        google.security,
        &[Algorithm::Rs256],
        FRESHNESS,
    );
    for (config, issuer) in [
        // Each World removes the test custody on drop. Use the registered key first.
        (apple, APPLE),
        (google, GOOGLE),
        (entra, ENTRA),
        (custom, "https://new.example"),
    ] {
        let mut world = oidc(&config, issuer);
        let login = world.start(issuer, None, 10);
        assert_eq!(login.param("code_challenge_method"), "S256");
        let form = format!("code=ok&state={}&iss={issuer}", login.param("state"));
        let query = Callback::Query(&form);
        let post = Callback::Form(form.as_bytes());
        let (right, wrong) = if issuer == APPLE {
            assert_eq!(login.param("response_mode"), "form_post");
            (post, query)
        } else {
            (query, post)
        };
        assert_eq!(
            world.callback(REDIRECT_A, wrong, &login.binding, 20).unwrap_err(),
            Error::ResponseMode
        );
        let mut exchange = world.callback(REDIRECT_A, right, &login.binding, 20).unwrap();
        let request = world.request(&mut exchange, 20);
        let body = core::str::from_utf8(request.body()).unwrap();
        let secret = field(body, "client_secret").unwrap();
        assert!(!format!("{request:?}").contains(&secret));
        if issuer == APPLE {
            assert!(field(body, "client_assertion").is_none());
            let registered = jose::key_set(&[&key]).unwrap();
            let thumbprint = registered
                .split_once(r#""kid":""#)
                .unwrap()
                .1
                .split_once('"')
                .unwrap()
                .0;
            let registered = registered.replace(thumbprint, "ABCD123456");
            let check = jose::Profile::new(
                Algorithm::Es256,
                jose::Kind::Jwt,
                "ABC123TEAM",
                APPLE,
                Limits::default(),
            )
            .unwrap()
            .with_key_set(registered.as_bytes())
            .unwrap();
            let jwt = check.verify_jwt(&secret, at(21)).unwrap();
            assert_eq!(jwt.jws().kid(), Some("ABCD123456"));
            assert_eq!(jwt.claims().sub.as_deref(), Some("client"));
            assert_eq!(jwt.claims().iat, Some(START + 20));
            assert_eq!(jwt.claims().exp, Some(START + 80));
        } else {
            assert_eq!(secret, "private");
        }
        let nonce = login.param("nonce");
        let mut check = |kid, iss: &str, tid: &str, nonce: &str, aud: &str| {
            let claims = format!(
                r#"{{"iss":"{iss}","sub":"123","aud":"{aud}","nonce":"{nonce}","iat":1800000020,"exp":1800000100{tid}}}"#
            );
            let input = jose::signing_input(Algorithm::Rs256, Some(kid), None, claims.as_bytes()).unwrap();
            let mut signature = vec![0; rsa.signature_len()];
            rsa.sign_pkcs1v15(RsaPkcs1v15Profile::Sha256, input.as_bytes(), &mut signature)
                .unwrap();
            let body = response(&jose::compact(&input, &signature));
            exchange.finish(&world.rp, Ok(fetched(body.as_bytes())), at(22))
        };
        let tid = format!(r#","tid":"{TENANT}""#);
        assert_eq!(
            check("shared", issuer, &tid, "other", "client").unwrap_err(),
            Error::Nonce
        );
        assert_eq!(
            check("shared", issuer, &tid, &nonce, "other").unwrap_err(),
            Error::IdToken(jose::Error::Audience)
        );
        if issuer == ENTRA {
            let other = r#","tid":"11111111-1111-1111-1111-111111111111""#;
            assert_eq!(
                check("other", ENTRA, &tid, &nonce, "client").unwrap_err(),
                Error::UnknownKey
            );
            assert_eq!(
                check("shared", OTHER, other, &nonce, "client").unwrap_err(),
                Error::IdToken(jose::Error::Issuer)
            );
            for bad in ["", other] {
                assert_eq!(
                    check("shared", ENTRA, bad, &nonce, "client").unwrap_err(),
                    Error::Claims
                );
            }
            check("tenant", ENTRA, &tid, &nonce, "client").unwrap();
        }
        let sign_in = check("shared", issuer, &tid, &nonce, "client").unwrap();
        assert_eq!(sign_in.evidence().assertion, Assertion::IdToken);
        assert_eq!(&*sign_in.evidence().issuer, issuer);
    }
}

fn scan_for(bytes: &[u8]) {
    scan::os::open();
    scan::KEY.set(bytes.to_vec()).unwrap();
    assert_eq!(scan::freed_with_key(|| drop(core::hint::black_box(bytes.to_vec()))), 1);
}

#[test]
fn basic_authentication_clears_both_the_client_secret_and_the_encoded_header() {
    let secret = "basic-application-credential";
    let encoded = b"Y2xpZW50OmJhc2ljLWFwcGxpY2F0aW9uLWNyZWRlbnRpYWw=";
    let mut config = Config::github("client", REDIRECT_A, secret);
    config.security.client_auth = super::ClientAuth::Basic(secret);
    let mut world = World::with(vec![Issuer::new(&config, Limits::default()).unwrap()]);
    scan_for(&[secret.as_bytes(), encoded].concat());
    let leaked = scan::freed_with_key(|| drop(github_exchange(&mut world)));
    assert_eq!(leaked, 0);
}

#[test]
fn a_signed_client_secret_leaves_no_signature_in_freed_memory() {
    // A growing decoder can free a copy of the signature before the scan. A compact JWT needs no form escapes.
    fn signature(request: &super::Request) -> &[u8] {
        let form = core::str::from_utf8(request.body()).unwrap();
        let secret = form
            .split('&')
            .find_map(|pair| pair.strip_prefix("client_secret="))
            .unwrap();
        secret.rsplit_once('.').unwrap().1.as_bytes()
    }

    let key = client_key(b"apple-client-key", Algorithm::Es256);
    let apple = Config::apple("client", REDIRECT_A, "ABC123TEAM", "ABCD123456", &key, FRESHNESS);
    let mut world = oidc(&apple, APPLE);
    let mut request = || {
        let login = world.start(APPLE, None, 10);
        let form = format!("code=ok&state={}&iss={APPLE}", login.param("state"));
        let mut exchange = world
            .callback(REDIRECT_A, Callback::Form(form.as_bytes()), &login.binding, 20)
            .unwrap();
        world.request(&mut exchange, 20)
    };
    let first = request();
    let expected = signature(&first);
    scan_for(expected);
    let leaked = scan::freed_with_key(|| assert!(signature(&request()) == expected));
    assert_eq!(leaked, 0);
}

#[test]
fn a_tenant_profile_refuses_an_unpinned_tenant_or_a_different_discovery_template() {
    fn build(issuer: &str) -> Result<Issuer, Error> {
        Issuer::new(
            &Config::entra(issuer, "app", REDIRECT_A, "secret", FRESHNESS),
            Limits::default(),
        )
    }
    for id in [
        OTHER.replace("11111111-", "1111111z-"),
        ENTRA.replace(TENANT, "common"),
        ENTRA.replace(TENANT, "a/b"),
    ] {
        assert_eq!(build(&id).unwrap_err(), Error::Config);
    }
    let mut world = World::with(vec![build(ENTRA).unwrap()]);
    let url = "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration";
    assert_eq!(
        install(&mut world, ENTRA, url, &discovery(OTHER, r#""RS256""#)),
        Err(Error::Discovered)
    );
}

fn github_exchange(world: &mut World) -> Exchange {
    let login = world.start(GITHUB, None, 10);
    assert!(login.url.starts_with("https://github.com/login/oauth/authorize?"));
    assert!(!login.url.contains("openid") && !login.url.contains("nonce="));
    assert_eq!(login.param("code_challenge_method"), "S256");
    let query = format!("code=ok&state={}", login.param("state"));
    let mut exchange = world
        .callback(REDIRECT_A, Callback::Query(&query), &login.binding, 20)
        .unwrap();
    let request = world.request(&mut exchange, 20);
    assert_eq!(request.url(), "https://github.com/login/oauth/access_token");
    assert!(field(core::str::from_utf8(request.body()).unwrap(), "code_verifier").is_some());
    exchange
}

#[test]
fn github_requires_the_authenticated_numeric_id_and_can_never_verify_an_id_token() {
    let config = Config::github("client", REDIRECT_A, "private");
    let mut world = World::with(vec![Issuer::new(&config, Limits::default()).unwrap()]);
    assert_eq!(
        world.rp.enable_fedcm(GITHUB, "https://github.com/fedcm"),
        Err(Error::Config)
    );
    for token in [
        r#"{"access_token":"x","token_type":"Bearer","id_token":"unexpected"}"#,
        r#"{"token_type":"Bearer"}"#,
        r#"{"token_type":"Bearer","access_token":"one\ntwo"}"#,
        r#"{"token_type":"Bearer","access_token":"x","error":"invalid_grant"}"#,
    ] {
        let exchange = github_exchange(&mut world);
        assert_eq!(
            exchange
                .user_info(&world.rp, Ok(fetched(token.as_bytes())), at(21))
                .unwrap_err(),
            Error::Token
        );
    }
    let mut get = |reply: Result<Fetched<'_>, FetchError>, seconds| -> Result<SignIn, Error> {
        let exchange = github_exchange(&mut world);
        let info = exchange.user_info(&world.rp, Ok(fetched(TOKEN)), at(21))?;
        assert_eq!(info.url(), "https://api.github.com/user");
        assert_eq!(info.authorization(), b"Bearer opaque-provider-credential");
        assert!(!format!("{info:?}").contains("opaque-provider-credential"));
        info.finish(reply, at(seconds))
    };
    for bad in [
        r#"{"login":"123","email":"a@example.com"}"#,
        r#"{"id":"123"}"#,
        r#"{"id":1,"id":2}"#,
        r#"{"id":0}"#,
        r#"{"id":-1}"#,
        r#"{"id":1.5}"#,
    ] {
        assert_eq!(get(Ok(fetched(bad.as_bytes())), 22).unwrap_err(), Error::Claims);
    }
    assert_eq!(
        get(Err(FetchError::Transport), 22).unwrap_err(),
        Error::Fetch(FetchError::Transport)
    );
    let mut body =
        br#"{"id":123,"login":"renamed","sub":"other","auth_time":123,"amr":["mfa"],"sid":"bogus"}"#.to_vec();
    assert_eq!(get(Ok(fetched(&body)), 610).unwrap_err(), Error::Expired);
    body.resize(USER_INFO_BYTES_MAX, b' ');
    let sign_in = get(Ok(fetched(&body)), 22).unwrap();
    let evidence = sign_in.evidence();
    assert_eq!(evidence.assertion, Assertion::UserInfo);
    assert_eq!(&*evidence.subject, "123");
    assert!(evidence.sid.is_none() && evidence.auth_time.is_none() && evidence.amr.is_empty());
    body.push(b' ');
    assert_eq!(get(Ok(fetched(&body)), 22).unwrap_err(), Error::Claims);
}

#[test]
fn github_commits_once_with_no_fresh_verification_or_plaintext_token_residue() {
    let world = World::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let sent = Arc::clone(&calls);
    let config = Config::github("client", REDIRECT_A, "private");
    let builder = Auth::builder("https://app.example", "Example")
        .random(ChaCha20Rng::from_seed([8; 32]))
        .identity_providers(&[config], custody(), move |request| {
            let body = match request {
                ProviderRequest::Post(request) => {
                    assert_eq!(sent.fetch_add(1, Ordering::Relaxed), 0);
                    assert_eq!(request.url(), "https://github.com/login/oauth/access_token");
                    TOKEN
                }
                ProviderRequest::UserInfo(request) => {
                    assert_eq!(sent.fetch_add(1, Ordering::Relaxed), 1);
                    assert_eq!(request.url(), "https://api.github.com/user");
                    assert_eq!(request.authorization(), b"Bearer opaque-provider-credential");
                    br#"{"id":456,"login":"alice"}"#
                }
                ProviderRequest::Get(_) | ProviderRequest::Api(..) => panic!("unexpected request"),
            };
            Box::pin(async move { Ok(ProviderReply::new(200, body.to_vec(), None)) })
        })
        .unwrap();
    let clock = || at(10);
    let auth = ready(builder.build(
        Memory::new(Schedule::None).with_clock(Arc::new(clock)),
        &world.custody,
        clock,
    ))
    .unwrap();
    let name = Name::new("alice").unwrap();
    let start = ready(auth.provider_start(GITHUB, ProviderAction::SignUp(&name))).unwrap();
    assert!(!start.address.contains("max_age="));
    let state = field(&start.address, "state").unwrap();
    let query = format!("code=ok&state={state}");
    let finish = || {
        ready(auth.provider_finish(
            REDIRECT_A,
            Callback::Query(&query),
            &start.binding,
            None,
            Client::UNKNOWN,
        ))
    };
    scan_for(b"opaque-provider-credential");
    let leaked = scan::freed_with_key(|| {
        let opened = finish().unwrap().unwrap();
        let (access, account) = ready(auth.session(opened.session.identifier())).unwrap();
        Fresh::check(&access, FRESH_MAX, at(10)).unwrap_err();
        ready(auth.provider_start(GITHUB, ProviderAction::Link(&access))).unwrap_err();
        let links = ready(auth.provider_links(&account)).unwrap();
        assert_eq!(links[0].subject(), "456");
        assert_eq!(links[0].issuer(), GITHUB);
        finish().unwrap_err();
    });
    assert_eq!(leaked, 0);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}
