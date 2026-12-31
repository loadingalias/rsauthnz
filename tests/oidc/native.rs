//! Public clients keep the binding and the device grant in the initiating process.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, Error as SiteError, ProviderAction, ProviderReply, ProviderRequest};
use rsauthnz::client::Client;
use rsauthnz::oidc::{DEVICE_RESPONSE_BYTES_MAX, Device, Failure};

use super::{
    A, Algorithm, Callback, ChaCha20Rng, Config, Error, FRESHNESS, FetchError, Fetched, Id, Intent, Issuer, JWKS_A,
    Limits, Memory, Principal, REDIRECT_A, START, Schedule, Workload, World, at, claims_with, custody, discovery,
    field, id_token, key, ready, set, typed_response,
};

const LOOPBACK: &str = "http://127.0.0.1:55001/oidc/a";
const DEVICE: &str = "https://a.example/device";
const CODES: &str = r#"{"device_code":"private+/=","user_code":"BCDF-GHJK","verification_uri":"https://a.example/verify","verification_uri_complete":"https://a.example/verify?code=BCDF-GHJK","expires_in":900}"#;

fn metadata() -> String {
    let mut doc = discovery(A, r#""EdDSA""#);
    doc.pop();
    doc.push_str(r#","grant_types_supported":["authorization_code","urn:ietf:params:oauth:grant-type:device_code"],"code_challenge_methods_supported":["S256"],"device_authorization_endpoint":"https://a.example/device"}"#);
    doc
}

fn config(redirect: &str) -> Config<'_> {
    Config::native(A, "client-a", redirect, &[Algorithm::Ed25519], FRESHNESS)
}

fn native(redirect: &str, doc: &str) -> World {
    let mut world = World::with(vec![Issuer::new(&config(redirect), Limits::default()).unwrap()]);
    world.discover_fapi(doc, 0).unwrap();
    world
}

fn intent() -> Intent<'static> {
    Intent::SignIn(Principal::Workload(Id::<Workload>::new("acme", "app").unwrap()))
}

#[test]
fn a_native_callback_needs_its_own_port_and_transaction_before_exchange() {
    for redirect in [LOOPBACK, "http://[::1]:55002/oidc/a", REDIRECT_A] {
        let mut world = native(redirect, &metadata());
        let login = world.start(A, None, 10);
        let other = world.start(A, None, 11);
        assert_eq!(login.param("redirect_uri"), redirect);
        assert_eq!(login.param("code_challenge_method"), "S256");
        let query = |state: &str| format!("code=accepted&state={state}&iss=https%3A%2F%2Fa.example");
        let forged = query(&other.param("state"));
        assert!(matches!(
            world.callback(redirect, Callback::Query(&forged), &login.binding, 20),
            Err(Error::State)
        ));
        let query = query(&login.param("state"));
        assert!(matches!(
            world.callback(
                "http://127.0.0.1:55003/oidc/a",
                Callback::Query(&query),
                &login.binding,
                20
            ),
            Err(Error::RedirectUri)
        ));
        let mut exchange = world
            .callback(redirect, Callback::Query(&query), &login.binding, 20)
            .unwrap();
        let request = world.request(&mut exchange, 20);
        let body = core::str::from_utf8(request.body()).unwrap();
        assert_eq!(field(body, "redirect_uri").as_deref(), Some(redirect));
        assert_eq!(field(body, "client_id").as_deref(), Some("client-a"));
        assert!(request.authorization().is_none() && !body.contains("client_secret"));
        let verifier = field(body, "code_verifier").unwrap();
        assert_eq!(
            login.param("code_challenge"),
            super::b64(&rscrypto::Sha256::digest(verifier.as_bytes()))
        );
        let token = id_token(&key(1), &claims_with(login.param("nonce"), 20));
        let body = typed_response(&token, "Bearer");
        exchange
            .finish(&world.rp, Ok(fetched(200, body.as_bytes())), at(20))
            .unwrap();
    }
}

#[test]
fn native_clients_refuse_nonlocal_http_and_unsupported_grants() {
    for bad in [
        "http://localhost:54321/oidc/a",
        "http://0.0.0.0:54321/oidc/a",
        "http://[::1]:0/oidc/a",
        "http://127.0.0.1:8080/oidc/a?other=1",
        "https://app.example/oidc/a#other",
    ] {
        assert!(matches!(
            Issuer::new(&config(bad), Limits::default()),
            Err(Error::Config)
        ));
    }
    let mut world = native(
        LOOPBACK,
        &metadata()
            .replace("S256", "plain")
            .replace("grant-type:device_code", "grant-type:other"),
    );
    assert!(matches!(
        ready(
            world
                .rp
                .start(A, intent(), None, &world.custody, at(10), &mut world.random)
        ),
        Err(Error::NativeUnavailable)
    ));
    assert!(matches!(
        world.rp.start_device(A, intent(), at(10), &mut world.random),
        Err(Error::DeviceUnavailable)
    ));
}

fn fetched(status: u16, body: &[u8]) -> Fetched<'_> {
    Fetched {
        status,
        body,
        presented: None,
    }
}

fn device(world: &mut World, body: &[u8]) -> Result<(Device, String), Error> {
    let (proposal, plan, login) = world.rp.start_device(A, intent(), at(10), &mut world.random)?;
    let (binding, start) = login.release(&world.commit(proposal, plan)).unwrap();
    let form = core::str::from_utf8(start.request().body()).unwrap();
    let nonce = field(form, "nonce").unwrap();
    assert_eq!(start.request().url(), DEVICE);
    assert_eq!(field(form, "scope").as_deref(), Some("openid"));
    assert!(!format!("{start:?}").contains(&nonce));
    Ok((start.finish(binding, Ok(fetched(200, body)), at(10))?, nonce))
}

#[test]
fn device_codes_need_bounded_input_and_a_safe_display() {
    let mut world = native(LOOPBACK, &metadata());
    let mut body = CODES.as_bytes().to_vec();
    body.resize(DEVICE_RESPONSE_BYTES_MAX, b' ');
    let (login, _) = device(&mut world, &body).unwrap();
    assert_eq!(login.verification_uri(), "https://a.example/verify");
    assert!(login.user_code() == "BCDF-GHJK");
    assert_eq!(login.deadline(), Duration::from_secs(START + 609));
    let output = format!("{login:?}");
    assert!(!output.contains("BCDF") && !output.contains("private"));
    body.push(b' ');
    assert!(matches!(device(&mut world, &body), Err(Error::Malformed)));
    for invalid in [
        CODES.replace("BCDF-GHJK", "1234"),
        CODES.replace("BCDF-GHJK", "BCDF\\nGHJK"),
        CODES.replace("https://a.example/verify", "http://a.example/verify"),
        CODES.replace("900", "900,\"interval\":0"),
    ] {
        assert!(matches!(device(&mut world, invalid.as_bytes()), Err(Error::Malformed)));
    }
}

#[test]
fn device_polls_obey_the_clock_bound_and_each_slow_down() {
    let mut world = native(LOOPBACK, &metadata());
    let (mut login, nonce) = device(&mut world, CODES.as_bytes()).unwrap();
    for (seconds, error) in [
        (17, "authorization_pending"),
        (24, "slow_down"),
        (36, "slow_down"),
        (53, "authorization_pending"),
    ] {
        assert!(
            ready(login.poll(&world.rp, &mut world.memory, at(seconds - 1)))
                .unwrap()
                .is_none()
        );
        let mut poll = ready(login.poll(&world.rp, &mut world.memory, at(seconds)))
            .unwrap()
            .unwrap();
        assert!(!format!("{poll:?}").contains("private"));
        let form = core::str::from_utf8(poll.request().body()).unwrap();
        assert!(field(form, "device_code").as_deref() == Some("private+/="));
        let refusal = format!(r#"{{"error":"{error}"}}"#);
        assert!(
            poll.finish(Ok(fetched(400, refusal.as_bytes())), at(seconds))
                .unwrap()
                .is_none()
        );
    }
    let mut poll = ready(login.poll(&world.rp, &mut world.memory, at(70)))
        .unwrap()
        .unwrap();
    let token = id_token(&key(1), &claims_with(nonce, 70));
    let body = typed_response(&token, "Bearer");
    let sign_in = poll.finish(Ok(fetched(200, body.as_bytes())), at(70)).unwrap().unwrap();
    assert_eq!(sign_in.evidence().issuer.as_ref(), A);
    assert!(login.next_poll().is_none());
}

#[test]
fn denial_a_lost_reply_and_a_token_for_another_device_end_polling() {
    let mut world = native(LOOPBACK, &metadata());
    let token = id_token(&key(1), &claims_with("another".into(), 20));
    let body = typed_response(&token, "Bearer");
    for (reply, expected) in [
        (Ok(fetched(200, body.as_bytes())), Error::Nonce),
        (Ok(fetched(400, br#"{"error":"access_denied"}"#)), Error::Provider),
        (Ok(fetched(400, br#"{"error":"expired_token"}"#)), Error::Expired),
        (Err(FetchError::Deadline), Error::Fetch(FetchError::Deadline)),
    ] {
        let (mut login, _) = device(&mut world, CODES.as_bytes()).unwrap();
        let mut poll = ready(login.poll(&world.rp, &mut world.memory, at(20)))
            .unwrap()
            .unwrap();
        assert_eq!(poll.finish(reply, at(20)).unwrap_err(), expected);
        assert!(matches!(
            ready(login.poll(&world.rp, &mut world.memory, at(30))),
            Err(Failure::Refused(Error::Requested))
        ));
    }
    let (mut login, _) = device(&mut world, CODES.replace("900", "20").as_bytes()).unwrap();
    assert!(matches!(
        ready(login.poll(&world.rp, &mut world.memory, at(28))),
        Err(Failure::Refused(Error::Expired))
    ));
}

#[test]
fn a_device_sign_up_commits_once_and_permits_no_passkey() {
    use rsauthnz::account;
    use std::sync::Mutex;

    let world = World::new();
    let seconds = Arc::new(AtomicU64::new(10));
    let time = Arc::clone(&seconds);
    let clock = move || at(time.load(Ordering::Relaxed));
    let memory = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
    let polls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&polls);
    let pending = Mutex::new(None);
    let builder = Auth::builder("https://app.example", "Example")
        .random(ChaCha20Rng::from_seed([7; 32]))
        .identity_providers(&[config(LOOPBACK)], custody(), move |request| {
            let body = match request {
                ProviderRequest::UserInfo(_) | ProviderRequest::Api(..) => panic!("unexpected request"),
                ProviderRequest::Get(JWKS_A) => set(&[1]),
                ProviderRequest::Get("https://a.example/.well-known/openid-configuration") => metadata(),
                ProviderRequest::Get(_) => panic!("unexpected fetch"),
                ProviderRequest::Post(request) if request.url() == DEVICE => {
                    let form = core::str::from_utf8(request.body()).unwrap();
                    assert_eq!(field(form, "code_challenge_method").as_deref(), Some("S256"));
                    *pending.lock().unwrap() =
                        Some((field(form, "nonce").unwrap(), field(form, "code_challenge").unwrap()));
                    CODES.replace("900", "20")
                }
                ProviderRequest::Post(request) => {
                    assert_eq!(request.url(), "https://a.example/token");
                    calls.fetch_add(1, Ordering::Relaxed);
                    let (nonce, challenge) = pending.lock().unwrap().take().unwrap();
                    let form = core::str::from_utf8(request.body()).unwrap();
                    let verifier = field(form, "code_verifier").unwrap();
                    assert_eq!(challenge, super::b64(&rscrypto::Sha256::digest(verifier.as_bytes())));
                    let claims = claims_with(nonce, 20);
                    typed_response(&id_token(&key(1), &claims), "Bearer")
                }
            };
            Box::pin(async move { Ok(ProviderReply::new(200, body.into_bytes(), None)) })
        })
        .unwrap();
    let auth = ready(builder.build(memory, &world.custody, clock)).unwrap();
    let name = Name::new("alice").unwrap();
    let mut login = ready(auth.device_start(A, ProviderAction::SignUp(&name))).unwrap();
    assert!(ready(auth.device_poll(&mut login, Client::UNKNOWN)).unwrap().is_none());
    assert_eq!(polls.load(Ordering::Relaxed), 0);
    seconds.store(20, Ordering::Relaxed);
    let opened = ready(auth.device_poll(&mut login, Client::UNKNOWN)).unwrap().unwrap();
    let (access, account) = ready(auth.session(opened.session.identifier())).unwrap();
    // Another person can start a device sign-in, so it does not permit the first passkey of its account.
    let refused = ready(auth.add_passkey_options(&access, &account)).unwrap_err();
    assert_eq!(refused, SiteError::Account(account::Error::Stale));
    assert_eq!(ready(auth.provider_links(&account)).unwrap().len(), 1);
    assert!(matches!(
        ready(auth.device_poll(&mut login, Client::UNKNOWN)),
        Err(SiteError::Provider(Error::Requested))
    ));
    assert_eq!(polls.load(Ordering::Relaxed), 1);

    // The token arrived in time, but the store reached the shorter provider deadline before commit.
    let mut second = ready(auth.device_start(A, ProviderAction::SignIn)).unwrap();
    seconds.store(30, Ordering::Relaxed);
    auth.store().set_clock(at(40));
    assert!(matches!(
        ready(auth.device_poll(&mut second, Client::UNKNOWN)),
        Err(SiteError::Transition(rsauthnz::transition::Error::Expired))
    ));
    assert_eq!(polls.load(Ordering::Relaxed), 2);
}
