//! Provider API consent, use, refresh, revocation and move through the public site API.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "../../../tests/residue/scan.rs"]
mod scan;

use core::num::NonZeroUsize;
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::sync::{Arc, Mutex};

use rsauthnz::account::Link;
use rsauthnz::auth::{Auth, Error, ProviderAction};
use rsauthnz::client::Client;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};
use rsauthnz::jose::dpop::Proof;
use rsauthnz::limits::SignatureBudget;
use rsauthnz::oidc::{self, Callback};
use rsauthnz::session::{Access, Opened};
use rsauthnz::store::{Kind, Record, Store as _};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::Key;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;

use super::{A, B, Browser, Builder, FORM, GOOGLE, Passkey, Provider, QUERY, SIGN_UP, Site, builder, ready};
use crate::{Kept, person};

pub(super) const ACCESS: &str = "77fV0pUT8nGW4RT8KSgq1aMe";
pub(super) const REFRESH: &str = "5a9zU7c3QoNPx3EvF2yLa8we";
pub(super) const ORIGIN: &str = "https://api.example";
const URL: &str = "https://api.example/invoices";

fn with_api(builder: Builder) -> Builder {
    builder
        .provider_api(A, ORIGIN, &["invoices", "profile"])
        .expect("DPoP API profile")
        .provider_api(B, ORIGIN, &["invoices", "offline_access", "refunds"])
        .expect("bearer API profile")
        .provider_api(GOOGLE, ORIGIN, &["invoices"])
        .expect("Google API profile")
}

fn site() -> (Site, Arc<Mutex<Provider>>, std::path::PathBuf) {
    super::configured(with_api)
}

fn records(auth: &Auth<Memory>) -> Vec<(Key, Record)> {
    ready(auth.store().range(
        &Kind::ProviderTokens.key(&[]).expect("a grant prefix"),
        None,
        NonZeroUsize::new(4).expect("a positive page size"),
    ))
    .expect("read the grant page")
}

fn linked(site: &Site, host: &Mutex<Provider>, issuer: &str) {
    let mut browser = Browser::default();
    let key = Passkey::new(Algorithm::Ed25519, -8, 1);
    let handle = site.register(&mut browser, &key);
    site.sign_in(&mut browser, &key, handle);
    let body = format!(r#"{{"issuer":"{issuer}"}}"#);
    let address = site.post(&mut browser, "/provider/link", body.as_bytes());
    let data = if issuer == A {
        format!(
            "state={}&code=one&iss=https%3A%2F%2Fa.example",
            host.lock().expect("provider lock").state
        )
    } else {
        host.lock().expect("provider lock").authorize(&address)
    };
    // A rotates its signing key after discovery. Its retry interval is five seconds.
    site.seconds.fetch_add(10, Ordering::SeqCst);
    site.post(&mut browser, if issuer == A { QUERY } else { FORM }, data.as_bytes());
    assert!(records(site.routes.auth()).is_empty());
}

fn login(site: &Site, host: &Mutex<Provider>, issuer: &str, action: ProviderAction<'_>) -> Opened {
    attempt(site, host, issuer, action).expect("finish the code flow")
}

/// The session of a code flow, or the refusal of the reply of the provider.
fn attempt(
    site: &Site,
    host: &Mutex<Provider>,
    issuer: &str,
    action: ProviderAction<'_>,
) -> Result<Opened, oidc::Error> {
    let auth = site.routes.auth();
    let (scope, prompt) = match &action {
        ProviderAction::Api(scopes) => (format!("scope=openid+{}&", scopes.join("+")), "prompt=consent"),
        _ => ("scope=openid&".into(), ""),
    };
    let start = ready(auth.provider_start(issuer, action)).expect("start a code flow");
    let data;
    let (path, callback) = if issuer == A {
        data = format!(
            "state={}&code=one&iss=https%3A%2F%2Fa.example",
            host.lock().expect("provider lock").state
        );
        (QUERY, Callback::Query(&data))
    } else {
        assert!(start.address.contains(&scope) && start.address.contains(prompt));
        data = host.lock().expect("provider lock").authorize(&start.address);
        (FORM, Callback::Form(data.as_bytes()))
    };
    match ready(auth.provider_finish(
        &format!("{}{path}", crate::ORIGIN),
        callback,
        &start.binding,
        None,
        Client::UNKNOWN,
    )) {
        Err(Error::Provider(error)) => Err(error),
        opened => Ok(opened
            .expect("finish the code flow")
            .expect("a sign-in opens a session")),
    }
}

fn account(auth: &Auth<Memory>, opened: &Opened) -> (Access, Link) {
    let (access, account) = ready(auth.session(opened.session.identifier())).expect("open session");
    let link = ready(auth.provider_links(&account))
        .expect("list the provider links")
        .pop()
        .expect("one provider link");
    (access, link)
}

/// Contract: an erasure deletes the link, the sealed grant, and the provider session of the account, with the
/// client labels in its sessions. Another person can then sign up with the provider identity.
#[test]
fn an_erasure_deletes_the_provider_identity_of_the_account_and_frees_it() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    host.lock().unwrap().sid = Some("provider-session".into());
    linked(&site, &host, B);
    let auth = site.routes.auth();
    let opened = login(&site, &host, B, ProviderAction::Api(&["invoices"]));
    let (access, account) = ready(auth.session(opened.session.identifier())).unwrap();
    // The link record holds the issuer, and then the subject `user` as a CBOR text of four bytes.
    let identity = [("provider identity", &b"https://b.example\x64user"[..])];
    let kinds = [
        Kind::ProviderLink,
        Kind::AccountLink,
        Kind::ProviderTokens,
        Kind::ProviderSession,
        Kind::Session,
        Kind::Credential,
    ];
    let count = |kind: Kind| {
        let page = NonZeroUsize::new(16).expect("a positive page size");
        let records = ready(auth.store().range(&kind.key(&[]).expect("a prefix"), None, page));
        records.expect("a read").len()
    };
    assert_eq!(ready(person::held(&auth.store(), &identity)), ["provider identity"]);
    assert_eq!(kinds.map(count), [1, 1, 1, 2, 2, 1]);

    ready(auth.erase_account(&access, &account)).unwrap();
    assert_eq!(ready(person::held(&auth.store(), &identity)), [""; 0]);
    assert_eq!(kinds.map(count), [0; 6]);

    let mut browser = Browser::default();
    let address = site.post(&mut browser, "/provider/sign-up", SIGN_UP);
    let data = host.lock().unwrap().authorize(&address);
    site.post(&mut browser, FORM, data.as_bytes());
    let session = site.send(&mut browser, "GET", "/session", b"");
    let session = str::from_utf8(session.body()).unwrap();
    assert!(session.contains(r#""name":"bob""#), "{session}");
}

#[test]
fn api_consent_seals_the_grant_and_unlink_ends_access() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, B);
    let auth = site.routes.auth();
    let ordinary = login(&site, &host, B, ProviderAction::SignIn);
    let (access, link) = account(auth, &ordinary);
    assert!(records(auth).is_empty());
    assert!(matches!(
        ready(auth.provider_request(&access, &link, "GET", URL, None)),
        Err(Error::Provider(oidc::Error::Consent))
    ));
    for scopes in [&[][..], &["payments"], &["invoices", "invoices"], &["openid"]] {
        assert!(matches!(
            ready(auth.provider_start(B, ProviderAction::Api(scopes))),
            Err(Error::Provider(oidc::Error::Api))
        ));
    }
    let opened = login(&site, &host, B, ProviderAction::Api(&["invoices"]));
    let (access, link) = account(auth, &opened);
    let stored = records(auth);
    assert_eq!(stored.len(), 1);
    let request = ready(auth.provider_request(&access, &link, "GET", URL, None)).unwrap();
    assert_eq!(
        request.authorization(None).unwrap(),
        format!("Bearer {ACCESS}").as_bytes()
    );
    assert!(request.dpop().is_none());
    for secret in [ACCESS, REFRESH] {
        assert!(
            !stored[0]
                .1
                .data
                .windows(secret.len())
                .any(|part| part == secret.as_bytes())
        );
        assert!(!format!("{request:?} {link:?} {opened:?}").contains(secret));
    }
    for wrong in [
        "https://api.example.attacker.test/invoices",
        "https://api.example@other.test/",
        "http://api.example/",
    ] {
        assert!(matches!(
            ready(auth.provider_request(&access, &link, "GET", wrong, None)),
            Err(Error::Provider(oidc::Error::Api))
        ));
    }
    ready(auth.unlink_provider(&access, &link)).unwrap();
    assert!(
        matches!(
            ready(auth.provider_request(&access, &link, "GET", URL, None)),
            Err(Error::Provider(oidc::Error::Consent))
        ),
        "unlink must remove the sealed provider grant"
    );
    assert!(records(auth).is_empty());
}

/// Contract: a grant needs exactly the API scopes of the consent. Microsoft Entra leaves `offline_access` out of its
/// reply, and adds `profile` and `email`. A person can take one scope back during the consent.
#[test]
fn a_grant_needs_each_api_scope_of_the_consent_and_no_other() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, B);
    let attempt = |scope| {
        host.lock().unwrap().scope = Some(scope);
        let scopes = ["offline_access", "invoices", "refunds"];
        attempt(&site, &host, B, ProviderAction::Api(&scopes))
    };
    for scope in ["openid offline_access invoices", "invoices refunds admin"] {
        assert!(matches!(attempt(scope), Err(oidc::Error::Api)), "{scope}");
        assert!(records(site.routes.auth()).is_empty());
    }
    attempt("email refunds openid profile invoices").expect("a grant");
    assert_eq!(records(site.routes.auth()).len(), 1);
}

/// Contract: an API sign-in asks Google for a refresh token, so the access lasts after the first token. Google gives a
/// refresh token only for `access_type=offline`.
#[test]
fn an_api_sign_in_asks_google_for_a_refresh_token() {
    let (site, _, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    let start = ready(
        site.routes
            .auth()
            .provider_start(GOOGLE, ProviderAction::Api(&["invoices"])),
    )
    .unwrap();
    assert!(start.address.contains("&access_type=offline"), "{}", start.address);
}

#[test]
fn full_recovery_ends_provider_grants_even_for_the_new_session() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, B);
    let auth = site.routes.auth();
    let opened = login(&site, &host, B, ProviderAction::Api(&["invoices"]));
    let (access, account) = ready(auth.session(opened.session.identifier())).unwrap();
    let link = ready(auth.provider_links(&account)).unwrap().pop().unwrap();
    let code = ready(auth.recovery_code(&access, &account)).unwrap();
    let code = rsauthnz::recovery::Code::parse(code.as_bytes()).unwrap();
    let options = ready(auth.recovery_options(&rsauthnz::account::Name::new("alice").unwrap(), &code)).unwrap();
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 4);
    let registration = crate::Registration::new(
        &passkey,
        crate::RP_ID,
        crate::ORIGIN,
        crate::authenticator::challenge(&options),
    )
    .json();
    let opened = ready(auth.recover(&rsauthnz::passkey::Response::parse(&registration).unwrap())).unwrap();
    let (access, account) = ready(auth.session(opened.session.identifier())).unwrap();
    assert!(ready(auth.provider_links(&account)).unwrap().is_empty());
    ready(auth.provider_request(&access, &link, "GET", URL, None)).unwrap_err();
    assert!(records(auth).is_empty());
    assert_eq!(host.lock().unwrap().refreshes, 0);
}

/// Contract: one request refreshes an expired token, and a request during the refresh waits. After a minute with no
/// reply, another request refreshes the token. Then the late refusal of the first refresh does not end the grant.
#[test]
fn a_second_refresh_waits_one_minute_and_a_late_reply_changes_nothing() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, A);
    let auth = site.routes.auth();
    let opened = login(&site, &host, A, ProviderAction::Api(&["invoices"]));
    let (access, link) = account(auth, &opened);
    let request = || auth.provider_request(&access, &link, "GET", URL, None);
    site.seconds.fetch_add(60, Ordering::SeqCst);
    host.lock().unwrap().delay_next_reply = true;
    let mut first = core::pin::pin!(request());
    assert!(
        first
            .as_mut()
            .poll(&mut core::task::Context::from_waker(core::task::Waker::noop()))
            .is_pending()
    );
    assert!(matches!(
        ready(request()),
        Err(Error::Provider(oidc::Error::Refreshing))
    ));
    site.seconds.fetch_add(60, Ordering::SeqCst);
    let rotated = || assert_eq!(ready(request()).unwrap().authorization(None).unwrap(), b"DPoP rotated");
    rotated();
    ready(first).unwrap_err();
    rotated();
    assert_eq!(host.lock().unwrap().refreshes, 1);
}

/// Contract: a request with an expired token refreshes it once, also when the provider asks for a DPoP nonce. After a
/// lost reply, no request refreshes the token for a minute. Then the grant works again with the same refresh token.
#[test]
fn dpop_binds_the_access_token_and_a_lost_refresh_keeps_the_grant() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, A);
    let auth = site.routes.auth();
    let opened = login(&site, &host, A, ProviderAction::Api(&["invoices"]));
    let (access, link) = account(auth, &opened);
    let prove = |token: &str| {
        let request =
            ready(auth.provider_request(&access, &link, "GET", "https://api.example/invoices?page=2", None)).unwrap();
        assert_eq!(request.authorization(None).unwrap(), format!("DPoP {token}").as_bytes());
        let check = |token| {
            Proof::check(
                request.dpop().unwrap(),
                "GET",
                URL,
                Some(token),
                auth.now(),
                &mut SignatureBudget::new(&auth.limits()),
            )
        };
        check("another").unwrap_err();
        *check(token).unwrap().thumbprint()
    };
    let key = prove(ACCESS);
    site.seconds.fetch_add(60, Ordering::SeqCst);
    assert_eq!(prove("rotated"), key);
    let request = || ready(auth.provider_request(&access, &link, "GET", URL, None));
    site.seconds.fetch_add(60, Ordering::SeqCst);
    for _ in 0..2 {
        assert!(matches!(request(), Err(Error::Provider(oidc::Error::Refreshing))));
        assert_eq!(host.lock().unwrap().refreshes, 2);
    }
    site.seconds.fetch_add(60, Ordering::SeqCst);
    assert_eq!(prove("rotated"), key);
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn sealing_and_opening_a_grant_free_no_plaintext_token() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, B);
    scan::os::open();
    scan::KEY.set([ACCESS.as_bytes(), REFRESH.as_bytes()].concat()).unwrap();
    let found = scan::freed_with_key(|| drop(core::hint::black_box(ACCESS.as_bytes().to_vec())));
    assert!(found > 0, "the scan must detect a freed access token");
    let leaked = scan::freed_with_key(|| {
        let opened = login(&site, &host, B, ProviderAction::Api(&["invoices"]));
        let auth = site.routes.auth();
        let (access, link) = account(auth, &opened);
        drop(ready(auth.provider_request(&access, &link, "GET", URL, None)).unwrap());
    });
    assert_eq!(leaked, 0);
}

/// Contract: after the loss of the site secret, the replacement keeps each provider link, so the provider signs its person
/// in. The lost secret sealed the grant of the provider API, so its record goes, and the site asks for a new consent. The
/// audit log has the operation.
#[test]
fn a_provider_link_signs_its_person_in_after_the_loss_of_the_site_secret() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(&dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, B);
    let opened = login(&site, &host, B, ProviderAction::Api(&["invoices"]));
    assert_eq!(records(site.routes.auth()).len(), 1);
    let next = dir.join("next");
    std::fs::create_dir(&next).unwrap();
    let custody = FileCustody::open(&next, Isolation::User).unwrap();
    let build = with_api(builder(&next, &site.seconds, &host, 9));
    let build = build.replace_lost_keys(site.routes.auth().store(), &custody, super::clock(&site.seconds));
    let routes = super::Routes::new(ready(build).expect("the site with a new secret")).unwrap();
    let site = Site { routes, ..site };
    site.seconds.fetch_add(10, Ordering::SeqCst);

    let auth = site.routes.auth();
    assert!(records(auth).is_empty());
    let (_, again) = account(auth, &login(&site, &host, B, ProviderAction::SignIn));
    let (access, link) = account(auth, &opened);
    assert_eq!(again.account(), link.account());
    let request = ready(auth.provider_request(&access, &link, "GET", URL, None));
    assert!(matches!(request, Err(Error::Provider(oidc::Error::Consent))));
    let operation = "rsauthnz:site.keys.replace".parse().unwrap();
    assert!(super::audits(&site).contains(&operation));
}

#[test]
fn moved_grants_and_logout_hints_need_the_original_site_secret() {
    let (site, host, dir) = site();
    let _cleanup = core::mem::DropGuard::new(&dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    linked(&site, &host, B);
    let opened = login(&site, &host, B, ProviderAction::Api(&["invoices"]));
    host.lock().unwrap().sid = Some("moved".into());
    let other = login(&site, &host, B, ProviderAction::SignIn);
    let hint = super::id_token(
        B,
        3,
        &host.lock().unwrap().nonce,
        site.seconds.load(Ordering::SeqCst),
        Some("moved"),
    );
    let mut auth = site.routes.auth().clone();
    let mut source = dir.clone();
    let seconds = Arc::clone(&site.seconds);
    let clock = move || {
        Reading::new(
            Duration::from_secs(seconds.load(Ordering::SeqCst)),
            Some(Duration::from_secs(1)),
            ReadingSource::Caller,
        )
    };
    for step in [0_u8, 1] {
        let next = dir.join(format!("move-{step}"));
        std::fs::create_dir(&next).unwrap();
        let from = FileCustody::open(&source, Isolation::User).unwrap();
        let from: Box<dyn Custody> = if step == 0 {
            Box::new(from)
        } else {
            Box::new(Kept(from))
        };
        let to = FileCustody::open(&next, Isolation::User).unwrap();
        let with = KeyId::from_bytes([4; 16]);
        let recipient = ready(to.recipient(with, &mut ChaCha20Rng::from_seed([5; 32]))).unwrap();
        let mut export = ready(auth.export(&recipient, &*from)).unwrap();
        let pin = export.fingerprint();
        let mut stream = Vec::new();
        while let Some(bytes) = ready(export.next()).unwrap() {
            stream.extend(bytes);
        }
        drop(export);
        for secret in [ACCESS, REFRESH, &hint] {
            assert!(!stream.windows(secret.len()).any(|part| part == secret.as_bytes()));
        }
        let memory = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
        let mut import = with_api(builder(&next, &site.seconds, &host, 10 + step)).import(memory, &to, with, pin);
        ready(import.read(&stream)).unwrap();
        site.seconds.fetch_add(10, Ordering::SeqCst);
        let report;
        (auth, report) = ready(import.finish(clock.clone())).unwrap();
        assert_eq!(report.ended_provider_grants, u64::from(step));
        site.seconds.fetch_add(10, Ordering::SeqCst);
        let (access, link) = account(&auth, &opened);
        let result = ready(auth.provider_request(&access, &link, "GET", URL, None));
        if step == 0 {
            let (second, _) = account(&auth, &other);
            let request = ready(auth.provider_sign_out(&second)).unwrap();
            assert!(request.id_token_hint() == hint && !format!("{request:?}").contains(&hint));
            assert_eq!(
                result.unwrap().authorization(None).unwrap(),
                format!("Bearer {ACCESS}").as_bytes()
            );
        } else {
            assert!(matches!(result, Err(Error::Provider(oidc::Error::Consent))));
            assert!(matches!(
                ready(auth.provider_sign_out(&access)),
                Err(Error::Provider(oidc::Error::LogoutUnavailable))
            ));
        }
        source = next;
    }
}
