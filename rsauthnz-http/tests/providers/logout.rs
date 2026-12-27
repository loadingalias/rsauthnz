//! Provider logout without an API grant.

use core::mem::DropGuard;
use core::num::NonZeroUsize;
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::sync::Mutex;

use http::{Request, StatusCode};
use rsauthnz::auth::{ADMISSION, Admission, Auth, Budget, Error};
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::store::{self, Kind, Record, Store as _};
use rsauthnz_conformance::memory::Memory;
use rsauthnz_conformance::suite::Subject as _;

use super::{B, Browser, FORM, Provider, QUERY, SIGN_IN, SIGN_UP, Site, builder, clock, id_token, ready, signed, site};

const POST: &str = "/provider/backchannel-logout";
const SUBJECT: &str = r#""sub":"user""#;

fn login(site: &Site, host: &Mutex<Provider>, path: &str, sid: Option<&str>) -> Browser {
    let mut browser = Browser::default();
    let start = site.post(
        &mut browser,
        path,
        if path == "/provider/sign-up" { SIGN_UP } else { SIGN_IN },
    );
    let mut provider = host.lock().expect("provider lock");
    provider.sid = sid.map(str::to_owned);
    let data = provider.authorize(&start);
    drop(provider);
    site.post(&mut browser, FORM, data.as_bytes());
    browser
}

fn logout(now: u64, id: &str, target: &str, audience: &str) -> String {
    event(now, id, target, audience, B, 3)
}

fn event(now: u64, id: &str, target: &str, audience: &str, issuer: &str, key: u8) -> String {
    let claims = format!(
        r#"{{"iss":"{issuer}","aud":"{audience}","iat":{now},"exp":{},"jti":"{id}",{target},"events":{{"http://schemas.openid.net/event/backchannel-logout":{{}}}}}}"#,
        now + 240
    );
    format!("logout_token={}", signed(key, &claims))
}

fn deliver(site: &Site, path: &str, form: &str) -> StatusCode {
    let request = Request::post(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form.as_bytes())
        .expect("logout request");
    let response = ready(site.routes.serve(request));
    assert!(response.body().is_empty() && !response.headers().contains_key("set-cookie"));
    response.status()
}

fn records(auth: &Auth<Memory>, kind: Kind) -> Vec<Record> {
    ready(auth.store().range(
        &kind.key(&[]).expect("kind prefix"),
        None,
        NonZeroUsize::new(128).expect("page size"),
    ))
    .expect("read the records")
    .into_iter()
    .map(|(_, record)| record)
    .collect()
}

fn expire(auth: &Auth<Memory>) {
    let mut slot = ready(auth.slot()).expect("expiry driver");
    let (store, driver, _) = slot.parts();
    ready(store::expire(
        store,
        auth.now(),
        NonZeroUsize::new(128).expect("page size"),
        driver.instance().expect("serving driver"),
    ))
    .expect("expiry pass");
}

#[test]
fn logout_by_sid_preserves_other_sessions_of_the_same_subject() {
    let (site, host, dir) = site();
    let _cleanup = DropGuard::new(&dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    let mut first = login(&site, &host, "/provider/sign-up", Some("one"));
    let mut second = login(&site, &host, "/provider/sign-in", Some("one"));
    let mut other = login(&site, &host, "/provider/sign-in", Some("two"));
    let mut no_sid = login(&site, &host, "/provider/sign-in", None);
    let now = site.seconds.fetch_add(100, Ordering::SeqCst) + 100;
    let token = logout(now, "one", r#""sid":"one","sub":"user""#, "app");
    let sid = r#""sid":"one""#;
    for bad in [
        logout(now, "one", SUBJECT, "other"),
        logout(now, "one", r#""sid":"one","nonce":"n""#, "app"),
        // The key of one provider signs no logout of another one.
        event(now, "one", sid, "app", super::A, 3),
        event(now, "one", sid, "app", "https://unknown.example", 3),
    ] {
        assert_eq!(deliver(&site, POST, &bad), StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        deliver(&site, "/provider/frontchannel-logout/b", &token),
        StatusCode::NOT_FOUND
    );
    assert_eq!(records(site.routes.auth(), Kind::Session).len(), 4);
    assert_eq!(deliver(&site, POST, &token), StatusCode::OK);
    for browser in [&mut first, &mut second] {
        assert!(!site.send(browser, "GET", "/session", b"").status().is_success());
    }
    for browser in [&mut other, &mut no_sid] {
        assert_eq!(site.send(browser, "GET", "/session", b"").status(), StatusCode::OK);
    }
    assert_eq!(deliver(&site, POST, &token), StatusCode::BAD_REQUEST);
    let mismatch = logout(now, "mismatch", r#""sid":"two","sub":"other""#, "app");
    assert_eq!(deliver(&site, POST, &mismatch), StatusCode::BAD_REQUEST);
    let absent = logout(now, "absent", r#""sid":"one","sub":"user""#, "app");
    assert_eq!(deliver(&site, POST, &absent), StatusCode::OK);
    assert_eq!(deliver(&site, POST, &absent), StatusCode::BAD_REQUEST);
    assert_eq!(records(site.routes.auth(), Kind::Session).len(), 2);
    assert_eq!(
        deliver(&site, POST, &logout(now, "all", SUBJECT, "app")),
        StatusCode::OK
    );
    assert!(records(site.routes.auth(), Kind::Session).is_empty());
    assert!(records(site.routes.auth(), Kind::ProviderSession).is_empty());
    let replay_count = || {
        records(site.routes.auth(), Kind::Replay)
            .iter()
            .filter(|record| record.end == Some(Duration::from_secs(now + 240)))
            .count()
    };
    assert_eq!(replay_count(), 3);
    site.seconds.fetch_add(245, Ordering::SeqCst);
    expire(site.routes.auth());
    assert_eq!(replay_count(), 0);
}

#[test]
fn logout_scopes_session_subject_and_replay_to_the_registered_issuer() {
    let (site, host, dir) = site();
    let _cleanup = DropGuard::new(&dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    let mut a = Browser::default();
    host.lock().unwrap().sid = Some("shared".into());
    site.post(
        &mut a,
        "/provider/sign-up",
        br#"{"issuer":"https://a.example","name":"alice"}"#,
    );
    let data = format!(
        "state={}&code=one&iss=https%3A%2F%2Fa.example",
        host.lock().unwrap().state
    );
    site.seconds.fetch_add(10, Ordering::SeqCst);
    site.post(&mut a, QUERY, data.as_bytes());
    let mut b = login(&site, &host, "/provider/sign-up", Some("shared"));
    let now = site.seconds.fetch_add(100, Ordering::SeqCst) + 100;
    let unsupported = site.send(&mut a, "POST", "/provider/sign-out", b"{}");
    assert_eq!(unsupported.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        deliver(&site, POST, &logout(now, "same", r#""sid":"shared""#, "app")),
        StatusCode::OK
    );
    assert_eq!(
        site.send(&mut b, "GET", "/session", b"").status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        deliver(&site, POST, &logout(now, "subject", SUBJECT, "app")),
        StatusCode::OK
    );
    assert_eq!(site.send(&mut a, "GET", "/session", b"").status(), StatusCode::OK);
    let from_a = event(now, "same", SUBJECT, "app", super::A, 2);
    assert_eq!(deliver(&site, POST, &from_a), StatusCode::OK);
    assert_eq!(
        site.send(&mut a, "GET", "/session", b"").status(),
        StatusCode::FORBIDDEN
    );
}

/// Contract: a logout that stopped between two pages continues with the same token after a restart, and consumes it one
/// time. A restore ends the sessions that were left and the progress, so the token then refuses.
#[test]
fn interrupted_subject_logout_resumes_only_the_same_token_after_restart_and_consumes_it_once() {
    let (site, host, dir) = site();
    let _cleanup = DropGuard::new(&dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    login(&site, &host, "/provider/sign-up", Some("one"));
    for _ in 0..40 {
        login(&site, &host, "/provider/sign-in", Some("two"));
    }
    let custody = FileCustody::open(&dir, Isolation::User).unwrap();
    let restart = |seed, admission| {
        let setup = builder(&dir, &site.seconds, &host, seed).admission(admission);
        ready(setup.build(site.routes.auth().store(), &custody, clock(&site.seconds))).expect("restart the site")
    };
    let auth = restart(
        9,
        Admission {
            budget: Some(Budget {
                interval: Duration::from_secs(60),
                burst: 1,
            }),
            ..ADMISSION
        },
    );
    let now = site.seconds.fetch_add(100, Ordering::SeqCst) + 100;
    let token = logout(now, "all", SUBJECT, "app");
    let before = records(&auth, Kind::Replay).len();
    assert!(matches!(
        ready(auth.backchannel_logout(token.as_bytes())),
        Err(Error::Overload)
    ));
    assert_eq!(records(&auth, Kind::Session).len(), 26);
    assert_eq!(records(&auth, Kind::Replay).len(), before);
    assert_eq!(records(&auth, Kind::ProviderSession).len(), 53);
    let partial = auth.store().snapshot();
    drop(auth);
    site.seconds.fetch_add(10, Ordering::SeqCst);
    let auth = restart(10, ADMISSION);
    let changed = logout(now, "all", r#""sid":"two""#, "app");
    assert!(ready(auth.backchannel_logout(changed.as_bytes())).is_err());
    ready(auth.backchannel_logout(token.as_bytes())).unwrap();
    assert!(records(&auth, Kind::Session).is_empty());
    assert!(records(&auth, Kind::ProviderSession).is_empty());
    assert_eq!(records(&auth, Kind::Replay).len(), before + 1);
    assert!(ready(auth.backchannel_logout(token.as_bytes())).is_err());

    let mut slot = ready(auth.slot()).expect("restore driver");
    let (store, driver, _) = slot.parts();
    store.restore(&partial);
    driver.restore(auth.now()).expect("start the restore");
    ready(driver.run(store)).expect("restore the snapshot");
    drop(slot);
    assert!(records(&auth, Kind::Session).is_empty());
    assert!(records(&auth, Kind::ProviderSession).is_empty());
    assert!(ready(auth.backchannel_logout(token.as_bytes())).is_err());
}

#[test]
fn provider_sign_out_releases_only_the_renewed_sessions_hint_and_expiry_removes_both_indexes() {
    let (site, host, dir) = site();
    let _cleanup = DropGuard::new(&dir, |dir| std::fs::remove_dir_all(dir).unwrap());
    let mut first = login(&site, &host, "/provider/sign-up", Some("one"));
    let hint = id_token(
        B,
        3,
        &host.lock().unwrap().nonce,
        site.seconds.load(Ordering::SeqCst),
        Some("one"),
    );
    let auth = site.routes.auth();
    let entries = records(auth, Kind::ProviderSession);
    assert_eq!(entries.len(), 2);
    let sealed = entries.iter().find(|entry| !entry.data.is_empty()).unwrap();
    assert!(!sealed.data.windows(hint.len()).any(|part| part == hint.as_bytes()));
    site.seconds.fetch_add(30 * 60, Ordering::SeqCst);
    site.post(&mut first, "/sessions/renew", b"{}");
    let renewed = records(auth, Kind::ProviderSession);
    assert_eq!(renewed.len(), 2);
    for entry in renewed {
        assert!(entry.version != sealed.version && entry.end > sealed.end && entry.data != sealed.data);
    }
    let mut second = login(&site, &host, "/provider/sign-in", Some("two"));
    let reply = site.send(&mut first, "POST", "/provider/sign-out", b"{}");
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["cache-control"], "no-store");
    let body = core::str::from_utf8(reply.body()).unwrap();
    assert!(body.contains(&format!(r#""id_token_hint":"{hint}""#)) && body.matches(&hint).count() == 1);
    assert!(body.contains(r#""endpoint":"https://b.example/logout""#));
    assert!(body.contains(r#""post_logout_redirect_uri":"https://app.example/provider/logged-out""#));
    assert!(body.contains(r#""client_id":"app""#) && body.contains(r#""state":""#));
    assert!(first.0.is_none());
    assert_eq!(site.send(&mut second, "GET", "/session", b"").status(), StatusCode::OK);
    let remaining = records(auth, Kind::ProviderSession);
    assert_eq!(remaining.len(), 2);
    site.seconds
        .store(remaining[0].end.unwrap().as_secs() + 3, Ordering::SeqCst);
    expire(auth);
    assert!(records(auth, Kind::ProviderSession).is_empty());
}
