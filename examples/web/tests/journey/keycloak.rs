//! A provider sign-in through the web application. Keycloak signs the ID tokens and the logout.

#[path = "../../../shared/keycloak.rs"]
mod provider;

use core::num::NonZeroUsize;
use std::time::SystemTime;

use provider::{FRESHNESS, Host, ISSUER};
use rsauthnz::auth::Auth;
use rsauthnz::cbor::{self, Value};
use rsauthnz::id::{Action, Id};
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{ClientAuth, Config, Jar, Jarm, Par, Security, TokenBinding};
use rsauthnz::store::{Kind, Record, Store as _};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::SecretString;

use super::{Algorithm, Browser, Fault, Passkey, Site, StatusCode, base64url, member};

const SITE: &str = "https://localhost:9443";
const CALLBACK: &str = "/provider/callback/keycloak";
const LOGOUT: &str = "/provider/backchannel-logout/keycloak";
const SIGN_IN: &str = "/provider/sign-in";

fn application(host: &Host) -> Site {
    let secret = SecretString::from_string(host.act("registration", "", &[]).expect("client registration"));
    let security = Security {
        client_auth: ClientAuth::Post(secret.as_str()),
        token_binding: TokenBinding::Off,
        par: Par::Off,
        jar: Jar::Off,
        jarm: Jarm::Off,
    };
    let redirect = format!("{SITE}{CALLBACK}");
    let config = Config::discovery(ISSUER, "web", &redirect, security, &[Algorithm::Rs256], FRESHNESS);
    let builder = host
        .configure(
            Auth::builder(SITE, "Web example"),
            config,
            host.custody().expect("custody"),
        )
        .expect("provider registration");
    let memory = Memory::new(Schedule::None);
    // Simulate a site that started two minutes ago. The logout must clear the replay floor plus clock skew.
    let now = SystemTime::UNIX_EPOCH.elapsed().expect("system clock").as_secs();
    let site = Site::configured(SITE, now - 120, memory.clone(), memory, builder).0;
    site.advance(120);
    site
}

/// Keep the cookie in the browser that requested the code. Only the callback POST can spend the transaction.
async fn authorize(site: &Site, browser: &mut Browser, host: &Host, path: &str) -> SecretString {
    let body = format!(r#"{{"issuer":"{ISSUER}"}}"#);
    let start = site.post(browser, path, body.as_bytes()).await;
    let query = host
        .act("web", &format!("{SITE}{CALLBACK}"), &start)
        .expect("provider authorization");
    SecretString::from_string(query)
}

async fn account(site: &Site, browser: &mut Browser, handle: &[u8]) {
    let session = site.send(browser, "GET", "/session", &[]).await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(member(session.body.as_bytes(), "userId"), base64url(handle));
}

/// The number of accepted provider sign-ins in the audit log.
async fn sign_ins(memory: &mut Memory) -> usize {
    let prefix = Kind::Audit.key(&[]).expect("audit prefix");
    let entries = memory.range(&prefix, None, NonZeroUsize::MAX).await.expect("audit");
    let sign_in = |record: &Record| {
        let audit = cbor::decode(&record.data, Limits::default()).expect("audit record");
        matches!(audit, Value::Array(fields)
            if Id::<Action>::from_cbor(&fields[3]).expect("audit action").value() == "oidc.sign-in")
    };
    entries.iter().filter(|(_, record)| sign_in(record)).count()
}

#[tokio::test]
#[ignore = "starts a disposable HTTPS Keycloak realm in Docker"]
async fn a_passkey_account_requires_an_explicit_link_and_survives_provider_logout_and_a_lost_reply() {
    let host = Host::start(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../rsauthnz-http/tests/providers/keycloak.py"
    ))
    .unwrap();
    let mut site = application(&host);
    let mut owner = Browser::default();
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let handle = site
        .register(
            &mut owner,
            ("/sign-up/options", "/sign-up/finish"),
            br#"{"name":"alice@example.invalid"}"#,
            &passkey,
        )
        .await;
    site.sign_in(&mut owner, &passkey, handle).await;

    // The provider asserts the same verified email. Sign-in still refuses until the owner links the identity.
    let mut visitor = Browser::default();
    let query = authorize(&site, &mut visitor, &host, SIGN_IN).await;
    let denied = site
        .send(&mut visitor, "POST", CALLBACK, query.as_str().as_bytes())
        .await;
    assert_eq!(denied.status, StatusCode::CONFLICT);
    assert!(visitor.cookie.is_none());
    let links = site.send(&mut owner, "GET", "/provider/links", &[]).await;
    assert_eq!(links.body, r#"{"links":[]}"#);

    let link = authorize(&site, &mut owner, &host, "/provider/link").await;
    site.post(&mut owner, CALLBACK, link.as_str().as_bytes()).await;
    let links = site.send(&mut owner, "GET", "/provider/links", &[]).await;
    assert!(links.body.contains(ISSUER) && !links.body.contains("alice@example.invalid"));
    let query = authorize(&site, &mut visitor, &host, SIGN_IN).await;
    site.post(&mut visitor, CALLBACK, query.as_str().as_bytes()).await;
    account(&site, &mut visitor, &handle).await;

    // Only the provider session ends. The back-channel request carries no browser cookies.
    let form = SecretString::from_string(host.act("logout", "", &[]).unwrap());
    let mut provider = Browser::default();
    site.post(&mut provider, LOGOUT, form.as_str().as_bytes()).await;
    assert_eq!(site.account(&mut visitor).await.status, StatusCode::FORBIDDEN);
    account(&site, &mut owner, &handle).await;

    // Lose the store response after commit. Auth resolves the outcome before it releases the cookie.
    let mut again = Browser::default();
    let query = authorize(&site, &mut again, &host, SIGN_IN).await;
    assert_eq!(sign_ins(&mut site.memory).await, 1);
    site.memory.inject_application(Fault::LostResponse);
    site.post(&mut again, CALLBACK, query.as_str().as_bytes()).await;
    account(&site, &mut again, &handle).await;
    assert_eq!(sign_ins(&mut site.memory).await, 2);
    drop(site);
    host.stop().unwrap();
}
