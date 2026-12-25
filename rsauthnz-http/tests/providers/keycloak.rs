//! The Python host runs a disposable HTTPS provider and submits its forms without a browser.
//! The production client handles discovery, the grants, token checks and account commits.

#[path = "../../../examples/shared/keycloak.rs"]
mod provider_host;

use std::time::SystemTime;

use provider_host::{FRESHNESS, Host, ISSUER};
use rsauthnz::account::Name;
use rsauthnz::auth::ProviderAction;
use rsauthnz::client::Client;
use rsauthnz::oidc::{Callback, ClientAuth, Jar, Jarm, Par, ResponseMode, TokenBinding};

use super::{
    Algorithm, Arc, AtomicU64, Auth, Browser, Config, Duration, FORM, Memory, ORIGIN, QUERY, Reading, ReadingSource,
    Request, Routes, Schedule, Security, Site, StatusCode, ready,
};

const CLAIMED: &str = "https://app.example/native";

fn now() -> Reading {
    let time = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("system time");
    Reading::new(time, Some(Duration::from_secs(1)), ReadingSource::Caller)
}

fn build(host: &Host, config: Config<'_>) -> Auth<Memory> {
    let store = Memory::new(Schedule::None).with_clock(Arc::new(now));
    let builder = host
        .configure(
            Auth::builder(ORIGIN, "Example"),
            config,
            host.custody().expect("file custody"),
        )
        .expect("client configuration");
    ready(builder.build(store, &host.custody().expect("file custody"), now)).expect("site")
}

fn browser(host: &Host, secret: &str, mode: ResponseMode) {
    let route = if mode == ResponseMode::Query { QUERY } else { FORM };
    let security = Security {
        client_auth: ClientAuth::Post(secret),
        token_binding: TokenBinding::Off,
        par: Par::Off,
        jar: Jar::Off,
        jarm: Jarm::Off,
    };
    let redirect = format!("{ORIGIN}{route}");
    let mut config = Config::discovery(ISSUER, "web", &redirect, security, &[Algorithm::Rs256], FRESHNESS);
    config.response_mode = mode;
    let site = Site {
        routes: Routes::new(build(host, config)).expect("provider routes"),
        seconds: Arc::new(AtomicU64::new(0)),
    };
    let mut browser = Browser::default();
    let body = format!(r#"{{"issuer":"{ISSUER}","name":"alice"}}"#);
    let address = site.post(&mut browser, "/provider/sign-up", body.as_bytes());
    let data = host
        .act("web", &redirect, address.as_bytes())
        .expect("Keycloak web sign-up");
    let request = match mode {
        ResponseMode::Query => Request::get(format!("{route}?{data}")).body(String::new()),
        ResponseMode::FormPost => Request::post(route)
            .header("origin", "https://127.0.0.1:8443")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(data.clone()),
    };
    let page = ready(site.routes.serve(request.expect("callback request")));
    assert_eq!(page.status(), StatusCode::OK);
    assert!(
        core::str::from_utf8(page.body())
            .expect("callback page")
            .contains(&super::b64(data.as_bytes()))
    );
    site.post(&mut browser, route, data.as_bytes());
    assert!(browser.0.is_some() && browser.3.is_none());
}

#[test]
#[ignore = "provider interop on a temporary host with Docker and Keycloak"]
fn keycloak_accepts_native_device_query_and_form_post_sign_in() {
    let host = Host::start(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/providers/keycloak.py")).unwrap();
    let loopback = host.act("loopback", "", &[]).unwrap();
    let secret = rscrypto::SecretString::from_string(host.act("registration", "", &[]).unwrap());
    let name = Name::new("alice").expect("name");
    for redirect in [loopback.as_str(), CLAIMED] {
        let config = Config::native(ISSUER, "native", redirect, &[Algorithm::Rs256], FRESHNESS);
        let auth = build(&host, config);
        let start = ready(auth.provider_start(ISSUER, ProviderAction::SignUp(&name))).expect("native start");
        let query = host.act("native", redirect, start.address.as_bytes()).unwrap();
        let opened =
            ready(auth.provider_finish(redirect, Callback::Query(&query), &start.binding, None, Client::UNKNOWN))
                .expect("native exchange")
                .expect("native session");
        let (first, _) = ready(auth.session(opened.session.identifier())).expect("native account");
        if redirect == CLAIMED {
            continue;
        }
        let mut device = ready(auth.device_start(ISSUER, ProviderAction::SignIn)).expect("device start");
        host.act("verify", device.verification_uri(), device.user_code().as_bytes())
            .unwrap();
        let wait = device
            .next_poll()
            .expect("first poll")
            .saturating_sub(now().earliest().expect("clock bound"));
        std::thread::sleep(wait);
        let second = ready(auth.device_poll(&mut device, Client::UNKNOWN))
            .expect("device exchange")
            .expect("approved device");
        let (next, _) = ready(auth.session(second.session.identifier())).expect("device account");
        assert_eq!(first.session().account(), next.session().account());
    }
    browser(&host, secret.as_str(), ResponseMode::Query);
    browser(&host, secret.as_str(), ResponseMode::FormPost);
    host.stop().unwrap();
}
