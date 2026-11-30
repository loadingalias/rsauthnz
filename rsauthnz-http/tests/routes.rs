//! The contracts of the route set of an `Auth`: the passkey sign-up and sign-in, the session cookie only after the
//! commit, the inspection and the list of the sessions, the end of another session, the renewal, and the sign-out.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../tests/passkey/authenticator.rs"]
#[expect(
    dead_code,
    reason = "the route set uses a part of the test authenticator of the core"
)]
mod authenticator;

use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;

use authenticator::{Get, Passkey, Registration};
use http::{Request, Response, StatusCode};
use rsauthnz::account::Name;
use rsauthnz::auth::Auth;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::Routes;
use rscrypto::ChaCha20Rng;

const ORIGIN: &str = "https://app.example";
const RP_ID: &str = "app.example";

/// The output of a future of the memory binding, which is ready at its first poll.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

/// The route set on the memory binding, with the clock of the test.
struct Site {
    routes: Routes<Memory>,
}

/// A browser: the session cookie that the site gave it.
#[derive(Default)]
struct Browser(Option<String>);

impl Site {
    /// The site with the site secret in the custody of `dir`.
    fn new(dir: &std::path::Path) -> Self {
        let seconds = Arc::new(AtomicU64::new(1_800_000_000));
        let clock = Arc::clone(&seconds);
        let clock = move || {
            Reading::new(
                Duration::from_secs(clock.load(Ordering::SeqCst)),
                Some(Duration::from_secs(1)),
                ReadingSource::Caller,
            )
        };
        let custody = FileCustody::open(dir, Isolation::User).expect("a custody");
        let store = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
        let build = Auth::builder(ORIGIN, "Example")
            .random(ChaCha20Rng::from_seed([1; 32]))
            .build(store, &custody, clock);
        let routes = Routes::new(ready(build).expect("an auth")).expect("the routes");
        // The first sign-in challenge comes after the replay floor of the start.
        seconds.fetch_add(10, Ordering::SeqCst);
        Self { routes }
    }

    /// The response to `browser` of `method` `path` with `body` from a page of the site. The browser keeps the cookie.
    fn send(&self, browser: &mut Browser, method: &str, path: &str, body: &[u8]) -> Response<Vec<u8>> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        if let Some(cookie) = &browser.0 {
            request = request.header("cookie", format!("__Host-session={cookie}"));
        }
        let response = ready(self.routes.serve(request.body(body.to_vec()).expect("a request")));
        if let Some(set) = response.headers().get("set-cookie") {
            let set = set.to_str().expect("a cookie");
            let value = set
                .strip_prefix("__Host-session=")
                .and_then(|rest| rest.split_once(';'));
            browser.0 = value
                .map(|(value, _)| value.to_owned())
                .filter(|_| !set.contains("Max-Age=0"));
        }
        response
    }

    /// The body of the accepted request.
    fn post(&self, browser: &mut Browser, path: &str, body: &[u8]) -> String {
        let response = self.send(browser, "POST", path, body);
        let text = String::from_utf8(response.body().clone()).expect("text");
        assert_eq!(response.status(), StatusCode::OK, "{path} gives {text}");
        text
    }

    /// A sign-in of `browser` with `passkey` of the account `handle`.
    fn sign_in(&self, browser: &mut Browser, passkey: &Passkey, handle: [u8; 32]) {
        let options = self.post(browser, "/sign-in/options", b"{}");
        let challenge = authenticator::challenge(options.as_bytes());
        let json = Get::new(passkey, RP_ID, ORIGIN, challenge, handle).json();
        self.post(browser, "/sign-in/finish", &json);
        assert!(browser.0.is_some(), "the sign-in gives a session cookie");
    }
}

/// The session key that the JSON list `list` gives for the session whose `current` is `current`.
fn key(list: &str, current: bool) -> String {
    list.split(r#"{"key":""#)
        .find(|part| part.contains(&format!(r#""current":{current}"#)))
        .and_then(|part| part.split_once('"'))
        .map(|(key, _)| key.to_owned())
        .expect("a session")
}

/// Contract: the route set serves the journey of the quickstart. A sign-up opens no session, and a sign-in gives the
/// cookie. The session inspects its account and lists the sessions of the account. The end of another session ends it
/// for its browser, a renewal gives a new cookie, and a sign-out clears the cookie. An unknown path gets `404`.
#[test]
fn the_route_set_serves_the_journey_of_the_quickstart() {
    let dir = std::env::temp_dir().join(format!("rsauthnz-http-routes-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    let site = Site::new(&dir);
    let (mut laptop, mut phone) = (Browser::default(), Browser::default());
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);

    let options = site.post(&mut laptop, "/sign-up/options", br#"{"name":"Alice"}"#);
    let json = Registration::new(&passkey, RP_ID, ORIGIN, authenticator::challenge(options.as_bytes())).json();
    site.post(&mut laptop, "/sign-up/finish", &json);
    assert!(laptop.0.is_none(), "a sign-up opens no session");
    let account = ready(
        site.routes
            .auth()
            .relying_party()
            .find(&mut site.routes.auth().store(), &Name::new("alice").expect("a name")),
    );
    let handle = account.expect("a read").expect("the account").handle().to_bytes();

    site.sign_in(&mut laptop, &passkey, handle);
    let session = String::from_utf8(site.send(&mut laptop, "GET", "/session", b"").into_body()).expect("text");
    assert!(session.contains(r#""name":"alice","displayName":"alice""#), "{session}");
    site.sign_in(&mut phone, &passkey, handle);
    let list = site.send(&mut laptop, "GET", "/sessions", b"");
    let list = String::from_utf8(list.into_body()).expect("text");
    assert_eq!(list.matches(r#""current":"#).count(), 2, "{list}");

    let other = format!(r#"{{"key":"{}"}}"#, key(&list, false));
    site.post(&mut laptop, "/sessions/revoke", other.as_bytes());
    let refused = site.send(&mut phone, "GET", "/session", b"");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(phone.0.is_none(), "the refusal clears the cookie");

    let before = laptop.0.clone();
    site.post(&mut laptop, "/sessions/renew", b"{}");
    assert!(laptop.0.is_some() && laptop.0 != before);
    site.post(&mut laptop, "/sign-out", b"{}");
    assert!(laptop.0.is_none());
    assert_eq!(
        site.send(&mut laptop, "GET", "/session", b"").status(),
        StatusCode::FORBIDDEN
    );

    assert_eq!(
        site.send(&mut laptop, "GET", "/unknown", b"").status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        site.send(&mut laptop, "GET", "/rsauthnz.js", b"").status(),
        StatusCode::OK
    );
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}
