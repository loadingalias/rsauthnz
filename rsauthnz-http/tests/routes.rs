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
#[path = "support/kept.rs"]
mod kept;
#[path = "../../tests/support/person.rs"]
mod person;
#[path = "support/provider.rs"]
mod provider;
#[path = "providers/mod.rs"]
mod providers;

use core::error::Error;
use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;

use authenticator::{Get, Passkey, Registration};
use http::{Request, Response, StatusCode};
use kept::Kept;
use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, SignUp};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{FileCustody, Isolation, KeyId};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::{Problem, ProblemKind, Routes};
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
    seconds: Arc<AtomicU64>,
}

/// The session and assertion cookies, the user agent and the provider login cookie of a browser.
#[derive(Default)]
struct Browser(Option<String>, Option<String>, Option<&'static str>, Option<String>);

impl Site {
    /// The site with the site secret in the custody of `dir`.
    fn new(dir: &std::path::Path) -> Self {
        Self::configured(dir, 1_800_000_000, SignUp::Open, rsauthnz::auth::audience())
    }

    fn configured(
        dir: &std::path::Path,
        start: u64,
        sign_up: SignUp,
        audience: rsauthnz::id::Id<rsauthnz::id::Audience>,
    ) -> Self {
        let seconds = Arc::new(AtomicU64::new(start));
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
            .sign_up(sign_up)
            .assertions(audience, Duration::from_secs(60))
            .random(ChaCha20Rng::from_seed([1; 32]))
            .build(store, &custody, clock);
        let routes = Routes::new(ready(build).expect("an auth")).expect("the routes");
        // The first sign-in challenge comes after the replay floor of the start.
        seconds.fetch_add(10, Ordering::SeqCst);
        Self { routes, seconds }
    }

    /// The response to `browser` of `method` `path` with `body` from a page of the site. The browser keeps the cookie.
    fn send(&self, browser: &mut Browser, method: &str, path: &str, body: &[u8]) -> Response<Vec<u8>> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header(
                "content-type",
                if path.starts_with("/provider/callback/") {
                    "application/octet-stream"
                } else if path == "/provider/fedcm/finish" {
                    "application/jwt"
                } else {
                    "application/json"
                },
            );
        if let Some(cookie) = &browser.0 {
            request = request.header("cookie", format!("__Host-session={cookie}"));
        }
        if let Some(agent) = browser.2 {
            request = request.header("user-agent", agent);
        }
        if let Some(cookie) = &browser.3 {
            request = request.header("cookie", format!("__Host-provider={cookie}"));
        }
        let response = ready(self.routes.serve(request.body(body.to_vec()).expect("a request")));
        for header in response.headers().get_all("set-cookie") {
            assert!(header.is_sensitive());
            let set = header.to_str().expect("a cookie");
            let (pair, _) = set.split_once(';').expect("attributes");
            let (name, value) = pair.split_once('=').expect("a pair");
            let target = match name {
                "__Host-session" => &mut browser.0,
                "__Host-provider" => {
                    assert!(set.contains("Secure; HttpOnly; SameSite=Lax"));
                    &mut browser.3
                }
                "__Host-assertion" | "__Secure-assertion" => &mut browser.1,
                _ => continue,
            };
            *target = (!set.contains("Max-Age=0")).then(|| value.to_owned());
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

    fn register(&self, browser: &mut Browser, passkey: &Passkey) -> [u8; 32] {
        self.register_at(browser, passkey, "/sign-up", r#"{"name":"Alice"}"#)
    }

    /// The user handle of the account of alice, which the routes at `path` make for `passkey` from the options of `body`.
    fn register_at(&self, browser: &mut Browser, passkey: &Passkey, path: &str, body: &str) -> [u8; 32] {
        let options = self.post(browser, &format!("{path}/options"), body.as_bytes());
        let json = Registration::new(passkey, RP_ID, ORIGIN, authenticator::challenge(options.as_bytes())).json();
        self.post(browser, &format!("{path}/finish"), &json);
        assert!(browser.0.is_none(), "a sign-up opens no session");
        let account = ready(
            self.routes
                .auth()
                .relying_party()
                .find(&mut self.routes.auth().store(), &Name::new("alice").expect("a name")),
        );
        account.expect("a read").expect("the account").handle().to_bytes()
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
/// for its browser, and a sign-out clears the cookie. A signed-out request then asks for a sign-in and clears no cookie,
/// because another tab can sign in before the answer arrives. After half of the idle time, each answer that the page
/// reads asks for a renewal. One renewal gives a new cookie, and the renewal of a second tab changes nothing: a further
/// cookie would sign out the person at a slow request with the first one. An unknown path gets `404`.
#[test]
fn the_route_set_serves_the_journey_of_the_quickstart() {
    let dir = std::env::temp_dir().join(format!("rsauthnz-http-routes-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    let site = Site::new(&dir);
    let (mut laptop, mut phone) = (Browser::default(), Browser::default());
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);

    let handle = site.register(&mut laptop, &passkey);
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

    let asks = |laptop: &mut Browser| {
        [
            ("GET", "/session"),
            ("GET", "/account"),
            ("POST", "/sessions/assertion"),
        ]
        .map(|(method, path)| {
            let answer = site.send(laptop, method, path, b"{}").into_body();
            str::from_utf8(&answer).expect("text").contains(r#""renew":true"#)
        })
    };
    site.seconds.fetch_add(30 * 60 - 5, Ordering::SeqCst);
    assert_eq!(asks(&mut laptop), [false; 3]);
    site.seconds.fetch_add(5, Ordering::SeqCst);
    assert_eq!(asks(&mut laptop), [true; 3]);
    let before = laptop.0.clone();
    site.post(&mut laptop, "/sessions/renew", b"{}");
    assert!(laptop.0.is_some() && laptop.0 != before);
    assert_eq!(asks(&mut laptop), [false; 3]);
    let renewed = laptop.0.clone();
    site.post(&mut laptop, "/sessions/renew", b"{}");
    assert_eq!(laptop.0, renewed);
    site.post(&mut laptop, "/sign-out", b"{}");
    assert!(laptop.0.is_none());
    for (method, path) in [("GET", "/session"), ("POST", "/sessions/assertion")] {
        let signed_out = site.send(&mut laptop, method, path, b"{}");
        assert_eq!(signed_out.status(), StatusCode::FORBIDDEN);
        assert_eq!(signed_out.body(), br#"{"recovery":"verify"}"#);
        assert!(!signed_out.headers().contains_key("set-cookie"), "{path}");
    }

    // The client learns only the recovery, and the log of the server gets the cause.
    let broken = site.send(&mut laptop, "POST", "/sign-in/finish", b"{");
    assert_eq!(broken.body(), br#"{"recovery":"refuse"}"#);
    let logged = broken.extensions().get::<Problem>().and_then(Error::source);
    assert!(logged.is_some(), "the problem of the response has its cause");

    assert_eq!(
        site.send(&mut laptop, "GET", "/unknown", b"").status(),
        StatusCode::NOT_FOUND
    );
    for script in ["", "-components", "-provider", "-logout"] {
        let path = format!("/rsauthnz{script}.js");
        assert_eq!(
            site.send(&mut laptop, "GET", &path, b"").status(),
            StatusCode::OK,
            "{path}"
        );
    }
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

/// Contract: a lost reply of a renewal signs nobody out. The browser keeps its cookie for the lifetime of the session,
/// and the page asks for a renewal again after the grace time. A copy of the earlier cookie serves for the grace time after
/// the first use of the new one. A later use of it ends the session for each holder, also at the route that refreshes an
/// assertion.
#[test]
fn a_lost_renewal_signs_nobody_out_and_a_late_use_of_an_earlier_cookie_ends_the_session() {
    let dir = std::env::temp_dir().join(format!("rsauthnz-http-renewal-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    let site = Site::new(&dir);
    let (mut browser, passkey) = (Browser::default(), Passkey::new(Algorithm::Ed25519, -8, 1));
    let handle = site.register(&mut browser, &passkey);
    site.sign_in(&mut browser, &passkey, handle);
    let copy = |browser: &Browser| Browser(browser.0.clone(), None, None, None);
    let asks = |browser: &mut Browser| {
        site.post(browser, "/sessions/assertion", b"{}")
            .contains(r#""renew":true"#)
    };

    site.seconds.fetch_add(30 * 60, Ordering::SeqCst);
    let lost = site.send(&mut copy(&browser), "POST", "/sessions/renew", b"{}");
    let set = lost.headers().get("set-cookie").and_then(|set| set.to_str().ok());
    // The session ends 24 hours after the sign-in, whose time has a bound of one second.
    let left = format!("; Max-Age={};", 24 * 60 * 60 - 1 - 30 * 60);
    assert!(set.is_some_and(|set| set.contains(&left)), "{set:?}");
    let kept = browser.0.clone();
    assert!(!asks(&mut browser));
    site.post(&mut browser, "/sessions/renew", b"{}");
    assert_eq!(browser.0, kept, "the renewal of a second tab gives no second cookie");
    // The sign-in alone gives an idle end after 60 minutes.
    site.seconds.fetch_add(40 * 60, Ordering::SeqCst);
    assert!(asks(&mut browser));

    let mut earlier = copy(&browser);
    site.post(&mut browser, "/sessions/renew", b"{}");
    assert!(browser.0 != kept && !asks(&mut browser));
    site.seconds.fetch_add(20, Ordering::SeqCst);
    assert!(!asks(&mut earlier));
    site.seconds.fetch_add(10, Ordering::SeqCst);
    for holder in [&mut earlier, &mut browser] {
        let ended = site.send(holder, "POST", "/sessions/assertion", b"{}");
        assert_eq!(ended.status(), StatusCode::FORBIDDEN);
        assert!(holder.0.is_none(), "the refusal clears the cookie");
    }
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

/// Contract: a debug build serves a sign-up and a sign-in on a thread with a stack of 1 MiB, such as the main thread of a
/// Windows program. An overflow of the stack stops the whole server.
#[test]
fn a_debug_build_serves_a_sign_in_on_a_stack_of_one_mebibyte() {
    let dir = std::env::temp_dir().join(format!("rsauthnz-http-stack-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    let secrets = dir.clone();
    let served = std::thread::Builder::new().stack_size(1 << 20).spawn(move || {
        let site = Site::new(&secrets);
        let (mut browser, passkey) = (Browser::default(), Passkey::new(Algorithm::Ed25519, -8, 1));
        let handle = site.register(&mut browser, &passkey);
        site.sign_in(&mut browser, &passkey, handle);
    });
    served.expect("a thread").join().expect("a sign-in");
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

/// Contract: on an invitation-only site with no policy, a visitor makes no account, and the invitation of the operator
/// makes the first one, one time.
#[test]
fn the_invitation_of_the_operator_makes_the_first_account() {
    let dir = std::env::temp_dir().join(format!("rsauthnz-http-operator-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    let audience = rsauthnz::auth::audience();
    let site = Site::configured(&dir, 1_800_000_000, SignUp::InvitationOnly, audience);
    let (mut browser, passkey) = (Browser::default(), Passkey::new(Algorithm::Ed25519, -8, 1));
    let visitor = site.send(&mut browser, "POST", "/sign-up/options", br#"{"name":"Alice"}"#);
    assert_eq!(visitor.status(), StatusCode::FORBIDDEN);

    let alice = Name::new("alice").expect("a name");
    let invitation = ready(site.routes.auth().operator_invite(&alice)).expect("an invitation");
    let body = format!(r#"{{"invitation":"{}"}}"#, invitation.as_str());
    let handle = site.register_at(&mut browser, &passkey, "/invitation", &body);
    site.sign_in(&mut browser, &passkey, handle);
    let again = site.send(&mut browser, "POST", "/invitation/options", body.as_bytes());
    assert_eq!(again.status(), StatusCode::FORBIDDEN);
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

/// The `User-Agent` of Safari 27.2 on macOS, from a real browser.
const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15";

/// The `User-Agent` of Chrome on Android.
const ANDROID: &str =
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36";

/// The JSON object of the passkey of `page` whose provider member is `provider`, from its ID to its end.
fn passkey<'p>(page: &'p str, provider: &str) -> &'p str {
    page.split(r#"{"id":""#)
        .find(|item| item.contains(&format!(r#""provider":{provider}"#)))
        .and_then(|item| item.split_once('}'))
        .map(|(item, _)| item)
        .expect("a passkey of the provider")
}

/// Contract: the account page names each passkey and each session apart with no name to type: a passkey by the
/// provider of its AAGUID, or by the browser of its registration when the AAGUID names no provider, and a session by the
/// browser of its sign-in. A removal of the passkey of one provider removes that passkey. The activity of the account
/// gives each of these changes with its time and its browser, the newest first. The AAGUIDs and the names are those of
/// the community list `passkeydeveloper/passkey-authenticator-aaguids`.
#[test]
fn the_account_page_names_each_passkey_and_session_apart_and_a_removal_by_name_removes_that_one() {
    let dir = std::env::temp_dir().join(format!("rsauthnz-http-names-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    let site = Site::new(&dir);
    let (mut laptop, mut phone) = (
        Browser(None, None, Some(SAFARI), None),
        Browser(None, None, Some(ANDROID), None),
    );
    let register = |browser: &mut Browser, path: &str, passkey: &Passkey, aaguid: u128| {
        let options = site.post(browser, &format!("{path}/options"), br#"{"name":"Alice"}"#);
        let challenge = authenticator::challenge(options.as_bytes());
        let mut registration = Registration::new(passkey, RP_ID, ORIGIN, challenge);
        registration.aaguid = aaguid.to_be_bytes();
        site.post(browser, &format!("{path}/finish"), &registration.json());
        site.seconds.fetch_add(1, Ordering::SeqCst)
    };
    let apple = Passkey::new(Algorithm::Ed25519, -8, 1);
    let start = register(&mut laptop, "/sign-up", &apple, 0xfbfc3007_154e_4ecc_8c0b_6e020557d7bd);
    let account = ready(
        site.routes
            .auth()
            .relying_party()
            .find(&mut site.routes.auth().store(), &Name::new("alice").expect("a name")),
    );
    let handle = account.expect("a read").expect("the account").handle().to_bytes();
    site.sign_in(&mut laptop, &apple, handle);
    site.seconds.fetch_add(1, Ordering::SeqCst);
    site.sign_in(&mut phone, &apple, handle);
    site.seconds.fetch_add(1, Ordering::SeqCst);
    let google = Passkey::new(Algorithm::Ed25519, -8, 2);
    register(
        &mut phone,
        "/passkeys/add",
        &google,
        0xea9b8d66_4d01_1d21_3ce4_b6b48cb575d4,
    );
    register(
        &mut laptop,
        "/passkeys/add",
        &Passkey::new(Algorithm::Ed25519, -8, 3),
        0,
    );

    let page = String::from_utf8(site.send(&mut laptop, "GET", "/account", b"").into_body()).expect("text");
    assert!(passkey(&page, r#""Apple Passwords""#).contains(r#""client":"Safari on macOS""#));
    assert!(passkey(&page, r#""Google Password Manager""#).contains(r#""client":"Chrome on Android""#));
    assert!(passkey(&page, "null").contains(r#""client":"Safari on macOS""#));
    assert!(page.contains(r#""current":true,"client":"Safari on macOS""#), "{page}");
    assert!(
        page.contains(r#""current":false,"client":"Chrome on Android""#),
        "{page}"
    );

    // This site has no issuer key, so no CLI. The export has the same passkeys and sessions.
    let export = site.post(&mut laptop, "/account/export", b"{}");
    assert!(export.contains(r#""links":[],"clis":[],"sessions":[{"#), "{export}");
    for provider in [r#""Apple Passwords""#, r#""Google Password Manager""#, "null"] {
        let shown = format!(r#"{},"retired":false"#, passkey(&export, provider));
        assert_eq!(shown, passkey(&page, provider));
    }

    let google = passkey(&page, r#""Google Password Manager""#);
    let (id, _) = google.split_once('"').expect("an ID");
    site.post(
        &mut laptop,
        "/passkeys/remove",
        format!(r#"{{"id":"{id}"}}"#).as_bytes(),
    );
    let page = String::from_utf8(site.send(&mut laptop, "GET", "/account", b"").into_body()).expect("text");
    assert!(!page.contains("Google Password Manager"), "{page}");
    assert!(page.contains(r#""provider":"Apple Passwords""#), "{page}");

    let changes = [
        ("passkey.remove", "Safari on macOS"),
        ("passkey.register", "Safari on macOS"),
        ("passkey.register", "Chrome on Android"),
        ("passkey.sign-in", "Chrome on Android"),
        ("passkey.sign-in", "Safari on macOS"),
        ("passkey.register", "Safari on macOS"),
    ];
    let changes = (start..start + 6).rev().zip(changes).map(|(time, (action, client))| {
        format!(r#""action":"rsauthnz:{action}","time":{time},"client":"{client}","agent":null,"name":null,"decision":null}}"#)
    });
    let activity = String::from_utf8(site.send(&mut laptop, "GET", "/activity", b"").into_body()).expect("text");
    let activity = activity.strip_suffix(r#"],"next":null}"#).expect("the last page");
    let items = activity.split(r#"{"key":""#).skip(1);
    let items = items.map(|item| item.split_once(r#"","#).expect("a key").1.trim_end_matches(','));
    assert_eq!(items.collect::<Vec<_>>(), changes.collect::<Vec<_>>());
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

/// The previous key serves a live assertion across midnight, and a key set of the last five minutes before midnight
/// holds the next key. Refresh checks revocation and a replaced generation's grace.
#[test]
fn session_assertions_keep_their_audience_generation_and_deadline_across_rotation() {
    use rsauthnz::session::assertion::Error;
    let dir = std::env::temp_dir().join(format!("rsauthnz-http-assertion-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a custody directory");
    let _cleanup = core::mem::DropGuard::new(&dir, |path| std::fs::remove_dir_all(path).expect("remove test custody"));
    let midnight = 21_000 * 86_400;
    let site = |audience| Site::configured(&dir, midnight - 30, SignUp::Open, audience);
    let other = site(rsauthnz::id::Id::new("app", "billing").unwrap());
    let site = site(rsauthnz::auth::audience());
    let now = || site.routes.auth().now();
    let keys = |site: &Site| site.routes.auth().assertion_keys(now()).unwrap();
    let mut browser = Browser::default();
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 2);
    let handle = site.register(&mut browser, &passkey);
    site.sign_in(&mut browser, &passkey, handle);
    let first = browser.1.clone().expect("an assertion at sign-in");
    let checked = keys(&site).check(first.as_bytes(), now()).expect("a fresh sign-in");
    let session = rsauthnz::session::Identifier::parse(browser.0.as_ref().unwrap().as_bytes()).unwrap();
    let (access, _) = ready(site.routes.auth().session(&session)).unwrap();
    let human = access.session().account();
    assert_eq!(checked.account(), (human.namespace(), human.value()));
    assert_eq!(checked.family.as_slice(), access.session().key().as_bytes());
    assert!(checked.user_verified);
    assert_eq!(checked.end, Duration::from_secs(midnight + 39));
    assert!(matches!(
        keys(&other).check(first.as_bytes(), now()),
        Err(Error::Invalid)
    ));
    let mut changed = first.as_bytes().to_vec();
    changed[48] = if changed[48] == b'A' { b'B' } else { b'A' };
    assert!(matches!(keys(&site).check(&changed, now()), Err(Error::Invalid)));
    assert!(matches!(
        keys(&site).check(
            first.as_bytes(),
            Reading::new(now().estimate(), None, ReadingSource::Caller)
        ),
        Err(Error::Time(_))
    ));
    let domain_site = rsauthnz_http::Site::new(ORIGIN)
        .unwrap()
        .with_assertion_domain(RP_ID)
        .unwrap();
    let shared = site.routes.clone().with_site(domain_site.clone());
    let request = Request::post("/sessions/assertion")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("cookie", format!("__Host-session={}", browser.0.as_ref().unwrap()))
        .body(Vec::<u8>::new())
        .unwrap();
    let response = ready(shared.serve(request));
    let cookies = response.headers().get_all("set-cookie");
    assert_eq!(cookies.iter().count(), 1, "refresh sets only the assertion");
    let set = cookies.iter().next().unwrap().to_str().unwrap();
    assert!(set.starts_with("__Secure-assertion=") && set.ends_with("; Domain=app.example"));
    let mut headers = http::HeaderMap::new();
    headers.insert("cookie", set.split_once(';').unwrap().0.parse().unwrap());
    assert_eq!(shared.assertion(&headers).unwrap().family, checked.family);
    let missing = site.routes.assertion(&headers).unwrap_err();
    assert_eq!(missing.kind(), ProblemKind::RefreshAssertion);
    assert!(matches!(
        domain_site.with_assertion_domain("unrelated.example"),
        Err(rsauthnz_http::Error::Origin)
    ));
    let at = |seconds| {
        Reading::new(
            Duration::from_secs(seconds),
            Some(Duration::ZERO),
            ReadingSource::Caller,
        )
    };
    let due = |seconds| site.routes.auth().assertion_keys(at(seconds)).unwrap().refresh_at();
    assert_eq!(due(midnight - 301), Duration::from_secs(midnight - 300));
    assert_eq!(
        due(midnight - 300),
        Duration::from_secs(midnight + 60),
        "the set at its due time has the next key"
    );
    let previous = keys(&site);
    site.seconds.store(midnight + 2, Ordering::SeqCst);
    let rotated = keys(&site);
    assert_eq!(previous.refresh_at(), Duration::from_secs(midnight + 60));
    assert_eq!(rotated.refresh_at(), Duration::from_secs(midnight + 60));
    rotated
        .check(first.as_bytes(), now())
        .expect("the previous key serves the live assertion");
    let mut replaced = Browser(browser.0.clone(), None, None, None);
    let issued = ready(site.routes.auth().renew(&access)).unwrap();
    let identifier = issued.identifier().encode().unwrap();
    browser.0 = Some(str::from_utf8(identifier.as_bytes()).unwrap().to_owned());
    let next = issued.assertion().expect("an assertion at renewal");
    let renewed = rotated.check(next.as_bytes(), now()).unwrap();
    assert_ne!(renewed.generation, checked.generation);
    assert_eq!(renewed.family, checked.family);
    assert_eq!(renewed.time, checked.time);
    previous
        .check(next.as_bytes(), now())
        .expect("the next key of the set serves the new day");
    // The first use of the new cookie starts the grace time of the earlier one.
    site.post(&mut browser, "/sessions/assertion", b"{}");
    site.post(&mut replaced, "/sessions/assertion", b"{}");
    let grace = rotated.check(replaced.1.as_ref().unwrap().as_bytes(), now()).unwrap();
    assert_eq!(grace.generation, checked.generation);
    assert_eq!(grace.end, Duration::from_secs(midnight + 31));
    let exact_end = Reading::new(checked.end, Some(Duration::ZERO), ReadingSource::Caller);
    assert!(matches!(rotated.check(first.as_bytes(), exact_end), Err(Error::Ended)));
    let mut revoked = Browser(browser.0.clone(), None, None, None);
    site.post(&mut browser, "/sign-out", b"{}");
    let refused = site.send(&mut revoked, "POST", "/sessions/assertion", b"{}");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(revoked.1.is_none());
    rotated
        .check(first.as_bytes(), now())
        .expect("the previous key serves the live assertion");
    site.seconds.store(midnight + 60, Ordering::SeqCst);
    let cutoff = Reading::new(rotated.refresh_at(), Some(Duration::ZERO), ReadingSource::Caller);
    for cached in [&previous, &rotated] {
        assert!(matches!(cached.check(first.as_bytes(), cutoff), Err(Error::Epoch)));
    }
    assert_eq!(keys(&site).refresh_at(), Duration::from_secs(midnight + 86_400 - 300));
    let during_overlap = Reading::new(
        Duration::from_secs(midnight + 2),
        Some(Duration::ZERO),
        ReadingSource::Caller,
    );
    assert!(matches!(
        keys(&site).check(first.as_bytes(), during_overlap),
        Err(Error::Epoch)
    ));
}

/// Contract: a move that stops after its cut-over keeps the store closed, until the operator opens it again. Then the
/// site moves with one call on each side, three times. The first custody seals the site secret to the destination. The
/// second keeps it, as a custody of a Secure Enclave does, so the secret stays behind, and the destination makes a new
/// one. The third seals that new one. At the end, the site loses its keys, and it replaces them. After each move and after
/// the replacement, the session of a browser serves, its passkey signs in, and its name and its recovery code give the
/// options of a recovery.
#[test]
fn a_moved_site_keeps_each_passkey_session_and_recovery_code() {
    use rsauthnz::auth::{Error, site_secret};
    use rsauthnz::custody::{Custody, Item};
    use rsauthnz::store::driver;

    let dir = |name: &str| {
        let dir = std::env::temp_dir().join(format!("rsauthnz-http-move-{}-{name}", std::process::id()));
        std::fs::create_dir(&dir).expect("a custody directory");
        core::mem::DropGuard::new(dir, |path| std::fs::remove_dir_all(path).expect("remove test custody"))
    };
    let dirs = [
        dir("source"),
        dir("first"),
        dir("second"),
        dir("third"),
        dir("replaced"),
    ];
    let custody = |dir: &std::path::Path| FileCustody::open(dir, Isolation::User).expect("a custody");
    let seconds = Arc::new(AtomicU64::new(1_800_000_000));
    let clock = {
        let seconds = Arc::clone(&seconds);
        move || {
            Reading::new(
                Duration::from_secs(seconds.load(Ordering::SeqCst)),
                Some(Duration::from_secs(1)),
                ReadingSource::Caller,
            )
        }
    };
    let store = || Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
    let builder = |seed: u8, dir: &std::path::Path| {
        Auth::builder(ORIGIN, "Example")
            .issuer(custody(dir))
            .random(ChaCha20Rng::from_seed([seed; 32]))
    };
    let first = custody(&dirs[0]);
    let build = builder(1, &dirs[0]).build(store(), &first, clock.clone());
    let mut site = Site {
        routes: Routes::new(ready(build).expect("an auth")).expect("the routes"),
        seconds: Arc::clone(&seconds),
    };
    seconds.fetch_add(10, Ordering::SeqCst);
    let (mut laptop, mut phone) = (Browser::default(), Browser::default());
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 3);
    let handle = site.register(&mut laptop, &passkey);
    site.sign_in(&mut laptop, &passkey, handle);
    let code = site.post(&mut laptop, "/recovery-code", b"{}");
    let code = code.split('"').nth(3).expect("the code").to_owned();

    let recipient = |custody: &FileCustody| {
        ready(custody.recipient(KeyId::from_bytes([4; 16]), &mut ChaCha20Rng::from_seed([5; 32]))).expect("a recipient")
    };
    let mut stopped = site.routes.auth().store();
    drop(ready(site.routes.auth().export(&recipient(&custody(&dirs[1])), &first)).expect("the cut-over"));
    let source = || builder(9, &dirs[0]);
    let refused = ready(source().build(stopped.clone(), &first, clock.clone())).map(drop);
    assert!(matches!(refused, Err(Error::Driver(driver::Error::Closed))));
    ready(source().reopen(&mut stopped, clock())).expect("the reopen");
    let build = source().build(stopped, &first, clock.clone());
    site.routes = Routes::new(ready(build).expect("the source again")).expect("the routes");
    assert_eq!(site.send(&mut laptop, "GET", "/session", b"").status(), StatusCode::OK);

    let mut serves = |auth| {
        // The first sign-in challenge comes after the replay floor of the activation.
        seconds.fetch_add(10, Ordering::SeqCst);
        let site = Site {
            routes: Routes::new(auth).expect("the routes"),
            seconds: Arc::clone(&seconds),
        };
        assert_eq!(site.send(&mut laptop, "GET", "/session", b"").status(), StatusCode::OK);
        site.sign_in(&mut phone, &passkey, handle);
        let recovery = format!(r#"{{"name":"alice","code":"{code}"}}"#);
        site.post(&mut Browser::default(), "/recover/options", recovery.as_bytes());
        site
    };
    let sources: [Box<dyn Custody>; 3] = [
        Box::new(custody(&dirs[0])),
        Box::new(Kept(custody(&dirs[1]))),
        Box::new(custody(&dirs[2])),
    ];
    for (step, (source, dir)) in sources.iter().zip(&dirs[1..]).enumerate() {
        let destination = custody(dir);
        let mut export = ready(site.routes.auth().export(&recipient(&destination), &**source)).expect("the cut-over");
        let mut stream = Vec::new();
        while let Some(part) = ready(export.next()).expect("a part of the stream") {
            stream.extend(part);
        }
        let stayed: &[_] = if step == 1 {
            &[(site_secret(RP_ID), Item::Secret)]
        } else {
            &[]
        };
        assert_eq!(export.report().expect("the report").stayed, stayed);
        let pin = export.fingerprint();
        drop(export);
        seconds.fetch_add(10, Ordering::SeqCst);
        let seed = 2 + u8::try_from(step).expect("three moves");
        let mut import = builder(seed, dir).import(store(), &destination, KeyId::from_bytes([4; 16]), pin);
        for part in stream.chunks(4_096) {
            ready(import.read(part)).expect("the import takes the part");
        }
        let (auth, _) = ready(import.finish(clock.clone())).expect("the destination");
        site = serves(auth);
    }
    let next = custody(&dirs[4]);
    let replaced = builder(5, &dirs[4]).replace_lost_keys(site.routes.auth().store(), &next, clock.clone());
    serves(ready(replaced).expect("the site with new keys"));
}
