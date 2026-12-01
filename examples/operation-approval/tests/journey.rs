//! The journey of the operation approval example: the owner pairs the payment agent and allows payments with approval,
//! the agent asks for the approval of one payment, the owner approves it with a passkey, and the payment consumes the
//! approval. The agent runs over HTTP/2 to a bank on a socket, and the steps of the browser run in process.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the journey uses a part of the test authenticator of the core")]
mod authenticator;

use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;

use authenticator::{Get, Passkey, Registration};
use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use operation_approval::agent::{Agent, Client};
use operation_approval::{Bank, Clock, ORIGIN, Payment};
use rsauthnz::account::Name;
use rsauthnz::crypto::Algorithm;
use rsauthnz::time::{Reading, ReadingSource};
use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;
use tower::ServiceExt as _;

const RP_ID: &str = "localhost";
const START: u64 = 1_800_000_000;

/// A browser: the session cookie that the bank gave it.
#[derive(Default)]
struct Browser(Option<String>);

impl Browser {
    /// The status and the body of the answer of `router` to `method` `path` with `body` from a page of the bank.
    async fn send(&mut self, router: &Router, method: &str, path: &str, body: &[u8]) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        if let Some(cookie) = &self.0 {
            request = request.header("cookie", format!("__Host-session={cookie}"));
        }
        let request = request.body(Body::from(body.to_vec())).expect("a request");
        let response = router.clone().oneshot(request).await.expect("an answer");
        if let Some(set) = response.headers().get("set-cookie") {
            let set = set.to_str().expect("a cookie");
            self.0 = set
                .strip_prefix("__Host-session=")
                .and_then(|rest| rest.split_once(';'))
                .map(|(value, _)| value.to_owned());
        }
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("a body");
        (status, String::from_utf8(body.to_vec()).expect("text"))
    }

    /// The body of an accepted `POST`.
    async fn accepted(&mut self, router: &Router, path: &str, body: &[u8]) -> String {
        let (status, text) = self.send(router, "POST", path, body).await;
        assert_eq!(status, StatusCode::OK, "{path} gives {text}");
        text
    }
}

/// The string member `name` of the JSON text `json`, which holds no escape in it.
fn member<'a>(json: &'a str, name: &str) -> &'a str {
    let (_, rest) = json.split_once(&format!(r#""{name}":""#)).expect("the member");
    rest.split_once('"').expect("the end of the member").0
}

/// Contract: through the bank of the example, the owner pairs the agent and allows its payments with approval. The
/// agent asks for the approval of one payment, the owner approves it with a passkey, and the payment consumes the
/// approval in its own commit. A changed amount or payee refuses, and a second payment with the approval refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_that_its_owner_approves_runs_once_and_a_changed_payment_refuses() {
    let directory = std::env::temp_dir().join(format!("rsauthnz-approval-example-{}", std::process::id()));
    std::fs::create_dir(&directory).expect("a test directory");
    let seconds = Arc::new(AtomicU64::new(START));
    let time = Arc::clone(&seconds);
    let clock: Clock = Arc::new(move || {
        let now = Duration::from_secs(time.load(Ordering::SeqCst));
        Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
    });
    let bank = Bank::start(ORIGIN, &directory.join("bank"), Arc::clone(&clock))
        .await
        .expect("a bank");
    let router = bank.router();
    let listener = tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(axum::serve(listener, router.clone()).into_future());
    // The first sign-in challenge comes after the replay floor of the start.
    seconds.fetch_add(10, Ordering::SeqCst);

    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let mut owner = Browser::default();
    let options = owner
        .accepted(&router, "/sign-up/options", br#"{"name":"alice"}"#)
        .await;
    let created = Registration::new(&passkey, RP_ID, ORIGIN, authenticator::challenge(options.as_bytes())).json();
    owner.accepted(&router, "/sign-up/finish", &created).await;
    let auth = bank.routes().auth();
    let (mut store, name) = (auth.store(), Name::new("alice").expect("a name"));
    let handle = auth
        .relying_party()
        .find(&mut store, &name)
        .await
        .expect("a read")
        .expect("the account")
        .handle()
        .to_bytes();
    let options = owner.accepted(&router, "/sign-in/options", b"{}").await;
    let signed = Get::new(
        &passkey,
        RP_ID,
        ORIGIN,
        authenticator::challenge(options.as_bytes()),
        handle,
    )
    .json();
    owner.accepted(&router, "/sign-in/finish", &signed).await;

    let offer = owner.accepted(&router, "/agents/offer", b"{}").await;
    let client = Client::connect(address).await.expect("a connection");
    let random = ChaCha20Rng::from_seed([2; 32]);
    let mut agent = Agent::pair(
        &directory.join("agent"),
        client,
        member(&offer, "code"),
        random,
        Arc::clone(&clock),
    )
    .await
    .expect("a pairing");
    let (_, list) = owner.send(&router, "GET", "/agents", b"").await;
    let grant = format!(
        r#"{{"agent":"{}","deadline":{},"permissions":[{{"resource":"bank:account-1","action":"bank:payments.send","approval":true}}]}}"#,
        member(&list, "agent"),
        START + 3_600
    );
    owner.accepted(&router, "/grants", grant.as_bytes()).await;
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    seconds.fetch_add(60, Ordering::SeqCst);

    let payment = Payment::new("120.00", "EUR", "DE89370400440532013000").expect("a payment");
    let asked = agent.ask(&payment).await.expect("an approval request");
    let instance = asked.instance.as_str();
    assert_eq!(asked.page, format!("{ORIGIN}/approve?instance={instance}"));
    let review = owner
        .accepted(
            &router,
            "/approvals/review",
            format!(r#"{{"instance":"{instance}"}}"#).as_bytes(),
        )
        .await;
    assert!(review.contains(r#""amount\":\"120.00\""#), "{review}");
    let mut challenge = [0; 32];
    Url.decode(member(&review, "challenge").as_bytes(), &mut challenge)
        .expect("base64url");
    let approval = Get::new(&passkey, RP_ID, ORIGIN, challenge.to_vec(), handle).json();
    let approve = format!("/approvals/approve?instance={instance}");
    assert_eq!(owner.accepted(&router, &approve, &approval).await, "{}");
    agent.wait(instance).await.expect("the approval");

    let more = Payment::new("1200.00", "EUR", "DE89370400440532013000").expect("a payment");
    let elsewhere = Payment::new("120.00", "EUR", "GB33BUKB20201555555555").expect("a payment");
    for changed in [more, elsewhere] {
        let (status, _) = agent.pay(instance, &changed).await.expect("an answer");
        assert_eq!(status, StatusCode::FORBIDDEN, "a changed payment refuses: {changed:?}");
    }
    let (status, paid) = agent.pay(instance, &payment).await.expect("an answer");
    assert_eq!(status, StatusCode::OK, "{paid}");
    assert_eq!(paid, format!(r#"{{"paid":{}}}"#, payment.description()));
    let (status, _) = agent.pay(instance, &payment).await.expect("an answer");
    assert_eq!(status, StatusCode::CONFLICT, "the approval served one payment");

    std::fs::remove_dir_all(&directory).expect("the removal of the test directory");
}
