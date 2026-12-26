//! The steps of the browser of an owner for the tests of the bank: the sign-up and the sign-in, the pairing of an agent
//! and its grant with a budget, and the review and the passkey approval of an instance. The steps run in process.

use core::net::SocketAddr;
use core::time::Duration;
use std::path::Path;

use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use operation_approval::agent::{Agent, Connection};
use operation_approval::{Bank, Clock, ORIGIN};
use rsauthnz::account::Name;
use rscodec::base64::Profile::Url;
use tower::ServiceExt as _;

use super::authenticator::{self, Get, Passkey, Registration};

/// The longest wait of an agent for one answer of the bank.
pub(crate) const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// The identity of the relying party of the bank.
const RP_ID: &str = "localhost";

/// The period of the window of a weekly budget, in seconds.
pub(crate) const WEEK: u64 = 7 * 24 * 60 * 60;

/// A browser: the session cookie that the bank gave it.
#[derive(Default)]
pub(crate) struct Browser(pub(crate) Option<String>);

impl Browser {
    /// The status and the body of the answer of `router` to `method` `path` with `body` from a page of the bank.
    pub(crate) async fn send(
        &mut self,
        router: &Router,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (StatusCode, String) {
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
    pub(crate) async fn accepted(&mut self, router: &Router, path: &str, body: &[u8]) -> String {
        let (status, text) = self.send(router, "POST", path, body).await;
        assert_eq!(status, StatusCode::OK, "{path} gives {text}");
        text
    }
}

/// The string member `name` of the JSON text `json`, which holds no escape in it.
pub(crate) fn member<'a>(json: &'a str, name: &str) -> &'a str {
    let (_, rest) = json.split_once(&format!(r#""{name}":""#)).expect("the member");
    rest.split_once('"').expect("the end of the member").0
}

/// The first grant of an agent, as the page of the bank gives it with a pairing code: payments until the time `deadline`,
/// in seconds, of at most `limit` cents in each week, with an approval of each payment over `threshold` cents.
pub(crate) fn payments(deadline: u64, limit: u64, threshold: u64) -> String {
    format!(
        r#"{{"deadline":{deadline},"permissions":[{{"resource":"bank:account-1","action":"bank:payments.send","budget":{{"unit":"iso4217:EUR","limit":{limit},"period":{WEEK},"threshold":{threshold}}}}}]}}"#
    )
}

/// The owner of an agent: the browser of its session, its passkey, and the user handle of its account.
pub(crate) struct Owner {
    pub(crate) browser: Browser,
    pub(crate) passkey: Passkey,
    handle: [u8; 32],
}

impl Owner {
    /// Signs up the account `name` of `bank` with `passkey` through `router`, and signs in.
    pub(crate) async fn sign_up(bank: &Bank, router: &Router, name: &str, passkey: Passkey) -> Self {
        let mut browser = Browser::default();
        let body = format!(r#"{{"name":"{name}"}}"#);
        let options = browser.accepted(router, "/sign-up/options", body.as_bytes()).await;
        let created = Registration::new(&passkey, RP_ID, ORIGIN, authenticator::challenge(options.as_bytes())).json();
        browser.accepted(router, "/sign-up/finish", &created).await;
        let auth = bank.routes().auth();
        let (mut store, name) = (auth.store(), Name::new(name).expect("a name"));
        let handle = auth
            .relying_party()
            .find(&mut store, &name)
            .await
            .expect("a read")
            .expect("the account")
            .handle()
            .to_bytes();
        let options = browser.accepted(router, "/sign-in/options", b"{}").await;
        let challenge = authenticator::challenge(options.as_bytes());
        let signed = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle).json();
        browser.accepted(router, "/sign-in/finish", &signed).await;
        Self {
            browser,
            passkey,
            handle,
        }
    }

    /// Pairs a new agent with the first grant `grant` in the new directory `directory`, over a connection to `address`.
    pub(crate) async fn pair(
        &mut self,
        router: &Router,
        address: SocketAddr,
        directory: &Path,
        clock: Clock,
        grant: &str,
    ) -> Agent {
        let offer = self.browser.accepted(router, "/agents/offer", grant.as_bytes()).await;
        let connection = Connection::connect(address, ANSWER_TIMEOUT).await;
        let connection = connection.expect("a connection");
        let agent = Agent::pair(directory, connection, member(&offer, "code"), clock).await;
        agent.expect("a pairing")
    }

    /// The sum that the agent of the owner spent in the current week, in cents, from the agents page.
    pub(crate) async fn spent(&mut self, router: &Router) -> u64 {
        let (_, list) = self.browser.send(router, "GET", "/agents", b"").await;
        let (_, sum) = list.split_once(r#""sum":"#).expect("the window of the budget");
        let digits = sum
            .split_once(|c: char| !c.is_ascii_digit())
            .expect("the end of the sum")
            .0;
        digits.parse().expect("a sum")
    }

    /// The review of the instance `instance` alone: the payment, its set, and the options of the passkey assertion over
    /// the challenge of the set.
    pub(crate) async fn review(&mut self, router: &Router, instance: &str) -> String {
        let body = format!(r#"{{"query":"?instance={instance}"}}"#);
        self.browser
            .accepted(router, "/approvals/review", body.as_bytes())
            .await
    }

    /// The body of an approval of the instance of `review` with the credential of `passkey`, for the account of the
    /// owner.
    pub(crate) fn approval(&self, review: &str, passkey: &Passkey) -> Vec<u8> {
        let mut challenge = [0; 32];
        Url.decode(member(review, "challenge").as_bytes(), &mut challenge)
            .expect("base64url");
        Get::new(passkey, RP_ID, ORIGIN, challenge.to_vec(), self.handle).json()
    }
}
