//! The steps of the browser of a nurse for the tests of the record: the sign-up and the sign-in, the approval of an
//! agent and of the clinical assistant, and the grants. The steps run in process.

use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use native_agent::{HealthRecord, ORIGIN};
use rsauthnz::account::Name;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tower::ServiceExt as _;

use super::authenticator::{self, Get, Passkey, Registration};

/// The identity of the relying party of the record.
const RP_ID: &str = "localhost";

/// A browser: the session cookie that the record gave it.
#[derive(Default)]
pub(crate) struct Browser(Option<String>);

impl Browser {
    /// The status and the body of the answer of `router` to `method` `path` with `body` from a page of the record.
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

/// Follows the redirect `location` to a loopback listener, as the browser does after an approval.
pub(crate) async fn follow(location: &str) {
    let rest = location.strip_prefix("http://").expect("a loopback address");
    let (authority, path) = rest.split_once('/').expect("a path");
    let mut stream = tokio::net::TcpStream::connect(authority).await.expect("the listener");
    let head = format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await.expect("the request");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("the answer");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

/// A nurse: the browser of the session, the passkey, and the user handle of the account.
pub(crate) struct Nurse {
    pub(crate) browser: Browser,
    passkey: Passkey,
    handle: [u8; 32],
}

impl Nurse {
    /// Signs up the account `name` of `record` with `passkey` through `router`, and signs in.
    pub(crate) async fn sign_up(record: &HealthRecord, router: &Router, name: &str, passkey: Passkey) -> Self {
        let mut browser = Browser::default();
        let body = format!(r#"{{"name":"{name}"}}"#);
        let options = browser.accepted(router, "/sign-up/options", body.as_bytes()).await;
        let created = Registration::new(&passkey, RP_ID, ORIGIN, authenticator::challenge(options.as_bytes())).json();
        browser.accepted(router, "/sign-up/finish", &created).await;
        let auth = record.routes().auth();
        let (mut store, name) = (auth.store(), Name::new(name).expect("a name"));
        let handle = auth
            .relying_party()
            .find(&mut store, &name)
            .await
            .expect("a read")
            .expect("the account")
            .handle()
            .to_bytes();
        let mut nurse = Self {
            browser,
            passkey,
            handle,
        };
        nurse.sign_in(router).await;
        nurse
    }

    /// Signs in again with the passkey: a fresh user verification for a grant or an approval.
    pub(crate) async fn sign_in(&mut self, router: &Router) {
        let options = self.browser.accepted(router, "/sign-in/options", b"{}").await;
        let challenge = authenticator::challenge(options.as_bytes());
        let signed = Get::new(&self.passkey, RP_ID, ORIGIN, challenge, self.handle).json();
        self.browser.accepted(router, "/sign-in/finish", &signed).await;
    }

    /// Reviews and approves the enrollment of the user code `code`, as the approval page does, and gives the redirect
    /// to the loopback listener of the agent.
    pub(crate) async fn approve_agent(&mut self, router: &Router, code: &str) -> String {
        let body = format!(r#"{{"code":"{code}"}}"#);
        let shown = self.browser.accepted(router, "/agents/request", body.as_bytes()).await;
        assert_eq!(member(&shown, "name"), "ward-agent");
        let approve = format!(r#"{{"code":"{code}","accountId":"{}"}}"#, member(&shown, "accountId"));
        let approved = self
            .browser
            .accepted(router, "/agents/approve", approve.as_bytes())
            .await;
        member(&approved, "redirect").to_owned()
    }

    /// Grants `agent` each action of the record on each ward of `wards` until `deadline`, in Unix seconds, as the page
    /// of the record does.
    pub(crate) async fn grant(&mut self, router: &Router, agent: &str, wards: &[&str], deadline: u64) {
        let permissions: Vec<String> = wards
            .iter()
            .flat_map(|ward| {
                ["ehr:chart.read", "ehr:vitals.record", "ehr:dose.record"]
                    .map(|action| format!(r#"{{"resource":"ehr:{ward}","action":"{action}"}}"#))
            })
            .collect();
        let grant = format!(
            r#"{{"agent":"{agent}","deadline":{deadline},"permissions":[{}]}}"#,
            permissions.join(",")
        );
        self.browser.accepted(router, "/grants", grant.as_bytes()).await;
    }

    /// Revokes the grant of `agent`. Within 300 s of the start of a memory store, the answer is `202`: the store can
    /// have lost an open hold.
    pub(crate) async fn revoke(&mut self, router: &Router, agent: &str) {
        let body = format!(r#"{{"agent":"{agent}"}}"#);
        let (status, text) = self
            .browser
            .send(router, "POST", "/grants/revoke", body.as_bytes())
            .await;
        assert!(matches!(status, StatusCode::OK | StatusCode::ACCEPTED), "{text}");
    }

    /// Approves the authorization request of the consent page address `url` for chart reads of `ward` until
    /// `deadline`, as the consent page does, and gives the redirect to the assistant.
    pub(crate) async fn approve_client(&mut self, router: &Router, url: &str, ward: &str, deadline: u64) -> String {
        let (_, query) = url.split_once("/oauth/authorize").expect("the consent page");
        let body = format!(r#"{{"query":"{query}"}}"#);
        let shown = self
            .browser
            .accepted(router, "/oauth/authorization", body.as_bytes())
            .await;
        assert!(shown.contains(r#""action":"ehr:chart.read""#), "{shown}");
        let approve = format!(
            r#"{{"query":"{query}","deadline":{deadline},"permissions":[{{"resource":"ehr:{ward}","action":"ehr:chart.read"}}]}}"#
        );
        let approved = self
            .browser
            .accepted(router, "/oauth/approve", approve.as_bytes())
            .await;
        member(&approved, "redirect").to_owned()
    }
}
