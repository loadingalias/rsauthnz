//! The provider calls of an agent: the site sends each call with the connection of the owner, and the agent never
//! receives the provider token.

use core::cell::Cell;

use http::Response;
use http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use rsauthnz::auth::{PROVIDER, ProviderReply, ProviderRequest};
use rsauthnz::oidc::{self, API_BYTES_MAX, ApiCall, Config, FetchError, Security, TokenBinding};
use rsauthnz::session::Identifier;
use rsauthnz_http::routes::SESSION;

use super::approvals::poll;
use super::provider::{B, config, field, id_token, set};
use super::*;

const API: &str = "https://api.example";
pub(super) const GITHUB: &str = "https://github.com";
const CHECK: &[u8] = br#"{"recovery":"check"}"#;

/// The provider `issuer`. `B` binds each token to a DPoP key, and its API asks for a nonce in the proof first (RFC 9449,
/// section 9). The API keeps the call and gives `reply` one time. With no reply, it loses the answer.
#[derive(Default)]
pub(super) struct Provider {
    issuer: &'static str,
    /// The page with the address of the last sign-in.
    start: String,
    /// The scopes of the replies of GitHub.
    scope: &'static str,
    /// The token endpoint answers with an error of a gateway.
    down: bool,
    refreshes: usize,
    delay: bool,
    calls: Vec<String>,
    reply: Option<ProviderReply>,
}

impl Provider {
    pub(super) fn new(issuer: &'static str) -> Arc<Mutex<Self>> {
        let provider = Self {
            issuer,
            ..Self::default()
        };
        Arc::new(Mutex::new(provider))
    }

    pub(super) fn send(&mut self, request: ProviderRequest<'_>, now: u64) -> Result<ProviderReply, FetchError> {
        let body = match request {
            ProviderRequest::Post(_) if self.down => return Ok(ProviderReply::new(502, b"<html>".to_vec(), None)),
            ProviderRequest::Post(request) if self.issuer == GITHUB => self.github(request.body()),
            ProviderRequest::UserInfo(_) => r#"{"id":42,"login":"alice"}"#.to_owned(),
            ProviderRequest::Post(request) if request.body().starts_with(b"grant_type=refresh_token&") => {
                self.refreshes += 1;
                r#"{"token_type":"DPoP","access_token":"token-2","expires_in":600}"#.to_owned()
            }
            ProviderRequest::Post(_) => {
                let token = id_token(B, 1, &field(&self.start, "nonce"), now, None);
                format!(
                    r#"{{"token_type":"DPoP","access_token":"token-1","refresh_token":"refresh","expires_in":600,"id_token":"{token}"}}"#
                )
            }
            ProviderRequest::Api(call, request) => {
                let claims = request.dpop().map(|proof| proof.split('.').nth(1).expect("the claims"));
                let nonce = |claims| String::from_utf8_lossy(&decoded(claims)).contains(r#""nonce":"fresh""#);
                if self.issuer == B && !claims.is_some_and(nonce) {
                    return Ok(ProviderReply::new(401, Vec::new(), Some("fresh".into())));
                }
                let token = String::from_utf8_lossy(request.authorization(None)?);
                let body = String::from_utf8_lossy(call.body);
                let (method, url, fields) = (call.method, call.url, call.fields);
                self.calls.push(format!("{method} {url} {fields:?} {token} {body}"));
                return self.reply.take().ok_or(FetchError::Transport);
            }
            _ => return Err(FetchError::Transport),
        };
        Ok(ProviderReply::new(200, body.into_bytes(), None))
    }

    /// The token reply of GitHub to `form`. A refresh takes only the last refresh token.
    fn github(&mut self, form: &[u8]) -> String {
        let last = format!("grant_type=refresh_token&refresh_token=ghr_{}&", self.refreshes);
        if !form.starts_with(b"grant_type=authorization_code&code=one&") && !form.starts_with(last.as_bytes()) {
            return r#"{"error":"bad_refresh_token"}"#.to_owned();
        }
        self.refreshes += 1;
        let (count, scope) = (self.refreshes, self.scope);
        format!(
            r#"{{"access_token":"gho_{count}","expires_in":300,"refresh_token":"ghr_{count}","refresh_token_expires_in":15897600,"scope":"{scope}","token_type":"bearer"}}"#
        )
    }
}

/// The browser goes to the provider through the route `path`, comes back, and keeps a new session. A sign-up makes the
/// account `alice`. The answer of the callback has the status.
pub(super) fn connect(site: &Site, provider: &Mutex<Provider>, browser: &mut Browser, path: &str) -> StatusCode {
    let issuer = provider.lock().expect("the provider").issuer;
    let name = if path == "/provider/sign-up" {
        r#","name":"alice""#
    } else {
        ""
    };
    let body = format!(r#"{{"issuer":"{issuer}"{name}}}"#);
    let start = ready(site.routes.serve(page(browser, "POST", path, body.as_bytes())));
    let address = str::from_utf8(start.body()).expect("text").to_owned();
    let state = field(&address, "state");
    let (callback, form) = if issuer == B {
        (
            "/provider/callback/b",
            format!("state={state}&code=one&iss=https%3A%2F%2Fb.example"),
        )
    } else {
        ("/provider/callback/github", format!("state={state}&code=one"))
    };
    provider.lock().expect("the provider").start = address;
    let mut back = page(browser, "POST", callback, form.as_bytes());
    let media = "application/octet-stream".parse().expect("a media type");
    back.headers_mut().insert(CONTENT_TYPE, media);
    back.headers_mut().append(COOKIE, start.headers()[SET_COOKIE].clone());
    let back = ready(site.routes.serve(back));
    for set in back.headers().get_all(SET_COOKIE) {
        if let Some(session) = set.to_str().expect("text").strip_prefix("__Host-session=") {
            browser.0 = session.split(';').next().map(str::to_owned);
        }
    }
    back.status()
}

/// A site whose owner `alice` has a connection to the provider and an agent with one permission for its API.
struct Broker {
    site: Site,
    provider: Arc<Mutex<Provider>>,
    alice: (Browser, Passkey, [u8; 32]),
    agent: (AgentKey, Vec<u8>),
    nonce: Cell<u8>,
}

impl Broker {
    /// The site `name` with the provider `B`, whose agent has the permission of `method` with the members `terms`.
    fn new(name: &'static str, method: &str, terms: &str) -> Self {
        let mut broker = Self::linked(B, name, method, terms);
        assert_eq!(broker.connect("/provider/connect"), StatusCode::OK);
        broker
    }

    /// The site of [`Self::new`] with the provider `issuer`, before the connection.
    fn linked(issuer: &'static str, name: &'static str, method: &str, terms: &str) -> Self {
        let provider = Provider::new(issuer);
        let host = Arc::clone(&provider);
        let site = Site::with(name, |build| {
            let version = AuthorityVersion::new(auth::authority(), &[1]).expect("a version");
            let keys = FileCustody::open(directory(name), Isolation::User).expect("the custody of the site");
            let (mut random, set) = (ChaCha20Rng::from_seed([6; 32]), set(1));
            let key = keys.key(KeyId::from_bytes([6; 16]), Algorithm::Es256, &mut random);
            let key = ready(key).expect("a key");
            let config = config(&set);
            let config = Config {
                security: Security {
                    token_binding: TokenBinding::Dpop(&key),
                    ..config.security
                },
                ..config
            };
            let github = Config::github("client", "https://app.example/provider/callback/github", "secret");
            let (config, api, scopes) = if issuer == B {
                (config, API, &["invoices"][..])
            } else {
                (
                    github,
                    "https://api.github.com",
                    &["repo", "read:org", "offline_access"][..],
                )
            };
            let build = build.authorization(Everything(version));
            let build = build.identity_providers(&[config], keys, move |request| {
                let mut host = host.lock().expect("the provider");
                let (mut delay, reply) = (core::mem::take(&mut host.delay), host.send(request, START + 10));
                let mut reply = Some(reply);
                Box::pin(core::future::poll_fn(move |_| {
                    if core::mem::take(&mut delay) {
                        return Poll::Pending;
                    }
                    Poll::Ready(reply.take().expect("one reply"))
                }))
            });
            let build = build.expect("the provider");
            build.provider_api(issuer, api, scopes).expect("the API")
        });
        let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
        let (mut alice, handle) = site.signed_in("alice", &passkey);
        let key = AgentKey::new(9);
        let permissions = format!(
            r#"{{"resource":"test:doc-1","action":"test:doc.read"}},{{"resource":"{PROVIDER}:{issuer}","action":"{PROVIDER}:{method}"{terms}}}"#
        );
        let (_, credential) = site.granted(&mut alice, &key, &permissions);
        let mut broker = Self {
            site,
            provider,
            alice: (alice, passkey, handle),
            agent: (key, credential),
            nonce: Cell::new(9),
        };
        assert_eq!(broker.connect("/provider/link"), StatusCode::OK);
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        broker.site.advance(60);
        broker
    }

    /// The owner goes to the provider through the route `path` ([`connect`]).
    fn connect(&mut self, path: &str) -> StatusCode {
        connect(&self.site, &self.provider, &mut self.alice.0, path)
    }

    /// The owner ends the connection.
    fn unlink(&self) {
        let auth = self.site.routes.auth();
        let (session, account) = ready(auth.session(&identifier(&self.alice.0))).expect("a session");
        let link = ready(auth.provider_links(&account)).expect("the links").pop();
        ready(auth.unlink_provider(&session, &link.expect("a link"))).expect("an unlink");
    }

    fn host(&self) -> std::sync::MutexGuard<'_, Provider> {
        self.provider.lock().expect("the provider")
    }

    /// The calls that reached the provider since the last look.
    fn calls(&self) -> Vec<String> {
        core::mem::take(&mut self.host().calls)
    }

    /// The signed request of the agent for `target` of the API, with the fields `fields`.
    fn request(&self, method: &str, target: &str, fields: &[(&str, &str)], body: &[u8]) -> Request<Vec<u8>> {
        let name = if self.host().issuer == B { "b" } else { "github" };
        let uri = format!("{ORIGIN}/provider/api/{name}/{target}");
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in fields {
            request = request.header(*name, *value);
        }
        let request = request.body(body.to_vec()).expect("a request");
        self.nonce.update(|nonce| nonce + 1);
        let (key, credential) = &self.agent;
        self.site.signed(key, credential, request, self.nonce.get())
    }

    /// The answer of the site to [`Self::request`], when the API answers `reply`.
    fn call(
        &self,
        method: &str,
        target: &str,
        fields: &[(&str, &str)],
        body: &[u8],
        reply: Option<ProviderReply>,
    ) -> Response<Vec<u8>> {
        self.host().reply = reply;
        ready(self.site.routes.serve(self.request(method, target, fields, body)))
    }
}

/// The reply of the API with `status` and `body`.
fn reply(status: u16, body: &str) -> Option<ProviderReply> {
    Some(ProviderReply::new(status, body.into(), None))
}

/// The status and the body of `response`.
fn seen(response: &Response<Vec<u8>>) -> (u16, &str) {
    let body = str::from_utf8(response.body()).expect("text");
    (response.status().as_u16(), body)
}

/// Contract: an agent with a grant that names the provider gets the answer of its API, with the connection of
/// the owner. The token goes to the configured origin for each target that the agent sends, and no answer holds it.
/// An answer past its bound is an unknown outcome. Another method, a dot segment and another origin reach no provider.
/// An unlink ends the next call.
#[test]
fn an_agent_calls_the_api_of_a_provider_of_its_owner_and_gets_no_token() {
    let broker = Broker::new("broker", "GET", "");
    let fields = [
        ("content-type", "application/json"),
        ("x-ratelimit-remaining", "59"),
        ("set-cookie", "provider=1"),
    ];
    let answer = reply(404, r#"{"message":"none"}"#).map(|reply| reply.with_fields(fields));
    let accept = [("accept", "application/json"), ("cookie", "agent=1")];
    let response = broker.call("GET", "invoices?page=2", &accept, b"", answer);
    assert_eq!(seen(&response), (404, r#"{"message":"none"}"#));
    let names = [
        "content-type",
        "x-ratelimit-remaining",
        "proxy-status",
        "cache-control",
        "content-security-policy",
    ];
    assert_eq!(
        names.map(|name| response.headers()[name].to_str().expect("text")),
        [
            "application/json",
            "59",
            "rsauthnz; received-status=404",
            "no-store",
            "sandbox"
        ]
    );
    assert!(!response.headers().contains_key("set-cookie"));
    assert_eq!(
        broker.calls(),
        [r#"GET https://api.example/invoices?page=2 [("accept", "application/json")] DPoP token-1 "#]
    );

    for target in [
        "/evil.example/x",
        "@evil.example/x",
        "https://evil.example/x",
        ".evil.example/x",
    ] {
        let response = broker.call("GET", target, &[], b"", reply(200, "{}"));
        assert_eq!(seen(&response), (200, "{}"), "{target}");
        assert_eq!(broker.calls(), [format!("GET {API}/{target} [] DPoP token-1 ")]);
    }
    let echo = r#"{"headers":{"Authorization":"DPoP token-1"}}"#;
    let next = [("location", "https://api.example/next?access_token=token-1")];
    let long = "x".repeat(API_BYTES_MAX + 1);
    for answer in [
        reply(200, echo),
        reply(401, "The token `token-1` ended."),
        reply(401, "Unknown token: token-1."),
        reply(302, "").map(|reply| reply.with_fields(next)),
        reply(200, &long),
    ] {
        let response = broker.call("GET", "echo", &[], b"", answer);
        assert_eq!((response.status().as_u16(), &**response.body()), (500, CHECK));
        assert!(!format!("{response:?}").contains("token-1"));
    }
    broker.calls();

    for (method, target) in [
        ("DELETE", "invoices"),
        ("GET", "invoices/%2e%2E/admin"),
        ("GET", "../admin"),
    ] {
        let response = broker.call(method, target, &[], b"", reply(200, "{}"));
        assert_eq!(seen(&response), (403, r#"{"recovery":"refuse"}"#), "{method} {target}");
    }
    let auth = broker.site.routes.auth();
    let request = broker.request("GET", "invoices", &[], b"");
    let action = id(&format!("{PROVIDER}:GET"));
    let resource = id(&format!("{PROVIDER}:{B}"));
    let scope = ready(broker.site.routes.agent(&request, &[(&action, &resource)])).expect("a scope");
    let call = ApiCall {
        method: "GET",
        url: "https://evil.example/invoices",
        fields: &[],
        body: b"",
    };
    let refused = ready(auth.provider_call(scope, &call));
    assert!(matches!(refused, Err(auth::Error::Provider(oidc::Error::Api))));

    broker.unlink();
    let response = broker.call("GET", "invoices", &[], b"", reply(200, "{}"));
    assert_eq!(response.status().as_u16(), 403);
    assert!(seen(&response).1.contains("#provider-consent"), "{response:?}");
    assert!(broker.calls().is_empty());
}

/// The identifier of the session of `browser`.
fn identifier(browser: &Browser) -> Identifier {
    let cookie = page(browser, "GET", "/", b"");
    SESSION.session(cookie.headers()).expect("a cookie").expect("a session")
}

/// Contract: a call that reaches the provider charges the budget, also when its answer is lost, and the site
/// never repeats it. Two calls that wait for one driver both run. A call past the budget and a body past its bound reach
/// no provider.
#[test]
fn a_lost_answer_stays_charged_and_a_call_past_the_budget_reaches_no_provider() {
    let budget = format!(r#","budget":{{"unit":"{PROVIDER}:call","limit":3}}"#);
    let broker = Broker::new("broker-budget", "PUT", &budget);
    let mut body = vec![b'x'; API_BYTES_MAX + 1];
    let response = broker.call("PUT", "file", &[], &body, reply(200, "{}"));
    assert_eq!(response.status().as_u16(), 413);
    assert!(broker.calls().is_empty());

    body.pop();
    let lost = broker.call("PUT", "file", &[], &body, None);
    assert_eq!((lost.status().as_u16(), &**lost.body()), (500, CHECK));
    assert_eq!(broker.calls().len(), 1);

    // The provider answers only the first of the two calls.
    broker.host().reply = reply(200, "{}");
    let calls = [(); 2].map(|()| broker.request("PUT", "file", &[], b""));
    let mut calls = Vec::from(calls.map(|call| Box::pin(broker.site.routes.serve(call))));
    let mut answers = Vec::new();
    let mut round = || {
        calls.retain_mut(|call| {
            poll(call)
                .map(|answer| answers.push(answer.status().as_u16()))
                .is_none()
        })
    };
    let slot = ready(broker.site.routes.auth().slot()).expect("a driver");
    round();
    drop(slot);
    (0..3).for_each(|_| round());
    assert_eq!((answers, broker.calls().len()), (vec![200, 500], 2));

    let response = broker.call("PUT", "file", &[], b"", reply(200, "{}"));
    assert_eq!(response.status().as_u16(), 403);
    assert!(seen(&response).1.contains("#budget-spent"), "{response:?}");
    assert!(broker.calls().is_empty());
}

/// Contract: the first call after the end of the access token refreshes it one time. A call during the refresh
/// gets `503` and can come again. A call that waits for the API holds no commit driver, so another call runs.
#[test]
fn an_expired_token_refreshes_one_time_and_a_slow_api_blocks_no_other_call() {
    let broker = Broker::new("broker-refresh", "GET", "");
    broker.site.advance(600);
    broker.host().delay = true;
    let mut first = Box::pin(broker.site.routes.serve(broker.request("GET", "invoices", &[], b"")));
    assert!(poll(&mut first).is_none());
    let busy = broker.call("GET", "invoices", &[], b"", reply(200, "{}"));
    assert_eq!(
        (busy.status().as_u16(), &busy.headers()["retry-after"]),
        (503, &"1".parse().expect("a value"))
    );
    assert!(broker.calls().is_empty());
    assert_eq!(seen(&poll(&mut first).expect("the first answer")), (200, "{}"));

    broker.host().delay = true;
    let mut slow = Box::pin(broker.site.routes.serve(broker.request("GET", "slow", &[], b"")));
    assert!(poll(&mut slow).is_none());
    assert_eq!(
        seen(&broker.call("GET", "invoices", &[], b"", reply(200, "{}"))),
        (200, "{}")
    );
    broker.host().reply = reply(200, "[]");
    assert_eq!(seen(&poll(&mut slow).expect("the slow answer")), (200, "[]"));
    let call = |target| format!("GET {API}/{target} [] DPoP token-2 ");
    assert_eq!(broker.calls(), ["invoices", "invoices", "slow"].map(call));
    assert_eq!(broker.host().refreshes, 1);
}

/// Contract: an agent calls the GitHub API with the connection of its owner, also after the end of each access
/// token. GitHub gives no ID token. Its reply names the scopes in its own order, with commas, and a refresh ends the
/// earlier refresh token. A link alone, and a reply that lacks a scope, connect nothing. Another person who connects the
/// same identity gets neither the account nor another session.
#[test]
fn an_agent_calls_github_with_a_connection_that_refreshes_both_tokens() {
    let mut broker = Broker::linked(GITHUB, "broker-github", "GET", "");
    assert!(!broker.host().start.contains("scope="));
    let connect_route = "/provider/connect";
    for scope in ["", "repo"] {
        let refused = broker.call("GET", "user", &[], b"", reply(200, "{}"));
        assert!(seen(&refused).1.contains("#provider-consent"), "{refused:?}");
        broker.host().scope = scope;
        assert_eq!(broker.connect(connect_route), StatusCode::FORBIDDEN);
    }
    broker.host().scope = "read:org,repo";
    assert_eq!(broker.connect(connect_route), StatusCode::OK);
    let asked = "&scope=repo+read%3Aorg+offline_access";
    assert!(broker.host().start.contains(asked), "{}", broker.host().start);

    for token in ["gho_4", "gho_5", "gho_6"] {
        let answer = broker.call("GET", "user/repos?page=2", &[], b"", reply(200, "[]"));
        assert_eq!(seen(&answer), (200, "[]"));
        let call = format!("GET https://api.github.com/user/repos?page=2 [] Bearer {token} ");
        assert_eq!(broker.calls(), [call]);
        broker.site.advance(300);
    }

    let (mut bob, _) = broker.site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    let refused = connect(&broker.site, &broker.provider, &mut bob, connect_route);
    let (_, session) = broker.site.send(&mut bob, "GET", "/session", b"");
    assert_eq!((refused, member(&session, "name")), (StatusCode::FORBIDDEN, "bob"));
}

/// Contract: an outage of the token endpoint keeps the connection. An agent gets `503`, and its call after a
/// minute works. When GitHub ends the refresh token, the first call asks for a new consent.
#[test]
fn a_connection_survives_an_outage_and_ends_with_its_refresh_token() {
    let mut broker = Broker::linked(GITHUB, "broker-outage", "GET", "");
    broker.host().scope = "repo,read:org";
    assert_eq!(broker.connect("/provider/connect"), StatusCode::OK);
    broker.site.advance(300);
    for (down, seconds, status) in [(true, 0, 503), (false, 59, 503), (false, 2, 200)] {
        broker.host().down = down;
        broker.site.advance(seconds);
        let answer = broker.call("GET", "user", &[], b"", reply(200, "{}"));
        assert_eq!(answer.status().as_u16(), status, "{answer:?}");
        assert_eq!(broker.calls().len(), usize::from(status == 200));
    }
    broker.site.advance(300);
    // GitHub gave a later refresh token to another party.
    broker.host().refreshes += 1;
    let ended = broker.call("GET", "user", &[], b"", reply(200, "{}"));
    assert!(seen(&ended).1.contains("#provider-consent"), "{ended:?}");
    assert!(broker.calls().is_empty());
}

/// Contract: a call that needs an approval reaches no provider before its owner approves it. The owner sees the
/// method, the address, the body, and the preference, which can turn an insert into an overwrite. The approval serves that
/// call one time, and a changed call waits for its own approval. The owner gets no request for a body that is not text, a
/// dot segment, or an ended connection.
#[test]
fn an_owner_approves_one_call_with_its_method_address_and_body() {
    let mut broker = Broker::new("broker-approval", "POST", r#","approval":true"#);
    let json = ("content-type", "application/json");
    let fields = [json, ("prefer", "resolution=merge-duplicates")];
    let text = "{\n\t\"amount\": 7\n}";
    let body = text.as_bytes();
    for (target, body) in [("refunds", &b"\xff"[..]), ("refunds/%2e%2e/admin", body)] {
        let refused = broker.call("POST", target, &[json], body, reply(201, "{}"));
        assert_eq!(seen(&refused), (403, r#"{"recovery":"refuse"}"#), "{target}");
    }

    let asked = |broker: &Broker, body| {
        let refused = Problem::of(&broker.call("POST", "refunds", &fields, body, reply(201, "{}")));
        assert!(broker.calls().is_empty());
        refused.as_ref().and_then(Problem::waiting).cloned()
    };
    let waiting = asked(&broker, body).expect("a request to the owner");
    let (alice, passkey, handle) = &mut broker.alice;
    let reviewed = broker.site.cards(alice, &waiting);
    for value in [
        r#""value":"POST""#,
        r#""value":"https://api.example/refunds""#,
        r#""value":"application/json""#,
        r#""value":"resolution=merge-duplicates""#,
        r#""kind":"lines","value":"{\n\t\"amount\": 7\n}""#,
    ] {
        assert!(reviewed.contains(value), "{value} is not in {reviewed}");
    }
    broker.site.approve(alice, (passkey, *handle), &reviewed);

    assert!(asked(&broker, br#"{"amount":8}"#).is_some(), "a changed call");
    assert_eq!(
        seen(&broker.call("POST", "refunds", &fields, body, reply(201, "{}"))),
        (201, "{}")
    );
    let call = format!("POST https://api.example/refunds {fields:?} DPoP token-1 {text}");
    assert_eq!(broker.calls(), [call]);
    assert!(asked(&broker, body).is_some(), "the approval served one call");
    broker.unlink();
    let ended = broker.call("POST", "refunds", &[json], body, reply(201, "{}"));
    assert!(seen(&ended).1.contains("#provider-consent"), "{ended:?}");
    assert!(broker.calls().is_empty());
}
