//! The agent journeys of the route set (D5): an agent that its owner approves and grants calls the site, and an OAuth
//! client that its owner approves gets a token that the site checks. Each ends when its grant ends.
// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../tests/passkey/authenticator.rs"]
#[expect(
    dead_code,
    reason = "the agent journeys use a part of the test authenticator of the core"
)]
mod authenticator;
#[path = "support/kept.rs"]
mod kept;
#[path = "../../tests/support/person.rs"]
mod person;
#[path = "support/provider.rs"]
mod provider;
#[path = "../../tests/support/thumbprint.rs"]
mod thumbprint;

use core::num::NonZeroUsize;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use authenticator::{Get, Passkey, Registration};
use http::{Request, StatusCode};
use kept::Kept;
use rsauthnz::account::Name;
use rsauthnz::agent::{self, DeviceCode};
use rsauthnz::approval;
use rsauthnz::auth::{self, Auth, DOCUMENT_FETCHES_MAX, DOCUMENTS_MAX, DocumentBody};
use rsauthnz::authz::{Permit, Policy, Requirements};
use rsauthnz::bridge::{Client, Format, Resource as BridgeResource, Scope};
use rsauthnz::cbor::{self, Value};
use rsauthnz::cli::{Call, Challenge};
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::ProofDraft;
use rsauthnz::crypto::{Algorithm, Primitive};
use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};
use rsauthnz::grant;
use rsauthnz::httpsig::LIFETIME_DEFAULT;
use rsauthnz::id::{Action, AuthorityVersion, Id, Kind, Resource};
use rsauthnz::jose;
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::local::enroll::CliId;
use rsauthnz::retire::{self, Retirement};
use rsauthnz::session::Access;
use rsauthnz::store::driver::Driver;
use rsauthnz::store::{Capacity, Profile, Store as _};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{OperationId, Recover as _, Recovery};
use rsauthnz_conformance::memory::{self, Memory, Schedule};
use rsauthnz_conformance::suite::{Fault, Subject as _};
use rsauthnz_http::{Problem, ProblemKind, Routes, add_signature, signature_draft};
use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey};

const ORIGIN: &str = "https://app.example";
const RP_ID: &str = "app.example";
const START: u64 = 1_800_000_000;
/// The MCP endpoint of the site: the resource of the bridge whose audience is the site.
const MCP: &str = "https://app.example/mcp";
const CLIENT: &str = "mcp-client";
const REDIRECT: &str = "https://client.example/callback";
/// The PKCE pair of RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const LOOPBACK: &str = "http://127.0.0.1:4711/callback";

/// The output of a future of the memory binding, which is ready at its first poll.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

/// What the client of a refused request learns.
fn kind<T>(result: Result<T, Problem>) -> Result<T, ProblemKind> {
    result.map_err(|problem| problem.kind())
}

/// The request of `browser` of `method` `path` with `body` from a page of the site, with its session cookie.
fn page(browser: &Browser, method: &str, path: &str, body: &[u8]) -> Request<Vec<u8>> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json");
    if let Some(cookie) = &browser.0 {
        request = request.header("cookie", format!("__Host-session={cookie}"));
    }
    request.body(body.to_vec()).expect("a request")
}

/// The request with the bearer token `token` at the resource `MCP`.
fn bearing(token: &str) -> Request<Vec<u8>> {
    let request = Request::get(MCP).header("authorization", format!("Bearer {token}"));
    request.body(Vec::new()).expect("a request")
}

/// The identifier of the text form `namespace:value`.
fn id<K: Kind>(text: &str) -> Id<K> {
    text.parse().expect("an identifier")
}

/// The bytes of the base64url text `text`.
fn decoded(text: &str) -> Vec<u8> {
    let mut bytes = vec![0; Url.decoded_len(text.as_bytes()).expect("base64url")];
    Url.decode(text.as_bytes(), &mut bytes).expect("base64url");
    bytes
}

/// The base64url text of `bytes`.
fn base64url(bytes: &[u8]) -> String {
    let mut out = vec![0; Url.encoded_len(bytes.len()).expect("a short value")];
    Url.encode(bytes, &mut out).expect("an encode");
    String::from_utf8(out).expect("base64url text")
}

/// The form encoding of `text`.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

/// The string member `name` of the JSON text `json`, which holds no escape in it.
fn member<'a>(json: &'a str, name: &str) -> &'a str {
    let (_, rest) = json.split_once(&format!(r#""{name}":""#)).expect("the member");
    rest.split_once('"').expect("the end of the member").0
}

/// Each change of an agent in the activity `json`, as its action and the name of the agent, in the order of that text.
fn agent_changes(json: &str) -> Vec<String> {
    let items = json.split(r#"{"key":""#).skip(1);
    let items = items.filter(|item| !item.contains(r#""agent":null"#));
    let mut changes: Vec<_> = items
        .map(|item| format!("{} of {}", member(item, "action"), member(item, "name")))
        .collect();
    changes.sort_unstable();
    changes
}

/// The value of the parameter `name` of the query of the address `location`.
fn parameter<'a>(location: &'a str, name: &str) -> &'a str {
    let (_, query) = location.split_once('?').expect("a query");
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .expect("the parameter")
}

/// The authorization policy of the site: each human holds `test:doc.read` on `test:doc-1` and `test:tag.move` on
/// `test:tag-1`, which a short secret serves too, and may retire an algorithm or rotate the issuer key of the site within
/// 30 seconds of a sign-in.
struct Docs {
    version: AuthorityVersion,
}

impl Policy for Docs {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn resolve(&self, request: &rsauthnz::authz::Request<'_>) -> Option<Permit> {
        let named = (request.action.value(), request.resource.value());
        let own =
            request.action.namespace() == "test" && matches!(named, ("doc.read", "doc-1") | ("tag.move", "tag-1"));
        let operator = *request.action == retire::action() || *request.action == auth::issuer::action();
        let retire = operator && *request.resource == auth::invite_resource();
        let max_age = Duration::from_secs(if retire { 30 } else { 24 * 60 * 60 });
        (own || retire).then(|| Permit {
            requires: Requirements {
                max_age,
                ..Requirements::PASSKEY
            },
            expires: Duration::from_secs(START + 365 * 24 * 60 * 60),
            secret: own,
            ..request.permit(&self.version)
        })
    }
}

/// A composite key pair of an agent.
struct AgentKey {
    public: [u8; 2017],
    secret: MlDsa65EcdsaP256SecretKey,
}

impl AgentKey {
    fn new(seed: u8) -> Self {
        let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
            let _: () = out.fill(seed);
            Ok(())
        })
        .expect("a key pair");
        Self {
            public: public.to_bytes(),
            secret,
        }
    }

    fn trusted(&self) -> TrustedKey {
        let key = Key {
            kid: None,
            alg: None,
            public: PublicKey::MlDsa65EcdsaP256(&self.public),
        };
        TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key).expect("a composite key")
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.secret.sign_deterministic(message, &[]).expect("a signature");
        signature.as_bytes().to_vec()
    }
}

/// The clock of a site at `seconds` since the Unix epoch, with a bound of one second.
fn clock(seconds: &Arc<AtomicU64>) -> impl Fn() -> Reading + Clone + Send + Sync + 'static {
    let seconds = Arc::clone(seconds);
    move || {
        Reading::new(
            Duration::from_secs(seconds.load(Ordering::SeqCst)),
            Some(Duration::from_secs(1)),
            ReadingSource::Caller,
        )
    }
}

/// The builder of the site with the root generator of `seed`: the policy, the issuer key in `issuer`, and a bridge
/// whose resource `MCP` is the site.
fn builder(seed: u8, issuer: impl Custody + 'static) -> auth::Builder {
    let version = AuthorityVersion::new(auth::authority(), &[1]).expect("a version");
    let build = Auth::builder(ORIGIN, "Example")
        .random(ChaCha20Rng::from_seed([seed; 32]))
        .authorization(Docs { version })
        .issuer(issuer);
    bridged(build, MCP, Format::Native)
}

/// The builder `build` with a bridge whose resource `uri` takes tokens of `format`.
fn bridged(build: auth::Builder, uri: &str, format: Format) -> auth::Builder {
    let client = Client {
        id: CLIENT.into(),
        name: "An MCP client".into(),
        redirects: vec![REDIRECT.into()],
        jwks: None,
    };
    let resource = BridgeResource {
        uri: uri.into(),
        audience: auth::audience(),
        format,
    };
    let scope = Scope {
        name: "doc.read".into(),
        action: id("test:doc.read"),
    };
    build.bridge(vec![client], vec![resource], vec![scope])
}

/// The directory of the custody of the site `name` of this process.
fn directory(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rsauthnz-http-{name}-{}", std::process::id()))
}

/// The site: an `Auth` with the policy, an issuer key, and a bridge whose resource `MCP` is the site.
struct Site {
    routes: Routes<Memory>,
    seconds: Arc<AtomicU64>,
    dir: std::path::PathBuf,
}

/// A browser: the session cookie that the site gave it.
#[derive(Default)]
struct Browser(Option<String>);

impl Site {
    fn new(name: &str) -> Self {
        Self::with(name, |build| build)
    }

    /// The site, with the values of `more` in its builder.
    fn with(name: &str, more: impl FnOnce(auth::Builder) -> auth::Builder) -> Self {
        Self::on(Memory::new(Schedule::None), name, more)
    }

    /// The site of [`Self::with`] on the empty store `store`.
    fn on(store: Memory, name: &str, more: impl FnOnce(auth::Builder) -> auth::Builder) -> Self {
        let dir = directory(name);
        std::fs::create_dir(&dir).expect("a directory");
        let seconds = Arc::new(AtomicU64::new(START));
        let custody = Arc::new(FileCustody::open(&dir, Isolation::User).expect("a custody"));
        let store = store.with_clock(Arc::new(clock(&seconds)));
        let build = more(builder(1, Arc::clone(&custody))).build(store, &*custody, clock(&seconds));
        let routes = Routes::new(ready(build).expect("an auth")).expect("the routes");
        // The first sign-in challenge comes after the replay floor of the start.
        seconds.fetch_add(10, Ordering::SeqCst);
        Self { routes, seconds, dir }
    }

    /// Another server of the site, on its store and its custody, with the root generator of `seed`.
    fn peer(&self, seed: u8, more: impl FnOnce(auth::Builder) -> auth::Builder) -> Self {
        let custody = Arc::new(FileCustody::open(&self.dir, Isolation::User).expect("the custody of the site"));
        let build = more(builder(seed, Arc::clone(&custody)));
        let build = build.build(self.routes.auth().store(), &*custody, clock(&self.seconds));
        Self {
            routes: Routes::new(ready(build).expect("a server")).expect("the routes"),
            seconds: Arc::clone(&self.seconds),
            dir: self.dir.clone(),
        }
    }

    /// A server of the site after a restore of its store from `snapshot`.
    fn restored(&self, snapshot: &memory::Snapshot, more: impl FnOnce(auth::Builder) -> auth::Builder) -> Self {
        let mut store = self.routes.auth().store();
        store.restore(snapshot);
        ready(Auth::builder(ORIGIN, "Example").restore(&mut store, self.now())).expect("the restore");
        self.peer(3, more)
    }

    /// The site of a move of this site to a new store, whose custody keeps the site secret in the directory of `name`,
    /// and whose custody of the issuer key is the custody that `issuer` opens in that directory.
    fn moved<C: Custody + Send + Sync + 'static>(
        &self,
        name: &str,
        issuer: impl FnOnce(&std::path::Path) -> C,
        more: impl FnOnce(auth::Builder) -> auth::Builder,
    ) -> Self {
        let dir = directory(name);
        std::fs::create_dir(&dir).expect("a directory");
        let custody = Arc::new(FileCustody::open(&dir, Isolation::User).expect("a custody"));
        let with = KeyId::from_bytes([4; 16]);
        let recipient = ready(custody.recipient(with, &mut ChaCha20Rng::from_seed([5; 32]))).expect("a recipient");
        let source = FileCustody::open(&self.dir, Isolation::User).expect("the custody of the site");
        let mut export = ready(self.routes.auth().export(&recipient, &source)).expect("the cut-over");
        let mut stream = Vec::new();
        while let Some(part) = ready(export.next()).expect("a part of the stream") {
            stream.extend(part);
        }
        let pin = export.fingerprint();
        drop(export);
        self.advance(10);
        let store = Memory::new(Schedule::None).with_clock(Arc::new(clock(&self.seconds)));
        // No server of the source has this seed, so no operation of one repeats.
        let mut import = more(builder(6, issuer(&dir))).import(store, &*custody, with, pin);
        ready(import.read(&stream)).expect("the import takes the stream");
        let (auth, _) = ready(import.finish(clock(&self.seconds))).expect("the destination");
        let routes = Routes::new(auth).expect("the routes");
        // Each signature of an agent comes after the replay floor of the activation, the skew of an agent, and twice
        // the bound.
        self.advance(60);
        Self {
            routes,
            seconds: Arc::clone(&self.seconds),
            dir,
        }
    }

    fn now(&self) -> Reading {
        self.routes.auth().now()
    }

    fn advance(&self, seconds: u64) {
        self.seconds.fetch_add(seconds, Ordering::SeqCst);
    }

    /// The response to `browser` of `method` `path` with `body` from a page of the site. The browser keeps the cookie.
    fn send(&self, browser: &mut Browser, method: &str, path: &str, body: &[u8]) -> (StatusCode, String) {
        let response = ready(self.routes.serve(page(browser, method, path, body)));
        if let Some(set) = response.headers().get("set-cookie") {
            let set = set.to_str().expect("a cookie");
            let value = set
                .strip_prefix("__Host-session=")
                .and_then(|rest| rest.split_once(';'));
            browser.0 = value
                .map(|(value, _)| value.to_owned())
                .filter(|_| !set.contains("Max-Age=0"));
        }
        let status = response.status();
        (status, String::from_utf8(response.into_body()).expect("text"))
    }

    /// The body of the accepted request of a page.
    fn post(&self, browser: &mut Browser, path: &str, body: &[u8]) -> String {
        let (status, text) = self.send(browser, "POST", path, body);
        assert_eq!(status, StatusCode::OK, "{path} gives {text}");
        text
    }

    /// The answer of a revocation or a stop: `200`, or `202` within 300 s of the start of the memory store, which can
    /// have lost an open hold.
    fn revoke(&self, browser: &mut Browser, path: &str, body: &[u8]) -> String {
        let (status, text) = self.send(browser, "POST", path, body);
        assert!(
            matches!(status, StatusCode::OK | StatusCode::ACCEPTED),
            "{path} gives {text}"
        );
        text
    }

    /// The response of the client that is no browser to a `POST` of `body` with the media type `media` to `path`.
    fn machine(&self, path: &str, media: &str, body: &[u8]) -> (StatusCode, String) {
        self.machine_with(path, media, body, &[])
    }

    /// The response of [`Self::machine`] for a request with the fields `fields` too.
    fn machine_with(&self, path: &str, media: &str, body: &[u8], fields: &[(&str, &str)]) -> (StatusCode, String) {
        let mut request = Request::post(path).header("content-type", media);
        for (name, value) in fields {
            request = request.header(*name, *value);
        }
        let request = request.body(body.to_vec()).expect("a request");
        let response = ready(self.routes.serve(request));
        let status = response.status();
        (status, String::from_utf8(response.into_body()).expect("text"))
    }

    /// A browser that signs up `name` with `passkey` and signs in, with the user handle of the account.
    fn signed_in(&self, name: &str, passkey: &Passkey) -> (Browser, [u8; 32]) {
        let mut browser = Browser::default();
        let body = format!(r#"{{"name":"{name}"}}"#);
        let options = self.post(&mut browser, "/sign-up/options", body.as_bytes());
        let json = Registration::new(passkey, RP_ID, ORIGIN, authenticator::challenge(options.as_bytes())).json();
        self.post(&mut browser, "/sign-up/finish", &json);
        let handle = self.handle(name);
        self.sign_in(&mut browser, passkey, handle);
        (browser, handle)
    }

    /// The user handle of the account with the name `name`.
    fn handle(&self, name: &str) -> [u8; 32] {
        let auth = self.routes.auth();
        let account = ready(
            auth.relying_party()
                .find(&mut auth.store(), &Name::new(name).expect("a name")),
        );
        account.expect("a read").expect("the account").handle().to_bytes()
    }

    /// Signs in with `passkey` of the account with the user handle `handle`.
    fn sign_in(&self, browser: &mut Browser, passkey: &Passkey, handle: [u8; 32]) {
        let options = self.post(browser, "/sign-in/options", b"{}");
        let challenge = authenticator::challenge(options.as_bytes());
        let json = Get::new(passkey, RP_ID, ORIGIN, challenge, handle).json();
        self.post(browser, "/sign-in/finish", &json);
    }

    /// The answer to the credential request of the agent `agent` with the key `key` and a nonce of the byte `nonce`.
    fn credential(&self, key: &AgentKey, agent: &str, nonce: u8) -> (StatusCode, String) {
        let body = self.credential_body(key, agent, nonce);
        self.machine("/agents/credential", "application/json", body.as_bytes())
    }

    /// The body of the credential request of [`Self::credential`].
    fn credential_body(&self, key: &AgentKey, agent: &str, nonce: u8) -> String {
        let audience = auth::audience();
        let statement = grant::statement(&auth::authority(), &id(agent), &audience, None);
        let (nonce, proof) = self.proved(key, &statement, nonce);
        format!(
            r#"{{"agent":"{agent}","key":"{}","audience":"{audience}","nonce":"{nonce}","proof":"{proof}"}}"#,
            base64url(&key.public)
        )
    }

    /// The proof of the statement `statement` with `key` and a nonce of the byte `nonce`, and the nonce, each in
    /// base64url.
    fn proved(&self, key: &AgentKey, statement: &[u8], nonce: u8) -> (String, String) {
        let nonce = [nonce; 32];
        let draft =
            ProofDraft::new(&key.trusted(), statement, &auth::audience(), &nonce, self.now()).expect("a proof draft");
        let signature = key.sign(&draft.to_be_signed());
        let proof = draft
            .finish(&signature, &mut SignatureBudget::new(&Limits::default()))
            .expect("a proof");
        (base64url(&nonce), base64url(&proof))
    }

    /// The body of the enrollment of a child with `child` and the read of `test:doc-1`, with the mark `approval`, by the
    /// agent `parent` of `key`, with a nonce of the byte `nonce`.
    fn child_body(
        &self,
        key: &AgentKey,
        parent: &str,
        child: &AgentKey,
        approval: grant::Approval,
        nonce: u8,
    ) -> String {
        let permissions = [grant::Permission {
            resource: id("test:doc-1"),
            action: id("test:doc.read"),
            approval,
            budget: None,
        }];
        let (audiences, deadline) = ([auth::audience()], START + 3_600);
        let draft = grant::Draft {
            audiences: &audiences,
            permissions: &permissions,
            deadline: Duration::from_secs(deadline),
            allowance: None,
        };
        let statement = agent::child_statement(&auth::authority(), &id(parent), &child.public, "worker", &draft);
        let (nonce, proof) = self.proved(key, &statement, nonce);
        format!(
            r#"{{"agent":"{parent}","key":"{}","child_key":"{}","name":"worker","deadline":{deadline},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read","approval":{}}}],"nonce":"{nonce}","proof":"{proof}"}}"#,
            base64url(&key.public),
            base64url(&child.public),
            approval == grant::Approval::Required
        )
    }

    /// The body of the end of the child `child` by the agent `parent` of `key`, with a nonce of the byte `nonce`.
    fn end_body(&self, key: &AgentKey, parent: &str, child: &str, nonce: u8) -> String {
        let statement = agent::end_statement(&auth::authority(), &id(parent), &id(child));
        let (nonce, proof) = self.proved(key, &statement, nonce);
        format!(
            r#"{{"agent":"{parent}","key":"{}","child":"{child}","nonce":"{nonce}","proof":"{proof}"}}"#,
            base64url(&key.public)
        )
    }

    /// The body of the grant request of the agent `agent` for the read and the write of `test:doc-1` until an hour after
    /// the start, proved with `key` and a nonce of the byte `nonce`.
    fn ask_body(&self, key: &AgentKey, agent: &str, nonce: u8) -> String {
        let permission = |action: &str| grant::Permission {
            resource: id("test:doc-1"),
            action: id(action),
            approval: grant::Approval::NotRequired,
            budget: None,
        };
        let (audiences, permissions) = (
            [auth::audience()],
            [permission("test:doc.read"), permission("test:doc.write")],
        );
        let draft = grant::Draft {
            audiences: &audiences,
            permissions: &permissions,
            deadline: Duration::from_secs(START + 3_600),
            allowance: None,
        };
        let statement = approval::ask_statement(&auth::authority(), &id(agent), &draft, "Triage the docs");
        let (nonce, proof) = self.proved(key, &statement, nonce);
        format!(
            r#"{{"agent":"{agent}","key":"{}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}},{{"resource":"test:doc-1","action":"test:doc.write"}}],"reason":"Triage the docs","nonce":"{nonce}","proof":"{proof}"}}"#,
            base64url(&key.public),
            START + 3_600
        )
    }

    /// The agent of `key`, which the owner of `browser` approves on the loopback route and grants the permission items
    /// `permissions` until an hour after the start, and the bytes of its credential.
    fn granted(&self, browser: &mut Browser, key: &AgentKey, permissions: &str) -> (String, Vec<u8>) {
        let enroll = format!(
            r#"{{"name":"build-agent","key":"{}","loopback":"{LOOPBACK}"}}"#,
            base64url(&key.public)
        );
        let (status, started) = self.machine("/agents/enroll", "application/json", enroll.as_bytes());
        assert_eq!(status, StatusCode::OK, "{started}");
        let (agent, code, device) = (
            member(&started, "agent"),
            member(&started, "user_code"),
            member(&started, "device_code"),
        );
        assert_eq!(member(&started, "verification_uri"), "https://app.example/agent");
        let shown = self.post(browser, "/agents/request", format!(r#"{{"code":"{code}"}}"#).as_bytes());
        assert_eq!(
            (member(&shown, "agent"), member(&shown, "name")),
            (agent, "build-agent")
        );
        let approve = format!(r#"{{"code":"{code}","accountId":"{}"}}"#, member(&shown, "accountId"));
        let approved = self.post(browser, "/agents/approve", approve.as_bytes());
        let redirect = parameter(member(&approved, "redirect"), "code");
        let finish = format!(r#"{{"user_code":"{code}","device_code":"{device}","redirect_code":"{redirect}"}}"#);
        let (status, finished) = self.machine("/agents/finish", "application/json", finish.as_bytes());
        assert_eq!((status, finished.as_str()), (StatusCode::OK, "{}"));
        let credential = self.grant(browser, key, agent, permissions, 5);
        (agent.to_owned(), credential)
    }

    /// The bytes of the credential of `agent` with the key `key` and a nonce of the byte `nonce`, after its owner, of
    /// `browser`, grants it the permission items `permissions` until an hour after the start.
    fn grant(&self, browser: &mut Browser, key: &AgentKey, agent: &str, permissions: &str, nonce: u8) -> Vec<u8> {
        let deadline = START + 3_600;
        let draft = format!(r#"{{"agent":"{agent}","deadline":{deadline},"permissions":[{permissions}]}}"#);
        let granted = self.post(browser, "/grants", draft.as_bytes());
        assert!(granted.contains(r#""action":"test:doc.read""#), "{granted}");

        let (status, released) = self.credential(key, agent, nonce);
        assert_eq!(status, StatusCode::OK, "{released}");
        decoded(member(&released, "credential"))
    }

    /// Rotates `agent` of the generation `generation` from the first key of `keys` to the second one.
    fn rotated(&self, agent: &str, keys: [&AgentKey; 2], generation: u64) {
        let [key, next] = keys;
        let statement = agent::Rotation::statement(&id(agent), &key.public, &next.public, generation);
        let [old, new] = keys.map(|key| base64url(&key.sign(&statement)));
        let rotation = format!(
            r#"{{"agent":"{agent}","old_key":"{}","new_key":"{}","old_signature":"{old}","new_signature":"{new}"}}"#,
            base64url(&key.public),
            base64url(&next.public)
        );
        let (status, rotated) = self.machine("/agents/rotate", "application/json", rotation.as_bytes());
        assert_eq!(status, StatusCode::OK, "{rotated}");
    }

    /// `request`, signed by the agent key `key` with its credential `credential` and a nonce of the byte `nonce`.
    fn signed(&self, key: &AgentKey, credential: &[u8], mut request: Request<Vec<u8>>, nonce: u8) -> Request<Vec<u8>> {
        let draft = signature_draft(
            &key.trusted(),
            credential,
            &request,
            &[nonce; 16],
            LIFETIME_DEFAULT,
            self.now(),
        );
        let draft = draft.expect("a signature draft");
        let signature = key.sign(draft.to_be_signed());
        let signed = draft
            .finish(&signature, &mut SignatureBudget::new(&Limits::default()))
            .expect("the fields");
        add_signature(request.headers_mut(), &signed);
        request
    }

    /// The answer to the JSON `body` at `path`, which the agent with `key` and `credential` signs with a nonce of the
    /// byte `nonce`.
    fn signed_post(
        &self,
        key: &AgentKey,
        credential: &[u8],
        path: &str,
        body: String,
        nonce: u8,
    ) -> (StatusCode, String) {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .body(body.into_bytes())
            .expect("a request");
        let response = ready(self.routes.serve(self.signed(key, credential, request, nonce)));
        let status = response.status();
        (status, String::from_utf8(response.into_body()).expect("text"))
    }

    /// The scope of the request `request` of an agent for the read of `test:doc-1`.
    fn agent(&self, request: &Request<Vec<u8>>) -> Result<(), ProblemKind> {
        let (action, resource) = (id::<Action>("test:doc.read"), id::<Resource>("test:doc-1"));
        kind(ready(self.routes.agent(request, &[(&action, &resource)]))).map(|_| ())
    }

    /// The access token of the client `CLIENT` at `resource` for the read of `test:doc-1`, which the owner of `browser`
    /// approves.
    fn bearer(&self, browser: &mut Browser, resource: &str) -> String {
        let form = self.token_form(browser, resource);
        let (status, issued) = self.machine("/oauth/token", "application/x-www-form-urlencoded", form.as_bytes());
        assert_eq!(status, StatusCode::OK, "{issued}");
        member(&issued, "access_token").to_owned()
    }

    /// The form of the token request of [`Self::bearer`], with the code of the approval of the owner of `browser`.
    fn token_form(&self, browser: &mut Browser, resource: &str) -> String {
        let resource = encode(resource);
        let query = format!(
            "?response_type=code&client_id={CLIENT}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
             &code_challenge_method=S256&resource={resource}&scope=doc.read",
            encode(REDIRECT)
        );
        let approve = format!(
            r#"{{"query":"{query}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
            START + 3_600
        );
        let approved = self.post(browser, "/oauth/approve", approve.as_bytes());
        format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={CLIENT}&code_verifier={VERIFIER}&resource={resource}",
            parameter(member(&approved, "redirect"), "code"),
            encode(REDIRECT)
        )
    }

    /// The binding and the credential of a CLI with the key `key`, which the signed-in owner of `browser` approves.
    fn cli(&self, browser: &Browser, key: &AgentKey) -> (CliId, Vec<u8>) {
        let auth = self.routes.auth();
        let access = access(self, browser);
        let (code, device) = ready(auth.cli_enroll(&key.public, "laptop", None)).expect("a CLI request");
        ready(auth.cli_request(&access, &code)).expect("the review of the request");
        ready(auth.cli_approve(&access, &code)).expect("the approval");
        let device = DeviceCode::from_bytes((*device).try_into().expect("a device code of 32 bytes"));
        let polled = ready(auth.cli_poll(&code, &device, None)).expect("a poll");
        let (id, _) = polled.expect("the approved CLI");
        let credential = ready(auth.cli_finish(&code, &device, None, &id.account)).expect("the credential");
        (id, credential)
    }

    /// The admission of one call of the CLI `id` with the key `key` and its credential `credential`.
    fn call(&self, id: &CliId, key: &AgentKey, credential: &[u8]) -> Result<(), auth::Error<memory::Error>> {
        let (call, proof) = self.cli_call(id, key, credential, &Value::Text("status"))?;
        ready(self.routes.auth().admit_cli(credential, &proof, &call)).map(|_| ())
    }

    /// The call of the request `request` by the CLI `id`, and the proof of its key `key`.
    fn cli_call(
        &self,
        id: &CliId,
        key: &AgentKey,
        credential: &[u8],
        request: &Value<'_>,
    ) -> Result<(Call, Vec<u8>), auth::Error<memory::Error>> {
        let challenge = ready(self.routes.auth().cli_challenge(id, &key.public))?;
        let challenge = Challenge::from_bytes(challenge.try_into().expect("a challenge of 32 bytes"));
        let operation = OperationId::new(b"status").expect("an operation");
        let call = Call::new(challenge, operation, request, Limits::default()).expect("a call");
        let draft = ProofDraft::new(
            &key.trusted(),
            credential,
            &auth::audience(),
            call.binding(),
            self.now(),
        );
        let draft = draft.expect("a proof draft");
        let signature = key.sign(&draft.to_be_signed());
        let proof = draft
            .finish(&signature, &mut SignatureBudget::new(&Limits::default()))
            .expect("a proof");
        Ok((call, proof))
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.dir);
    }
}

/// Contract: the proof of a CLI call names its route and its input. The call refuses at another route and with another
/// input, and these refusals consume nothing. Then it serves one time at its own route.
#[test]
fn the_call_of_a_cli_serves_once_and_only_at_the_route_that_it_names() {
    let site = Site::new("cli-route");
    let (browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let laptop = AgentKey::new(12);
    let (cli, credential) = site.cli(&browser, &laptop);
    let signed = Value::Array(vec![Value::Text("/deploy"), Value::Text("staging")]);
    let (call, proof) = site.cli_call(&cli, &laptop, &credential, &signed).expect("a challenge");
    let challenge = call.challenge().to_bytes();
    let send = |path: &str, input: &str| {
        let body = Value::Array(vec![
            Value::Bytes(&credential),
            Value::Bytes(&proof),
            Value::Bytes(&challenge),
            Value::Bytes(call.operation().as_bytes()),
            Value::Text(input),
        ]);
        let request = Request::post(format!("{ORIGIN}{path}"))
            .header("content-type", "application/cbor")
            .body(cbor::encode(&body, Limits::default()).expect("a body"))
            .expect("a request");
        kind(ready(site.routes.cli(&request))).map(|(admitted, _)| admitted.subject().clone())
    };
    assert!(send("/delete", "staging").is_err(), "another route");
    assert!(send("/deploy", "production").is_err(), "another input");
    assert_eq!(send("/deploy", "staging"), Ok(cli.account));
    assert!(send("/deploy", "staging").is_err(), "a call serves once");
}

/// Contract: a signed request of an agent whose replay share holds only live records gets `503` with `Retry-After: 1`,
/// so the agent signs again later. When a record of the share has ended, the next request takes its room, with no
/// expiry pass.
#[test]
fn a_signed_request_at_a_full_replay_share_waits_until_a_record_of_the_share_ends() {
    let site = Site::new("full-share");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let permissions = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let (_, credential) = site.granted(&mut browser, &key, permissions);
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let _one = site.routes.auth().store().with_capacity(Capacity {
        records_max: 16,
        share_max: 1,
        shards: NonZeroUsize::MIN,
    });
    let signed = |nonce: u8| {
        let request = Request::get("https://app.example/docs/doc-1")
            .body(Vec::new())
            .expect("a request");
        site.signed(&key, &credential, request, nonce)
    };
    assert_eq!(site.agent(&signed(1)), Ok(()));
    let refused = site.agent(&signed(2)).expect_err("a full share");
    let response = Problem::from(refused).response(site.routes.site());
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "1");
    // The record of the first signature ends 92 seconds after its creation: its expiry after 60 seconds, the skew of an
    // agent (30 seconds), and twice the bound of the clock. It has ended when the earliest time of the clock of the
    // store, one bound before its estimate, is after that end.
    site.advance(94);
    assert_eq!(
        site.agent(&signed(3)),
        Ok(()),
        "the next request takes the room of the ended record"
    );
}

/// Contract: an agent that its owner approves on the loopback route and grants calls the site with signed requests.
/// A signature serves once, a request with no credential gets the challenge, and after the owner revokes the grant
/// the next request refuses, and so does the next part of a response that runs. The list of the owner gives the last use as the start of its window of 5 minutes. A check
/// waits for no driver, so an application that holds the only slot can check an agent.
#[test]
fn an_agent_that_its_owner_approves_and_grants_calls_the_site_until_the_owner_revokes_the_grant() {
    let site = Site::new("agents");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let permissions = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let (agent, credential) = site.granted(&mut browser, &key, permissions);
    let agent = agent.as_str();

    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let signed = |nonce: u8| {
        let request = Request::get("https://app.example/docs/doc-1")
            .body(Vec::new())
            .expect("a request");
        site.signed(&key, &credential, request, nonce)
    };
    let first = signed(1);
    let (action, resource) = (id::<Action>("test:doc.read"), id::<Resource>("test:doc-1"));
    let auth = site.routes.auth();
    let slot = ready(auth.slot()).expect("the only slot");
    let scope = ready(site.routes.agent(&first, &[(&action, &resource)])).expect("a scope");
    drop(slot);
    assert_eq!(ready(auth.agent_enforce(&scope, &action, &resource)), Ok(()));
    assert!(site.agent(&first).is_err(), "a signature serves once");
    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    assert!(list.contains(r#""lastUse":null"#), "{list}");
    assert_eq!(site.agent(&signed(2)), Ok(()));
    let bare = Request::get("https://app.example/docs/doc-1")
        .body(Vec::new())
        .expect("a request");
    let refused = site.agent(&bare).expect_err("no credential");
    let response = Problem::from(refused).response(site.routes.site());
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response.headers()["www-authenticate"].to_str().expect("a challenge");
    assert!(
        challenge.contains("https://app.example/.well-known/oauth-protected-resource/mcp"),
        "{challenge}"
    );

    let (status, list) = site.send(&mut browser, "GET", "/agents", b"");
    assert_eq!(status, StatusCode::OK);
    let revision = format!(r#""revision":"{}""#, scope.revision());
    let used = format!(r#""lastUse":{}"#, site.now().estimate().as_secs() / 300 * 300);
    assert!(
        list.contains(agent) && list.contains(&revision) && list.contains(&used),
        "{list}"
    );
    site.revoke(
        &mut browser,
        "/grants/revoke",
        format!(r#"{{"agent":"{agent}"}}"#).as_bytes(),
    );
    assert!(
        site.agent(&signed(3)).is_err(),
        "the revoked grant refuses the next request"
    );
    let ended = auth::Error::Grant(grant::Error::NoGrant);
    assert_eq!(ready(auth.agent_enforce(&scope, &action, &resource)), Err(ended));
    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    assert!(
        list.contains(agent) && list.contains(r#""grant":null"#),
        "the agent stays with no access: {list}"
    );
}

/// A policy under which each human holds each action on each resource.
struct Everything(AuthorityVersion);

impl Policy for Everything {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &rsauthnz::authz::Request<'_>) -> Option<Permit> {
        Some(request.permit(&self.0))
    }
}

/// Contract: the page gives each agent of its owner, also when each grant has the most permissions of a grant and a
/// budget on each one.
#[test]
fn an_owner_sees_each_agent_when_the_grants_are_large() {
    let version = AuthorityVersion::new(auth::authority(), &[1]).expect("a version");
    let site = Site::with("large-grants", |build| build.authorization(Everything(version)));
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let permissions: Vec<String> = (0..Limits::default().permissions)
        .map(|at| {
            format!(
                r#"{{"resource":"test:project-{at}/documents","action":"test:doc.read","budget":{{"unit":"iso4217:EUR","limit":100000}}}}"#
            )
        })
        .collect();
    let permissions = permissions.join(",");
    let agents: Vec<String> = (10..18)
        .map(|seed| site.granted(&mut alice, &AgentKey::new(seed), &permissions).0)
        .collect();

    let (status, listed) = site.send(&mut alice, "GET", "/agents", b"");
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(agents.iter().all(|agent| listed.contains(agent)), "{listed}");
}

/// Contract: a remote agent pairs with a code that its owner makes on the page, once. The page lists the new agent with
/// no access, and its credential request refuses until its owner grants it. An agent-shown code refuses, because the
/// site did not turn it on.
#[test]
fn a_remote_agent_pairs_with_the_code_of_its_owner_and_has_no_access_until_a_grant() {
    let site = Site::new("pairing");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let shown = format!(r#"{{"name":"build-agent","key":"{}"}}"#, base64url(&key.public));
    let (status, _) = site.machine("/agents/enroll", "application/json", shown.as_bytes());
    assert_eq!(status, StatusCode::FORBIDDEN, "an agent-shown code refuses");

    let offered = site.post(&mut browser, "/agents/offer", b"{}");
    let code = member(&offered, "code");
    let body = format!(
        r#"{{"code":"{code}","key":"{}","name":"build-agent"}}"#,
        base64url(&key.public)
    );
    let (status, paired) = site.machine("/agents/pair", "application/json", body.as_bytes());
    assert_eq!(status, StatusCode::OK, "{paired}");
    let agent = member(&paired, "agent");
    let (status, _) = site.machine("/agents/pair", "application/json", body.as_bytes());
    assert_eq!(status, StatusCode::CONFLICT, "a code pairs once");
    let (status, looked) = site.machine("/agents/paired", "application/json", body.as_bytes());
    assert_eq!((status, member(&looked, "agent")), (StatusCode::OK, agent));

    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    let new = format!(r#"{{"agent":"{agent}","workload":null,"name":"build-agent""#);
    let access = r#""route":"pairing","created":"#;
    assert!(
        [new.as_str(), access, r#""grant":null"#]
            .iter()
            .all(|part| list.contains(part)),
        "{list}"
    );
    assert_eq!(
        site.credential(&key, agent, 1).0,
        StatusCode::FORBIDDEN,
        "no access before a grant"
    );
    let draft = format!(
        r#"{{"agent":"{agent}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
        START + 3_600
    );
    site.post(&mut browser, "/grants", draft.as_bytes());
    assert_eq!(site.credential(&key, agent, 2).0, StatusCode::OK);
}

/// Contract: an agent with no grant asks its owner for a grant with a reason, and it gets no credential before the
/// approval. A second send of the request after a lost response is the same request, and a request with another key
/// refuses. The review shows what the owner holds, and the approval grants only that, and nothing outside the request.
/// Then the agent gets a credential.
#[test]
fn an_agent_with_no_grant_asks_its_owner_and_gets_only_what_the_owner_holds() {
    let site = Site::new("ask");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let offered = site.post(&mut browser, "/agents/offer", b"{}");
    let code = member(&offered, "code");
    let pair = format!(
        r#"{{"code":"{code}","key":"{}","name":"build-agent"}}"#,
        base64url(&key.public)
    );
    let (status, paired) = site.machine("/agents/pair", "application/json", pair.as_bytes());
    assert_eq!(status, StatusCode::OK, "{paired}");
    let agent = member(&paired, "agent");

    let ask = site.ask_body(&key, agent, 1);
    let (status, asked) = site.machine("/grant-requests", "application/json", ask.as_bytes());
    assert_eq!(status, StatusCode::OK, "{asked}");
    let request = format!(r#"{{"request":"{}"}}"#, member(&asked, "request"));
    let (status, again) = site.machine("/grant-requests", "application/json", ask.as_bytes());
    assert_eq!(
        (status, member(&again, "request")),
        (StatusCode::OK, member(&asked, "request"))
    );
    let forged = site.ask_body(&AgentKey::new(10), agent, 2);
    let (status, _) = site.machine("/grant-requests", "application/json", forged.as_bytes());
    assert_ne!(status, StatusCode::OK, "another key refuses");
    assert_eq!(
        site.credential(&key, agent, 3).0,
        StatusCode::FORBIDDEN,
        "no credential before the approval"
    );
    let (_, waiting) = site.machine("/grant-requests/status", "application/json", request.as_bytes());
    assert_eq!(member(&waiting, "status"), "pending");

    let review = site.post(&mut browser, "/grant-requests/review", request.as_bytes());
    assert_eq!(
        (member(&review, "name"), member(&review, "reason")),
        ("build-agent", "Triage the docs")
    );
    let (_, held) = review.split_once(r#""held":"#).expect("the held permissions");
    assert!(
        held.contains("test:doc.read") && !held.contains("test:doc.write"),
        "{review}"
    );
    let wider = format!(
        r#"{{"request":"{}","deadline":{},"permissions":[{{"resource":"test:doc-2","action":"test:doc.read"}}]}}"#,
        member(&asked, "request"),
        START + 3_600
    );
    let (status, _) = site.send(&mut browser, "POST", "/grant-requests/approve", wider.as_bytes());
    assert_ne!(status, StatusCode::OK, "an approval names nothing outside its request");
    let granted = site.post(&mut browser, "/grant-requests/approve", request.as_bytes());
    assert!(
        granted.contains("test:doc.read") && !granted.contains("test:doc.write"),
        "{granted}"
    );
    let (_, done) = site.machine("/grant-requests/status", "application/json", request.as_bytes());
    assert_eq!(member(&done, "status"), "granted");
    assert_eq!(site.credential(&key, agent, 4).0, StatusCode::OK);
}

/// Contract: through the routes, the owner grants an agent an allowance, and the agent enrolls a child with its own key
/// and no prompt of the owner. The child gets a credential of its own, and the owner sees its parent. A child past the
/// most live children waits, and the end of a child by its parent frees its place and ends the access of the child. The
/// approval of a grant request of the parent keeps the allowance, which its review shows.
#[test]
fn a_parent_enrolls_a_child_through_the_routes_and_ends_it() {
    let site = Site::new("child");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let offered = site.post(&mut browser, "/agents/offer", b"{}");
    let pair = format!(
        r#"{{"code":"{}","key":"{}","name":"build-agent"}}"#,
        member(&offered, "code"),
        base64url(&key.public)
    );
    let (_, paired) = site.machine("/agents/pair", "application/json", pair.as_bytes());
    let parent = member(&paired, "agent");
    let draft = format!(
        r#"{{"agent":"{parent}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}],"allowance":{{"children":1,"depth":1,"approval":false}}}}"#,
        START + 3_600
    );
    site.post(&mut browser, "/grants", draft.as_bytes());

    let worker = AgentKey::new(10);
    let body = site.child_body(&key, parent, &worker, grant::Approval::NotRequired, 1);
    let (status, enrolled) = site.machine("/agents/child", "application/json", body.as_bytes());
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let child = member(&enrolled, "agent").to_owned();
    assert_eq!(site.credential(&worker, &child, 2).0, StatusCode::OK);
    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    let of = |agent: &str| list.split(r#"{"agent":""#).find(|item| item.starts_with(agent));
    let (above, below) = (of(parent).expect("the parent"), of(&child).expect("the child"));
    let allowance = r#""allowance":{"children":1,"depth":1,"approval":false}"#;
    assert!(
        above.contains(r#""parent":null"#) && above.contains(allowance),
        "{above}"
    );
    let parent_of = format!(r#""parent":"{parent}""#);
    assert!(
        below.contains(&parent_of) && below.contains(r#""allowance":null"#),
        "{below}"
    );
    let second = site.child_body(&key, parent, &AgentKey::new(11), grant::Approval::NotRequired, 3);
    let (status, full) = site.machine("/agents/child", "application/json", second.as_bytes());
    assert_eq!(
        (status, full.as_str()),
        (StatusCode::CONFLICT, r#"{"recovery":"restart"}"#)
    );

    let end = site.end_body(&key, parent, &child, 4);
    let (status, ended) = site.machine("/agents/child/end", "application/json", end.as_bytes());
    assert_eq!((status, ended.as_str()), (StatusCode::OK, "{}"));
    assert_ne!(site.credential(&worker, &child, 5).0, StatusCode::OK);
    let (status, _) = site.machine("/agents/child", "application/json", second.as_bytes());
    assert_eq!(status, StatusCode::OK, "the end frees the place");

    let ask = site.ask_body(&key, parent, 6);
    let (_, asked) = site.machine("/grant-requests", "application/json", ask.as_bytes());
    let request = format!(r#"{{"request":"{}"}}"#, member(&asked, "request"));
    let review = site.post(&mut browser, "/grant-requests/review", request.as_bytes());
    assert!(review.contains(allowance), "{review}");
    site.post(&mut browser, "/grant-requests/approve", request.as_bytes());
    let third = site.child_body(&key, parent, &AgentKey::new(12), grant::Approval::NotRequired, 7);
    let (status, kept) = site.machine("/agents/child", "application/json", third.as_bytes());
    assert_eq!(status, StatusCode::OK, "{kept}");
}

/// Contract: an enrollment request names its first grant with a reason, and one approval of its owner binds the agent
/// and decides the grant. The finish writes both, so the first credential works with no second approval. The grant keeps
/// only what the owner holds, and an approval that names more than the request refuses. The grant can end in the first
/// window of a budget. A pairing offer with a grant gives the agent that pairs access at once.
#[test]
fn one_approval_binds_an_agent_and_issues_its_first_grant() {
    let site = Site::new("first-grant");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let asked = r#"[{"resource":"test:doc-1","action":"test:doc.read","budget":{"unit":"iso4217:EUR","limit":9,"period":604800}},{"resource":"test:doc-1","action":"test:doc.write"}]"#;
    let enroll = format!(
        r#"{{"name":"build-agent","key":"{}","loopback":"{LOOPBACK}","deadline":{},"permissions":{asked},"reason":"Triage the docs"}}"#,
        base64url(&key.public),
        START + 3_600
    );
    let (status, started) = site.machine("/agents/enroll", "application/json", enroll.as_bytes());
    assert_eq!(status, StatusCode::OK, "{started}");
    let (agent, code, device) = (
        member(&started, "agent"),
        member(&started, "user_code"),
        member(&started, "device_code"),
    );
    let shown = site.post(
        &mut browser,
        "/agents/request",
        format!(r#"{{"code":"{code}"}}"#).as_bytes(),
    );
    assert!(
        shown.contains(r#""reason":"Triage the docs""#) && shown.contains("test:doc.write"),
        "{shown}"
    );
    let account = member(&shown, "accountId");
    let later = format!(
        r#"{{"code":"{code}","accountId":"{account}","deadline":{},"permissions":{asked}}}"#,
        START + 7_200
    );
    let (status, _) = site.send(&mut browser, "POST", "/agents/approve", later.as_bytes());
    assert_ne!(
        status,
        StatusCode::OK,
        "an approval names no later deadline than the request"
    );
    // The page sends the grant back as the review gave it, with a null for each limit that it does not have.
    let (_, reviewed) = shown
        .split_once(r#""grant":{"reason":"Triage the docs","#)
        .expect("the grant");
    let reviewed = reviewed.strip_suffix('}').expect("the end of the review");
    let approve = format!(r#"{{"code":"{code}","accountId":"{account}",{reviewed}"#);
    let approved = site.post(&mut browser, "/agents/approve", approve.as_bytes());
    let redirect = parameter(member(&approved, "redirect"), "code");
    let finish = format!(r#"{{"user_code":"{code}","device_code":"{device}","redirect_code":"{redirect}"}}"#);
    let (status, finished) = site.machine("/agents/finish", "application/json", finish.as_bytes());
    assert_eq!((status, finished.as_str()), (StatusCode::OK, "{}"));
    assert_eq!(
        site.credential(&key, agent, 1).0,
        StatusCode::OK,
        "the grant came with the identity"
    );
    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    assert!(
        list.contains("test:doc.read") && !list.contains("test:doc.write"),
        "{list}"
    );

    let offer = format!(
        r#"{{"deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
        START + 3_600
    );
    let offered = site.post(&mut browser, "/agents/offer", offer.as_bytes());
    let paired_key = AgentKey::new(10);
    let pair = format!(
        r#"{{"code":"{}","key":"{}","name":"docs-agent"}}"#,
        member(&offered, "code"),
        base64url(&paired_key.public)
    );
    let (status, paired) = site.machine("/agents/pair", "application/json", pair.as_bytes());
    assert_eq!(status, StatusCode::OK, "{paired}");
    assert_eq!(
        site.credential(&paired_key, member(&paired, "agent"), 2).0,
        StatusCode::OK
    );
}

/// Contract: the routes give each new agent name to the text check. An enrollment request and a pairing whose name holds
/// a right-to-left override refuse and write nothing: the code of the offer then pairs the agent with a valid name.
#[test]
fn an_agent_name_that_fails_the_text_check_refuses_at_the_routes() {
    let site = Site::new("names");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let spoofed = "build\u{202E}tnega";
    let enroll = |name: &str| {
        let body = format!(
            r#"{{"name":"{name}","key":"{}","loopback":"{LOOPBACK}"}}"#,
            base64url(&key.public)
        );
        site.machine("/agents/enroll", "application/json", body.as_bytes())
    };
    let (status, refused) = enroll(spoofed);
    assert_eq!(
        (status, refused.as_str()),
        (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#)
    );
    let (status, started) = enroll("build-agent");
    assert_eq!(status, StatusCode::OK, "{started}");

    let offered = site.post(&mut browser, "/agents/offer", b"{}");
    let code = member(&offered, "code");
    let pair = |name: &str| {
        format!(
            r#"{{"code":"{code}","key":"{}","name":"{name}"}}"#,
            base64url(&key.public)
        )
    };
    let (status, refused) = site.machine("/agents/pair", "application/json", pair(spoofed).as_bytes());
    assert_eq!(
        (status, refused.as_str()),
        (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#)
    );
    let (status, paired) = site.machine("/agents/pair", "application/json", pair("build-agent").as_bytes());
    assert_eq!(status, StatusCode::OK, "{paired}");
}

/// The session of the cookie of `browser` at the routes of `site`.
fn access(site: &Site, browser: &Browser) -> Access {
    let cookie = format!("__Host-session={}", browser.0.as_deref().expect("a cookie"));
    let request = Request::get("/account")
        .header("cookie", cookie)
        .body(Vec::<u8>::new())
        .expect("a request");
    ready(site.routes.session(&request)).expect("a session").0
}

/// Contract: a person whom the policy permits retires Ed25519 through the `Auth` of the site. The session of an Ed25519
/// sign-in then signs out, and the account page of an ES256 session names the retirement. After a sign-in that is older
/// than the maximum age of the permit, the person verifies again.
#[test]
fn a_retirement_through_auth_signs_out_the_sessions_of_its_algorithm() {
    let site = Site::new("retire");
    let (mut bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Es256, -7, 2));
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let ed25519 = Retirement {
        primitive: Primitive::Ed25519,
        compromise: None,
    };
    ready(site.routes.auth().retire(&access(&site, &alice), ed25519)).expect("a retirement");

    let (status, _) = site.send(&mut alice, "GET", "/account", b"");
    assert!(
        status != StatusCode::OK && alice.0.is_none(),
        "the Ed25519 session signs out"
    );
    let (status, account) = site.send(&mut bob, "GET", "/account", b"");
    assert!(
        status == StatusCode::OK && account.contains(r#""retired":["ed25519"]"#),
        "{account}"
    );

    site.advance(60);
    let p256 = Retirement {
        primitive: Primitive::EcdsaP256,
        compromise: None,
    };
    let refused = ready(site.routes.auth().retire(&access(&site, &bob), p256));
    assert_eq!(refused.map_err(|error| error.recovery()), Err(Recovery::Verify));
}

/// Contract: an OAuth client that the owner approves on the consent page gets a token that the site checks. The
/// metadata names the site, a second use of the code refuses and revokes the grant, and the next token request of the
/// client refuses. The activity of the owner names the client in each of these changes.
#[test]
fn an_oauth_client_that_its_owner_approves_calls_the_site_until_a_second_use_of_its_code() {
    let site = Site::new("bridge");
    let (status, metadata) = site.send(
        &mut Browser::default(),
        "GET",
        "/.well-known/oauth-protected-resource/mcp",
        b"",
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(member(&metadata, "resource"), MCP);
    let (status, server) = site.send(
        &mut Browser::default(),
        "GET",
        "/.well-known/oauth-authorization-server",
        b"",
    );
    assert_eq!((status, member(&server, "issuer")), (StatusCode::OK, ORIGIN));

    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let query = format!(
        "?response_type=code&client_id={CLIENT}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&resource={}&scope=doc.read",
        encode(REDIRECT),
        encode(MCP)
    );
    let shown = site.post(
        &mut browser,
        "/oauth/authorization",
        format!(r#"{{"query":"{query}"}}"#).as_bytes(),
    );
    assert!(shown.contains(r#""action":"test:doc.read""#), "{shown}");
    let more = format!(
        r#"{{"query":"{query}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.write"}}]}}"#,
        START + 3_600
    );
    let (status, _) = site.send(&mut browser, "POST", "/oauth/approve", more.as_bytes());
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an action that the client did not request refuses"
    );
    let approve = format!(
        r#"{{"query":"{query}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
        START + 3_600
    );
    let approved = site.post(&mut browser, "/oauth/approve", approve.as_bytes());
    let location = member(&approved, "redirect");
    assert!(location.starts_with(REDIRECT), "{location}");
    let code = parameter(location, "code");

    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={CLIENT}&code_verifier={VERIFIER}&resource={}",
        encode(REDIRECT),
        encode(MCP)
    );
    let media = "application/x-www-form-urlencoded";
    let (status, issued) = site.machine("/oauth/token", media, form.as_bytes());
    assert_eq!(status, StatusCode::OK, "{issued}");
    let token = member(&issued, "access_token");
    assert_eq!(site.agent(&bearing(token)), Ok(()));
    let refresh = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={CLIENT}",
        member(&issued, "refresh_token")
    );
    let (status, refreshed) = site.machine("/oauth/token", media, refresh.as_bytes());
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_eq!(site.agent(&bearing(member(&refreshed, "access_token"))), Ok(()));
    let refused = Err(ProblemKind::Unauthorized { token: true });
    assert_eq!(site.agent(&bearing("not-a-token")), refused);

    let (status, again) = site.machine("/oauth/token", media, form.as_bytes());
    assert_eq!(
        (status, member(&again, "error")),
        (StatusCode::BAD_REQUEST, "invalid_grant")
    );
    assert!(
        site.agent(&bearing(token)).is_err(),
        "the reuse of the code revokes the grant"
    );
    let token = site.bearer(&mut browser, MCP);
    site.bearer(&mut browser, MCP);
    assert_eq!(
        site.agent(&bearing(&token)),
        refused,
        "the grant changed after the token"
    );
    let (_, activity) = site.send(&mut browser, "GET", "/activity", b"");
    let changes =
        ["approve", "approve", "approve", "reuse"].map(|action| format!("rsauthnz:bridge.{action} of An MCP client"));
    assert_eq!(agent_changes(&activity), changes);
}

/// Contract: a code exchange, or the revocation after a second use of a code or of a refresh token, that a crash of the
/// store stops before its commit commits at the next request. Otherwise the client loses its code, and a stolen token
/// keeps its grant.
#[test]
fn a_token_request_that_a_crash_stops_before_its_commit_commits_at_the_next_try() {
    for reused in ["code", "refresh_token"] {
        let site = Site::new(&format!("crash-{reused}"));
        let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
        let token = |form: &str| site.machine("/oauth/token", "application/x-www-form-urlencoded", form.as_bytes());
        let crashed = |form: &str| {
            site.routes.auth().store().inject_application(Fault::CrashBeforeCommit);
            assert_ne!(token(form).0, StatusCode::OK);
            token(form)
        };
        let code = site.token_form(&mut browser, MCP);
        let (status, issued) = crashed(&code);
        assert_eq!(status, StatusCode::OK, "{issued}");
        let refresh = format!(
            "grant_type=refresh_token&refresh_token={}&client_id={CLIENT}",
            member(&issued, "refresh_token")
        );
        let (status, refreshed) = token(&refresh);
        assert_eq!(status, StatusCode::OK, "{refreshed}");
        let (status, again) = crashed(if reused == "code" { &code } else { &refresh });
        assert_eq!(
            (status, member(&again, "error")),
            (StatusCode::BAD_REQUEST, "invalid_grant")
        );
        let field = format!("Bearer {}", member(&refreshed, "access_token"));
        let request = Request::get(MCP).header("authorization", field).body(Vec::new());
        assert!(site.agent(&request.expect("a request")).is_err(), "{reused}");
    }
}

/// Contract: a resource server with a common JWT library checks its token with the ES256 key set that the metadata of
/// the site names.
#[test]
fn a_server_with_a_jwt_library_checks_its_token_with_the_key_set_of_the_site() {
    const REPORTS: &str = "https://reports.example/api";
    let format = Format::Jwt(Algorithm::Es256);
    let site = Site::with("bridge-jwt", |build| bridged(build, REPORTS, format));
    let get = |address: &str| {
        let path = address.strip_prefix(ORIGIN).expect("an address of the site");
        site.send(&mut Browser::default(), "GET", path, b"").1
    };
    let server = get("https://app.example/.well-known/oauth-authorization-server");
    let keys = get(member(&server, "jwks_uri"));
    let profile = jose::Profile::new(Algorithm::Es256, jose::Kind::Access, ORIGIN, REPORTS, Limits::default());
    let profile = profile.and_then(|profile| profile.with_key_set(keys.as_bytes()));
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let token = site.bearer(&mut browser, REPORTS);
    let checked = profile.and_then(|profile| profile.verify_jwt(&token, site.now()));
    assert_eq!(checked.map(drop), Ok(()));
}

/// Contract: when the custody of the issuer keeps its key, as a custody of a Secure Enclave does, a move leaves the key
/// behind, and the destination rotates to a new key with no person. The CLI keeps its credential of the earlier key, and
/// the agent gets a new credential of the new key. An agent credential and a bearer token of the earlier key refuse: no
/// record holds their bytes, so the earlier key must not admit them.
#[test]
fn a_move_whose_issuer_key_stays_behind_keeps_each_cli_and_no_unpinned_credential() {
    let kept = std::env::temp_dir().join(format!("rsauthnz-http-issuer-kept-{}", std::process::id()));
    std::fs::create_dir(&kept).expect("a directory");
    let kept = core::mem::DropGuard::new(kept, |dir| std::fs::remove_dir_all(dir).expect("remove test custody"));
    let issuer = Kept(FileCustody::open(&*kept, Isolation::User).expect("a custody"));
    let site = Site::with("issuer-source", |build| build.issuer(issuer));
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let permissions = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let (agent, credential) = site.granted(&mut browser, &key, permissions);
    let token = site.bearer(&mut browser, MCP);
    let laptop = AgentKey::new(11);
    let (cli, cli_credential) = site.cli(&browser, &laptop);
    site.advance(60);
    assert_eq!(site.agent(&bearing(&token)), Ok(()), "the token serves at the source");

    let custody = |dir: &std::path::Path| FileCustody::open(dir, Isolation::User).expect("a custody");
    let moved = site.moved("issuer-destination", custody, |build| build);
    let signed = |credential: &[u8], nonce: u8| {
        let request = Request::get("https://app.example/docs/doc-1")
            .body(Vec::new())
            .expect("a request");
        moved.signed(&key, credential, request, nonce)
    };
    let refused = Err(ProblemKind::Recovery(Recovery::Refuse));
    assert_eq!(moved.agent(&signed(&credential, 1)), refused);
    assert_eq!(moved.call(&cli, &laptop, &cli_credential), Ok(()));
    let (status, released) = moved.credential(&key, &agent, 6);
    assert_eq!(status, StatusCode::OK, "{released}");
    assert_eq!(
        moved.agent(&signed(&decoded(member(&released, "credential")), 2)),
        Ok(())
    );
    let refused = Err(ProblemKind::Unauthorized { token: true });
    assert_eq!(moved.agent(&bearing(&token)), refused);
}

/// Contract: a site moves its issuer key into the Secure Enclave of this Mac. The enclave takes no sealed key, so the
/// destination makes a new issuer key in the enclave, with no person. The next credential of the agent, which the enclave
/// signs, serves.
#[cfg(target_os = "macos")]
#[test]
fn a_site_moves_its_issuer_key_into_the_secure_enclave() {
    let site = Site::new("enclave-source");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let permissions = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let (agent, _) = site.granted(&mut browser, &key, permissions);
    let custody = |dir: &std::path::Path| {
        rsauthnz::custody::EnclaveCustody::open(dir, Isolation::User).expect("a custody of the enclave")
    };
    let moved = site.moved("enclave-destination", custody, |build| build);
    let (status, released) = moved.credential(&key, &agent, 6);
    assert_eq!(status, StatusCode::OK, "{released}");
    let request = Request::get("https://app.example/docs/doc-1")
        .body(Vec::new())
        .expect("a request");
    let credential = decoded(member(&released, "credential"));
    assert_eq!(moved.agent(&moved.signed(&key, &credential, request, 2)), Ok(()));
}

/// Contract: a second server of a site starts with the custody of its issuer key. A server with another issuer key
/// refuses to start, so it breaks no CLI or agent credential of the site.
#[test]
fn a_server_with_another_issuer_key_refuses_to_start() {
    let site = Site::new("another-issuer");
    let other = std::env::temp_dir().join(format!("rsauthnz-http-another-issuer-key-{}", std::process::id()));
    std::fs::create_dir(&other).expect("a directory");
    let other = core::mem::DropGuard::new(other, |dir| std::fs::remove_dir_all(dir).expect("remove test custody"));
    let custody = |dir: &std::path::Path| FileCustody::open(dir, Isolation::User).expect("a custody");
    let secret = custody(&site.dir);
    let start = |seed: u8, issuer: &std::path::Path| {
        let build = builder(seed, custody(issuer)).build(site.routes.auth().store(), &secret, clock(&site.seconds));
        ready(build).map(|_| ())
    };
    assert_eq!(start(2, &site.dir), Ok(()));
    assert_eq!(start(3, &other), Err(auth::Error::Issuer));
}

#[path = "agents/account.rs"]
mod account;

#[path = "agents/hosted.rs"]
mod hosted;

#[path = "agents/approvals.rs"]
mod approvals;
#[path = "agents/holds.rs"]
mod holds;

#[path = "agents/backend.rs"]
mod backend;

#[path = "agents/client.rs"]
mod client;
#[path = "agents/host.rs"]
mod host;
#[path = "agents/web.rs"]
mod web;

// `cfg(test)` marks the helpers of the rotation tests as test code for Clippy.
#[cfg(test)]
#[path = "agents/rotation.rs"]
mod rotation;

#[path = "agents/broker.rs"]
mod broker;
#[path = "agents/dpop.rs"]
mod dpop;

#[path = "agents/custody.rs"]
mod custody;

// `cfg(test)` marks the helpers of the policy tests as test code for Clippy.
#[cfg(test)]
#[path = "agents/policy.rs"]
mod policy;

// `cfg(test)` marks the helpers of the secret tests as test code for Clippy.
#[cfg(test)]
#[path = "agents/secret.rs"]
mod secret;

// `cfg(test)` marks the helpers of the event tests as test code for Clippy.
#[cfg(test)]
#[path = "agents/events.rs"]
mod events;

// `cfg(test)` marks the helpers of the receipt tests as test code for Clippy.
#[cfg(test)]
#[path = "agents/receipts.rs"]
mod receipts;

/// The URL of the metadata document of a client that the site does not configure.
const DOCUMENT: &str = "https://agent.example/client.json";

/// The document at `url` of a client with the redirect URI `REDIRECT`.
fn document(url: &str) -> Vec<u8> {
    format!(r#"{{"client_id":"{url}","client_name":"Build agent","redirect_uris":["{REDIRECT}"]}}"#).into_bytes()
}

/// The host of the documents of a site: the answers that its fetches give in order, the count of its fetches, and a
/// gate that holds each fetch while it is closed.
#[derive(Clone)]
struct Host {
    answers: Arc<Mutex<VecDeque<Option<DocumentBody>>>>,
    fetches: Arc<AtomicUsize>,
    open: Arc<AtomicBool>,
}

impl Host {
    fn new() -> Self {
        Self {
            answers: Arc::default(),
            fetches: Arc::default(),
            open: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Adds the answer of a later fetch: `bytes` with the `max-age` `max_age`, or `None` for a failed fetch.
    fn answer(&self, bytes: Option<Vec<u8>>, max_age: Option<u64>) {
        let body = bytes.map(|bytes| DocumentBody {
            bytes,
            max_age: max_age.map(Duration::from_secs),
        });
        self.answers.lock().expect("the answers").push_back(body);
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    /// The builder of a site whose documents come from this host.
    fn documents(&self) -> impl FnOnce(auth::Builder) -> auth::Builder {
        let host = self.clone();
        move |build| {
            build.documents(move |_url| {
                let host = host.clone();
                async move {
                    host.fetches.fetch_add(1, Ordering::SeqCst);
                    let open = Arc::clone(&host.open);
                    core::future::poll_fn(|_| {
                        if open.load(Ordering::SeqCst) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    host.answers.lock().expect("the answers").pop_front().flatten()
                }
            })
        }
    }
}

/// The request of the review of the consent page for an authorization request of the client `client`.
fn review(client: &str) -> Request<Vec<u8>> {
    let query = format!(
        "?response_type=code&client_id={}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&resource={}&scope=doc.read",
        encode(client),
        encode(REDIRECT),
        encode(MCP)
    );
    page(
        &Browser::default(),
        "POST",
        "/oauth/authorization",
        format!(r#"{{"query":"{query}"}}"#).as_bytes(),
    )
}

impl Site {
    /// The status and the body of the review of the request of the client `client`.
    fn review(&self, client: &str) -> (StatusCode, String) {
        let response = ready(self.routes.serve(review(client)));
        let status = response.status();
        (status, String::from_utf8(response.into_body()).expect("text"))
    }
}

/// Contract: an OAuth client that the site does not configure names the URL of its metadata document. The review shows
/// the host of that URL beside the name that the client claims, the server metadata announces documents, and the
/// owner's approval gives a token that the site checks. The token request takes the document of the review, with no
/// second fetch.
#[test]
fn an_oauth_client_of_a_metadata_document_gets_a_token_that_the_site_checks() {
    let host = Host::new();
    host.answer(Some(document(DOCUMENT)), None);
    let site = Site::with("document", host.documents());
    let (status, server) = site.send(
        &mut Browser::default(),
        "GET",
        "/.well-known/oauth-authorization-server",
        b"",
    );
    assert_eq!(status, StatusCode::OK);
    assert!(
        server.contains(r#""client_id_metadata_document_supported":true"#),
        "{server}"
    );

    let (status, shown) = site.review(DOCUMENT);
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert!(
        shown.contains(r#""name":"Build agent","described":"agent.example""#),
        "{shown}"
    );
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let query = format!(
        "?response_type=code&client_id={}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&resource={}&scope=doc.read",
        encode(DOCUMENT),
        encode(REDIRECT),
        encode(MCP)
    );
    let approve = format!(
        r#"{{"query":"{query}","deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
        START + 3_600
    );
    let approved = site.post(&mut browser, "/oauth/approve", approve.as_bytes());
    let form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={VERIFIER}&resource={}",
        parameter(member(&approved, "redirect"), "code"),
        encode(REDIRECT),
        encode(DOCUMENT),
        encode(MCP)
    );
    let media = "application/x-www-form-urlencoded";
    let (status, issued) = site.machine("/oauth/token", media, form.as_bytes());
    assert_eq!(status, StatusCode::OK, "{issued}");
    let request = Request::get(MCP)
        .header("authorization", format!("Bearer {}", member(&issued, "access_token")))
        .body(Vec::new())
        .expect("a request");
    assert_eq!(site.agent(&request), Ok(()));
    assert_eq!(host.fetches(), 1, "the review fetched the only document");
}

/// Contract: a failed fetch and a document that refuses leave no document, so the next request fetches again, and the
/// first valid document serves the requests after it with no fetch.
#[test]
fn a_failed_or_refused_fetch_leaves_no_document_and_the_next_request_fetches_again() {
    let host = Host::new();
    host.answer(None, None);
    host.answer(Some(document("https://agent.example/other.json")), None);
    host.answer(Some(document(DOCUMENT)), None);
    let site = Site::with("document-failed", host.documents());
    assert_eq!(site.review(DOCUMENT).0, StatusCode::FORBIDDEN, "the fetch failed");
    assert_eq!(
        site.review(DOCUMENT).0,
        StatusCode::FORBIDDEN,
        "the document names another client"
    );
    assert_eq!(site.review(DOCUMENT).0, StatusCode::OK);
    assert_eq!(site.review(DOCUMENT).0, StatusCode::OK);
    assert_eq!(host.fetches(), 3);
}

/// Contract: a document serves at least 5 minutes, also for a smaller `max-age`. A failed fetch of a due document
/// keeps it until one day after its own fetch, and then the request refuses.
#[test]
fn a_document_serves_five_minutes_at_least_and_a_failed_refetch_keeps_it_for_a_day() {
    let host = Host::new();
    host.answer(Some(document(DOCUMENT)), Some(1));
    let site = Site::with("document-life", host.documents());
    assert_eq!(site.review(DOCUMENT).0, StatusCode::OK);
    site.advance(4 * 60);
    assert_eq!((site.review(DOCUMENT).0, host.fetches()), (StatusCode::OK, 1));
    site.advance(2 * 60);
    assert_eq!(
        (site.review(DOCUMENT).0, host.fetches()),
        (StatusCode::OK, 2),
        "the failed fetch keeps the due document"
    );
    host.open.store(false, Ordering::SeqCst);
    let mut refresh = std::pin::pin!(site.routes.serve(review(DOCUMENT)));
    assert!(
        refresh
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    site.advance(24 * 60 * 60 - 6 * 60);
    host.open.store(true, Ordering::SeqCst);
    assert_eq!(
        ready(refresh).status(),
        StatusCode::FORBIDDEN,
        "the fetch ended at the deadline"
    );
    assert_eq!((site.review(DOCUMENT).0, host.fetches()), (StatusCode::FORBIDDEN, 4));
}

/// A full cache removes an expired document first. When all documents can still serve, it removes the one due first.
#[test]
fn a_full_cache_removes_an_expired_document_before_one_due_for_refresh() {
    let host = Host::new();
    let site = Site::with("document-eviction", host.documents());
    let insert = |url: &str, life| {
        host.answer(Some(document(url)), Some(life));
        assert_eq!(site.review(url).0, StatusCode::OK);
    };
    let day = 24 * 60 * 60;
    insert(DOCUMENT, day);
    site.advance(1);
    let first = "https://agent.example/first.json";
    insert(first, 300);
    for index in 2..DOCUMENTS_MAX {
        insert(&format!("https://agent.example/{index}.json"), day);
    }
    let next = "https://agent.example/next.json";
    insert(next, 300);
    assert_eq!(
        site.review(first).0,
        StatusCode::FORBIDDEN,
        "the first refresh was due earliest"
    );
    site.advance(day - 1);
    insert("https://agent.example/new.json", day);
    assert_eq!(
        site.review(next).0,
        StatusCode::OK,
        "only the original document expired"
    );
}

/// Contract: at most `DOCUMENT_FETCHES_MAX` fetches run at one time, and one more request gets `503`. A request that
/// drops while its fetch waits frees its place, so the next request fetches.
#[test]
fn the_fetch_over_the_limit_gets_503_and_a_dropped_request_frees_its_place() {
    let host = Host::new();
    host.open.store(false, Ordering::SeqCst);
    let site = Site::with("document-fetches", host.documents());
    let mut context = Context::from_waker(Waker::noop());
    let mut waiting: Vec<_> = (0..DOCUMENT_FETCHES_MAX)
        .map(|index| {
            let mut future = Box::pin(
                site.routes
                    .serve(review(&format!("https://agent.example/{index}.json"))),
            );
            assert!(future.as_mut().poll(&mut context).is_pending());
            future
        })
        .collect();
    let next = "https://agent.example/next.json";
    assert_eq!(site.review(next).0, StatusCode::SERVICE_UNAVAILABLE);
    drop(waiting.pop());
    let mut future = std::pin::pin!(site.routes.serve(review(next)));
    assert!(
        future.as_mut().poll(&mut context).is_pending(),
        "the request waits for its own fetch"
    );
    assert_eq!(host.fetches(), DOCUMENT_FETCHES_MAX + 1);
}

// `cfg(test)` marks the helpers of the proof tests as test code for Clippy.
#[cfg(test)]
#[path = "agents/proofs.rs"]
mod proofs;
