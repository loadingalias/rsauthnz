//! Runs each journey of a person on the pages of a site, and the portable core in a Worker, in the browser that opens
//! `/run/`. `cargo xtask portable` starts it once for each browser. The first line of its output is the address of that
//! page, and the rest is the report of the page.
//!
//! The page does what a person does, in a frame with the site of `journeys/site.jsonc`. In each page of the site,
//! `journeys/device.js` takes the place of the passkey provider, and axe checks WCAG 2.2 AA. This server makes the
//! passkeys with the test authenticator, is the identity provider, the CLI, the agents of the person, and the shop, and
//! moves the clock. It also takes the place of the TLS listener: the site has an `https` origin, as its OAuth issuer needs,
//! and the browser uses `http`, because it trusts no certificate of a test.

#[path = "../../tests/passkey/authenticator.rs"]
#[expect(
    dead_code,
    clippy::panic,
    reason = "the test authenticator of the core has more than the journeys use, and each panic is a defect of its caller"
)]
mod authenticator;

use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use authenticator::{Get, Passkey, Registration};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use rsasync::clock::PhysicalClock;
use rsauthnz::approval::{FieldValue, Operation};
use rsauthnz::auth::{ProviderReply, ProviderRequest};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody as _, FileCustody, Isolation, KeyId};
use rsauthnz::grant::{Approval, Draft, Permission};
use rsauthnz::id::Id;
use rsauthnz::oidc::{Config, Metadata};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{OperationId, Recovery};
use rsauthnz::{agent, approval, auth, bridge, credential, random};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::client::{CliRequest, Client};
use rsauthnz_http::routes::BODY_BYTES_MAX;
use rsauthnz_http::{Problem, ProblemKind, Routes, machine_json};
use rsauthnz_rsnetwork::fetch::Fetch;
use rsauthnz_rsnetwork::host::{Host, Limits};
use rsauthnz_site::Site;
use rscodec::base64::Profile::Url;
use rscodec::json;
use tokio::sync::mpsc;

type Error = Box<dyn core::error::Error + Send + Sync>;

const HTML: &str = "text/html; charset=utf-8";
const SCRIPT: &str = "text/javascript; charset=utf-8";

/// The files of the page.
const FILES: [(&str, &str, &str); 6] = [
    ("", HTML, include_str!("journeys/index.html")),
    ("journeys.js", SCRIPT, include_str!("journeys/journeys.js")),
    ("adapter.js", SCRIPT, include_str!("journeys/adapter.js")),
    ("reviews.js", SCRIPT, include_str!("journeys/reviews.js")),
    ("device.js", SCRIPT, include_str!("journeys/device.js")),
    ("worker.js", SCRIPT, include_str!("../../xtask/portable/www/worker.js")),
];

/// The first scripts of each page of the site.
const FIRST: &str = r#"<script src="/run/axe.min.js"></script><script src="/run/device.js"></script><link"#;

/// The time from the start of the server to the report of the browser.
const REPORT_TIMEOUT: Duration = Duration::from_secs(180);

/// What the page of the journeys changes, with the application of the person.
struct Stage {
    /// The origin of the site, and the same one with `http`, which the browser uses.
    origin: String,
    address: String,
    app: Arc<App>,
    directory: PathBuf,
    clock: Arc<Clock>,
    /// Each passkey with the user handle of its account, in the order of their creation.
    passkeys: Mutex<Vec<(Passkey, [u8; 32])>>,
    /// The cookies of Safari ([`Stage::site`]).
    cookies: Mutex<BTreeMap<String, String>>,
    /// The program that asked last.
    program: tokio::sync::Mutex<Option<Program>>,
    wasm: Vec<u8>,
    axe: Vec<u8>,
    report: mpsc::Sender<String>,
}

/// The pages and the route set of the site, and a shop that takes the orders of an agent.
struct App {
    site: Site,
    routes: Routes<Memory>,
}

/// The clock of the system, and the seconds that the page adds to it.
struct Clock(PhysicalClock, AtomicU64);

/// An agent or a CLI of the person.
struct Program {
    client: Client,
    custody: Arc<FileCustody>,
    /// The request of a CLI.
    request: Option<CliRequest>,
}

fn main() -> Result<(), Error> {
    let mut args = std::env::args_os().skip(1);
    let (Some(wasm), Some(axe), None) = (args.next(), args.next(), args.next()) else {
        return Err("Use journeys PORTABLE_WASM AXE_SCRIPT.".into());
    };
    let (wasm, axe) = (std::fs::read(wasm)?, std::fs::read(axe)?);
    let directory = std::env::temp_dir().join(format!("rsauthnz-journeys-{}", std::process::id()));
    std::fs::create_dir(&directory)?;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = runtime.block_on(run(&directory, wasm, axe));
    std::fs::remove_dir_all(&directory)?;
    result
}

#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the command reads the address and the report, and a person reads each refusal"
)]
async fn run(directory: &Path, wasm: Vec<u8>, axe: Vec<u8>) -> Result<(), Error> {
    let (report, mut reports) = mpsc::channel(1);
    let stage = Arc::new(OnceLock::<Stage>::new());
    let served = Arc::clone(&stage);
    let host = Host::plain(Limits::DEFAULT, |method, path, problem| {
        eprintln!("{method} {path}: {problem}")
    });
    let server = host.tokio((Ipv4Addr::LOCALHOST, 0).into(), move |request| {
        let stage = Arc::clone(&served);
        async move {
            let response = match stage.get() {
                Some(stage) => stage.serve(request).await,
                None => Err("the site starts".into()),
            };
            response.unwrap_or_else(|error| {
                let mut response = Response::new(error.to_string().into_bytes());
                *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                response
            })
        }
    });
    let server = server.await?;
    let host = format!("localhost:{}", server.local_addr().port());
    let made = Stage::new(&host, directory, wasm, axe, report).await?;
    println!("{}/run/", stage.get_or_init(|| made).address);
    let report = tokio::time::timeout(REPORT_TIMEOUT, reports.recv()).await?;
    print!("{}", report.unwrap_or_default());
    Ok(())
}

impl Clock {
    fn read(&self) -> Reading {
        let now = self.0.read().estimate() + Duration::from_secs(self.1.load(Ordering::SeqCst));
        Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
    }
}

impl App {
    /// The response of the shop, of a page, or of the route set.
    async fn serve(&self, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
        let path = request.uri().path();
        if path == "/orders" {
            let ordered = self.order(&request).await;
            return ordered.unwrap_or_else(|problem| problem.response(self.routes.site()));
        }
        let page = (*request.method() == Method::GET)
            .then(|| self.site.page(path))
            .flatten();
        match page {
            Some(page) => page,
            None => self.routes.serve(request).await,
        }
    }

    /// The order of an agent, `{"id","article","cents"}`. It charges its price to the budget that the person gave. An order
    /// that the person approves first gets the address of the approval page.
    async fn order(&self, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Problem> {
        let refuse = |error| Problem::new(ProblemKind::Recovery(Recovery::Refuse), error);
        let (id, article, cents) = order(machine_json(request, BODY_BYTES_MAX)?).map_err(refuse)?;
        let auth = self.routes.auth();
        let declared = auth.operation_type(&Id::new("web", "order")?, 1)?;
        let values = vec![FieldValue::Text(article.into()), FieldValue::Number(cents)];
        let operation = Operation::new(declared, values)?;
        let (action, resource) = (Id::new("web", "orders.place")?, Id::new("web", "orders")?);
        let mut scope = self.routes.agent_limited(request, &[(&action, &resource)]).await?;
        let id = OperationId::new(format!("order:{id}").as_bytes())?;
        auth.execute(&mut scope, &id, &operation).await?;
        Ok(rsauthnz_http::json(b"{}".to_vec()))
    }
}

/// The identity, the article, and the price in cents of the JSON body of an order.
fn order(body: &[u8]) -> Result<(String, String, u64), json::Error> {
    let limits = json::Limits {
        input_bytes_max: 1024,
        depth_max: 1,
        string_bytes_max: 256,
        members_max: 3,
        elements_max: 0,
        number_digits_max: 9,
    };
    json::read(
        body,
        &limits,
        json::Profile::Rfc8259,
        &mut [json::Slot::EMPTY; 4],
        |reader| {
            let (mut id, mut article, mut cents) = (String::new(), String::new(), 0);
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "cents" {
                    cents = value.number()?.to_u64()?;
                } else {
                    let text = if name == "id" { &mut id } else { &mut article };
                    value.str()?.decode(&mut [0; 256])?.clone_into(text);
                }
            }
            Ok((id, article, cents))
        },
    )
}

impl Stage {
    async fn new(
        host: &str,
        directory: &Path,
        wasm: Vec<u8>,
        axe: Vec<u8>,
        report: mpsc::Sender<String>,
    ) -> Result<Self, Error> {
        let (origin, address) = (format!("https://{host}"), format!("http://{host}"));
        let clock = Arc::new(Clock(PhysicalClock::new()?, AtomicU64::new(0)));
        let client = bridge::Client {
            id: "journeys".into(),
            name: "<b>Assistant</b>".into(),
            redirects: vec![format!("{address}/run/callback")],
            jwks: None,
        };
        let resource = bridge::Resource {
            uri: "https://orders.example/".into(),
            audience: auth::audience(),
            format: bridge::Format::Native,
        };
        let scope = bridge::Scope {
            name: "orders".into(),
            action: Id::new("web", "orders.place")?,
        };
        let (consent, callback) = (
            format!("{origin}/run/callback"),
            format!("{origin}/provider/callback/example"),
        );
        let provider = Config {
            issuer: "https://id.example",
            metadata: Metadata::UserInfo {
                authorization_endpoint: &consent,
                token_endpoint: "https://id.example/token",
                user_endpoint: "https://id.example/user",
            },
            ..Config::github("site", &callback, "secret")
        };
        let keys = || FileCustody::open(directory, Isolation::User);
        let site = Site::read(&include_str!("journeys/site.jsonc").replacen("https://localhost", &origin, 1))?;
        let builder = site
            .builder(&Fetch::tokio(None, |_, _| {})?)
            .remote_agents(agent::Remote::ShownCode)
            .bridge(vec![client], vec![resource], vec![scope])
            .identity_providers(&[provider], keys()?, |request| {
                let reply = match request {
                    ProviderRequest::UserInfo(_) => r#"{"id":1}"#,
                    _ => r#"{"access_token":"once","token_type":"bearer"}"#,
                };
                Box::pin(async { Ok(ProviderReply::new(200, reply.into(), None)) })
            })?;
        let (stored, now) = (Arc::clone(&clock), Arc::clone(&clock));
        let store = Memory::new(Schedule::None).with_clock(Arc::new(move || stored.read()));
        let custody = Arc::new(keys()?);
        let auth = builder
            .issuer(Arc::clone(&custody))
            .build(store, &*custody, move || now.read())
            .await?;
        site.commit_rules(&auth).await?;
        // A new store takes no signed request in its first 32 seconds.
        clock.1.store(60, Ordering::SeqCst);
        let routes = Routes::new(auth)?.with_timer(tokio::time::sleep);
        Ok(Self {
            origin,
            address,
            app: Arc::new(App { site, routes }),
            directory: directory.to_owned(),
            clock,
            passkeys: Mutex::default(),
            cookies: Mutex::default(),
            program: tokio::sync::Mutex::default(),
            wasm,
            axe,
            report,
        })
    }

    /// The response of the site, or of a file or a step of the page under `/run/`.
    async fn serve(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Error> {
        let Some(name) = request.uri().path().strip_prefix("/run/") else {
            return self.site(request).await;
        };
        let (kind, content) = match (name, FILES.iter().find(|(file, _, _)| *file == name)) {
            (_, Some((_, kind, text))) => (*kind, text.as_bytes().to_vec()),
            ("portable.wasm", _) => ("application/wasm", self.wasm.clone()),
            ("axe.min.js", _) => (SCRIPT, self.axe.clone()),
            _ => {
                let query = request.uri().query().unwrap_or_default();
                let result = self.step(name, query, core::str::from_utf8(request.body())?).await?;
                ("text/plain; charset=utf-8", result.into())
            }
        };
        let mut response = Response::new(content);
        let fields = response.headers_mut();
        fields.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        if kind == HTML {
            let policy = HeaderValue::from_static("default-src 'self'");
            fields.insert(header::CONTENT_SECURITY_POLICY, policy);
        }
        Ok(response)
    }

    /// The response of the site. Each page starts with the scripts of [`FIRST`], and the address of the provider has
    /// `http`.
    async fn site(&self, mut request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Error> {
        let provider = request.uri().path().starts_with("/provider/");
        let fields = request.headers_mut();
        if fields.get(header::ORIGIN).is_some_and(|origin| *origin == self.address) {
            fields.insert(header::ORIGIN, self.origin.parse()?);
        }
        // Safari keeps no `Secure` cookie of an `http` site, so this server keeps them for it.
        let agent = fields.get(header::USER_AGENT);
        let safari = agent.is_some_and(|agent| agent.to_str().is_ok_and(|agent| agent.contains("Version/")));
        if safari {
            let cookies = self.cookies.lock().unwrap_or_else(PoisonError::into_inner);
            let pairs: Vec<String> = cookies.iter().map(|(name, value)| format!("{name}={value}")).collect();
            fields.insert(header::COOKIE, pairs.join("; ").parse()?);
        }
        let mut response = self.app.serve(request).await;
        if safari {
            let mut cookies = self.cookies.lock().unwrap_or_else(PoisonError::into_inner);
            for field in response.headers().get_all(header::SET_COOKIE) {
                let (pair, attributes) = field.to_str()?.split_once(';').ok_or("a cookie with no attribute")?;
                let (name, value) = pair.split_once('=').ok_or("a cookie with no value")?;
                if attributes.contains("Max-Age=0") {
                    cookies.remove(name);
                } else {
                    cookies.insert(name.to_owned(), value.to_owned());
                }
            }
        }
        let kind = response.headers().get(header::CONTENT_TYPE);
        if !provider && kind.is_none_or(|kind| kind != HTML) {
            return Ok(response);
        }
        if let Some(policy) = response.headers_mut().get_mut(header::CONTENT_SECURITY_POLICY) {
            // A page permits no frame, and the journeys show each page in one.
            *policy = policy
                .to_str()?
                .replace("frame-ancestors 'none'", "frame-ancestors 'self'")
                .parse()?;
        }
        let (parts, body) = response.into_parts();
        let text = String::from_utf8(body)?.replacen("<link", FIRST, 1);
        Ok(Response::from_parts(
            parts,
            text.replace(&self.origin, &self.address).into(),
        ))
    }

    /// Does the step `name` of the page with the text `body`, and gives its result.
    async fn step(&self, name: &str, query: &str, body: &str) -> Result<String, Error> {
        match name {
            "report" => self.report.send(body.to_owned()).await?,
            "clock" => _ = self.clock.1.fetch_add(body.parse()?, Ordering::SeqCst),
            "wait" => tokio::time::sleep(Duration::from_millis(20)).await,
            // The page of the OAuth client, and of the identity provider.
            "callback" => {}
            "create" => return self.create(query, body),
            "get" => return self.get(query, body),
            "cli" => {
                let mut program = self.program().await?;
                let request = program.client.enroll_cli(body, None).await?;
                let code = request.user_code.clone();
                program.request = Some(request);
                *self.program.lock().await = Some(program);
                return Ok(code);
            }
            "cli/finish" => {
                let program = self.program.lock().await;
                let program = program.as_ref().ok_or("no CLI")?;
                let request = program.request.as_ref().ok_or("no CLI")?;
                let cli = program.client.finish_cli(request, None).await?;
                let cli = cli.ok_or("the request waits")?;
                return Ok(format!("connected to {}", cli.account));
            }
            "agent" => {
                let program = self.program().await?;
                let key = base64url(&program.client.handle().public_key());
                *self.program.lock().await = Some(program);
                return Ok(key);
            }
            "ask" => return self.ask(query, body).await,
            _ => {
                let (from, path) = name.split_once('/').ok_or("no step has this name")?;
                let mut request = Request::post(format!("{}/{path}", self.origin))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body.as_bytes().to_vec())?;
                match from {
                    // Another browser of the person.
                    "browser" => {
                        let fields = request.headers_mut();
                        fields.insert(header::ORIGIN, self.origin.parse()?);
                        fields.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
                    }
                    "signed" => {
                        let program = self.program.lock().await;
                        let client = &program.as_ref().ok_or("no agent")?.client;
                        client.renew();
                        client.sign(&query.parse()?, &mut request).await?;
                    }
                    _ => {}
                }
                return self.send(request).await;
            }
        }
        Ok(String::new())
    }

    /// The body of the answer of the site to `request`, from a program or another browser.
    async fn send(&self, request: Request<Vec<u8>>) -> Result<String, Error> {
        Ok(String::from_utf8(self.app.serve(request).await.into_body())?)
    }

    /// A new program with a new key.
    async fn program(&self) -> Result<Program, Error> {
        let mut random = random::system();
        let custody = Arc::new(FileCustody::open(&self.directory, Isolation::User)?);
        let id = KeyId::random(&mut random);
        let handle = custody.enroll(id, Algorithm::default(), &mut random).await?;
        let (app, clock, held) = (Arc::clone(&self.app), Arc::clone(&self.clock), Arc::clone(&custody));
        let send = move |request: Request<Vec<u8>>| {
            let app = Arc::clone(&app);
            async move { Some(app.serve(request).await) }
        };
        Ok(Program {
            client: Client::new(&self.origin, held, handle, move || clock.read(), random::system, send),
            custody,
            request: None,
        })
    }

    /// A new passkey of the account with the user handle `handle`, for the challenge of `options`.
    fn create(&self, handle: &str, options: &str) -> Result<String, Error> {
        let mut passkeys = self.passkeys.lock().unwrap_or_else(PoisonError::into_inner);
        let passkey = Passkey::new(Algorithm::Ed25519, -8, u8::try_from(passkeys.len() + 1)?);
        let challenge = authenticator::challenge(options.as_bytes());
        let json = Registration::new(&passkey, "localhost", &self.origin, challenge).json();
        let mut account = [0; 32];
        Url.decode(handle.as_bytes(), &mut account)?;
        passkeys.push((passkey, account));
        Ok(String::from_utf8(json)?)
    }

    /// The assertion of the passkey with the number `number` over the challenge of `options`.
    fn get(&self, number: &str, options: &str) -> Result<String, Error> {
        let passkeys = self.passkeys.lock().unwrap_or_else(PoisonError::into_inner);
        let (passkey, handle) = passkeys.get(number.parse::<usize>()?).ok_or("no passkey")?;
        let challenge = authenticator::challenge(options.as_bytes());
        let json = Get::new(passkey, "localhost", &self.origin, challenge, *handle).json();
        Ok(String::from_utf8(json)?)
    }

    /// The answer to the grant request of `agent` with the reason `reason`: orders for one day.
    async fn ask(&self, agent: &str, reason: &str) -> Result<String, Error> {
        let program = self.program.lock().await;
        let Program { client, custody, .. } = program.as_ref().ok_or("no agent")?;
        let (mut random, now) = (random::system(), self.clock.read());
        let deadline = Duration::from_secs(now.estimate().as_secs() + 86_400);
        let permission = Permission {
            resource: Id::new("web", "orders")?,
            action: Id::new("web", "orders.place")?,
            approval: Approval::NotRequired,
            budget: None,
        };
        let audience = auth::audience();
        let draft = Draft {
            audiences: core::slice::from_ref(&audience),
            permissions: core::slice::from_ref(&permission),
            deadline,
            allowance: None,
        };
        let statement = approval::ask_statement(&auth::authority(), &agent.parse()?, &draft, reason);
        let mut nonce = [0; 32];
        random.fill_bytes(&mut nonce);
        let proof = credential::prove(
            &**custody,
            client.handle(),
            &statement,
            &audience,
            &nonce,
            now,
            &mut random,
        );
        let body = format!(
            r#"{{"agent":"{agent}","key":"{}","deadline":{},"permissions":[{{"resource":"web:orders","action":"web:orders.place"}}],"reason":"{reason}","nonce":"{}","proof":"{}"}}"#,
            base64url(&client.handle().public_key()),
            deadline.as_secs(),
            base64url(&nonce),
            base64url(&proof.await?),
        );
        let request = Request::post("/grant-requests").header(header::CONTENT_TYPE, "application/json");
        self.send(request.body(body.into())?).await
    }
}

/// The base64url text of `bytes`.
fn base64url(bytes: &[u8]) -> String {
    let mut out = vec![0; Url.encoded_len(bytes.len()).expect("a short text")];
    Url.encode(bytes, &mut out).expect("the length of the text");
    String::from_utf8(out).expect("base64url text")
}
