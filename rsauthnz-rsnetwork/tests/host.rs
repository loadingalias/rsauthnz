//! The contracts of the host on each runtime, with a client of each HTTP version over loopback.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the journey uses a part of the test authenticator of the core")]
mod authenticator;

use core::alloc::Layout;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::io;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use authenticator::{Get, Passkey, Registration};
use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, SignUp};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::Recovery;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::{Problem, ProblemKind, Refusal, Routes};
use rsauthnz_rsnetwork::host::{Host, Limits, Server};
use rscrypto::ChaCha20Rng;
use rsnetwork::bind::auto::Config;
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::pool::{self, KeyExchange};
use rsnetwork::client::select::{Policy, Reason, Versions};
use rsnetwork::client::{self, Operation};
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, HeaderMap, Request, Response, StatusCode, header};
use rsnetwork::message::Version;
use rsnetwork::tls::{CertificateDer, ClientConfig, ClientOptions, Identity, PrivateKeyDer, Trust};
use rsnetwork::value::{Authority, Field, Method, Scheme, Status, Target};
use rsnetwork_tokio::client::{Client, Dialer, Sent};
use rsnetwork_tokio::{Blocking, Clock, Pools, quic::Endpoint};
use tokio::sync::{Notify, oneshot};

const ORIGIN: &str = "https://app.example";
/// The most time of one request of a test.
const PATIENCE: Duration = Duration::from_secs(20);
/// How a client reaches the host: with TLS or not, and the version.
const PATHS: [(bool, Version); 4] = [
    (false, Version::Http11),
    (true, Version::Http11),
    (true, Version::Http2),
    (true, Version::Http3),
];

/// Where a host runs.
#[derive(Clone, Copy, Debug)]
enum On {
    Tokio,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Rsasync,
}

const RUNTIMES: &[On] = &[
    On::Tokio,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    On::Rsasync,
];

/// The problems that a host gave to its application: the method, the path, and what the client learned.
type Problems = Arc<Mutex<Vec<(String, String, ProblemKind)>>>;

fn host(tls: bool, limits: Limits, problems: &Problems) -> Host {
    let problems = Arc::clone(problems);
    let record = move |method: &rsnetwork::http::Method, path: &str, problem: &Problem| {
        let problem = (method.to_string(), path.to_owned(), problem.kind());
        problems.lock().expect("the problems").push(problem);
    };
    if !tls {
        return Host::plain(limits, record);
    }
    let identity = Identity {
        chain: vec![CertificateDer::from(include_bytes!("support/server.der").to_vec())],
        key: PrivateKeyDer::try_from(include_bytes!("support/server.key.der").to_vec()).expect("the public test key"),
    };
    Host::tls(identity, limits, record).expect("a host")
}

/// A host that serves: its address, its stop, and its end.
struct Running {
    address: SocketAddr,
    stop: oneshot::Sender<Duration>,
    ended: oneshot::Receiver<()>,
}

impl Running {
    async fn start<H, F>(on: On, host: Host, handler: H) -> Self
    where
        H: Fn(Request<Vec<u8>>) -> F + Send + Sync + 'static,
        F: Future<Output = Response<Vec<u8>>> + Send + 'static,
    {
        let (started, address) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let (end, ended) = oneshot::channel();
        let run = async move |server: io::Result<Server>| {
            let server = server.expect("a server");
            started.send(server.local_addr()).expect("the test waits");
            // A test that failed drops the stop, and then the server.
            if let Ok(grace) = stopped.await {
                server.close(grace).await;
                end.send(()).expect("the test waits");
            }
        };
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        match on {
            On::Tokio => drop(tokio::spawn(async move { run(host.tokio(any, handler).await).await })),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            On::Rsasync => drop(std::thread::spawn(move || {
                use rsasync::runtime::{ReceiveBuffers, Runtime};
                let slot = Layout::new::<[u8; rsnetwork::tls::RECORD_BYTES_MAX]>();
                let buffers = ReceiveBuffers::new(NonZeroU32::new(16).expect("slots"), slot);
                let runtime = Runtime::builder().movable_workers(2).receive_buffers(Some(buffers));
                let runtime = runtime.build().expect("a runtime");
                runtime.block_on(async { run(host.rsasync(any, handler).await).await })
            })),
        }
        let address = address.await.expect("a server");
        Self { address, stop, ended }
    }

    /// Stops the server. No stop of a test takes half of the longest grace time: the clients close their connections.
    async fn stop(self, grace: Duration) {
        self.stop.send(grace).expect("the server runs");
        let ended = tokio::time::timeout(PATIENCE / 2, self.ended).await;
        ended.expect("a stop in time").expect("the end of the server");
    }
}

/// A client of one host, which sends each request over `versions`.
struct Browser {
    client: Client,
    scheme: Scheme<'static>,
    authority: String,
    budget: Budget,
}

impl Browser {
    fn new(tls: bool, versions: Versions, address: SocketAddr, idle: Duration) -> Self {
        let budget = Budget::new(NonZeroU64::new(256 << 20).expect("memory"));
        let roots = [CertificateDer::from(include_bytes!("support/ca.der").as_slice())];
        let config = ClientConfig::new(ClientOptions::new(Trust::Roots(&roots), &[b"h3"], &budget));
        let need = KeyExchange::Classical;
        let config = Config {
            policy: Policy { versions, need },
            pool: pool::Limits {
                idle,
                ..pool::Limits::default()
            },
            resolve: vec![(b"server.test".to_vec(), vec![address])],
            ..Config::new(config.expect("the test root"), budget.clone())
        };
        let pools = Pools::new(
            &budget,
            NonZeroU32::new(16).expect("slots"),
            Layout::new::<[u8; 64 * 1024]>(),
        );
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let endpoint = Endpoint::client(socket, pools.clone()).expect("an endpoint");
        let dialer = Dialer::new(Blocking::new(NonZeroUsize::MIN), Some(endpoint));
        Self {
            client: Client::new(dialer, config, pools).expect("a client"),
            scheme: if tls { Scheme::HTTPS } else { Scheme::HTTP },
            authority: format!("server.test:{}", address.port()),
            budget,
        }
    }

    fn only((tls, version): (bool, Version), address: SocketAddr) -> Self {
        Self::new(tls, Versions::only(version), address, Duration::from_secs(60))
    }

    /// Starts `request` with a body of `length` bytes, or with one of no declared length.
    async fn open<'a>(
        &'a self,
        request: &'a Request<Vec<u8>>,
        length: Option<u64>,
        operation: &'a mut Operation,
    ) -> Sent<'a> {
        let field = |(name, value): (&'a header::HeaderName, &'a header::HeaderValue)| {
            Field::new(name.as_str().as_bytes(), value.as_bytes()).expect("a field")
        };
        // The call borrows both, and the test ends soon.
        let fields: Vec<_> = request.headers().iter().map(field).collect();
        let (fields, target) = (fields.leak(), request.uri().to_string().leak());
        let head = client::Request {
            method: Method::new(request.method().as_str().as_bytes()).expect("a method"),
            target: Target::new(target.as_bytes()).expect("a target"),
            authority: Authority::new(self.authority.as_bytes()).expect("an authority"),
            fields,
            length,
        };
        let send = (Body::OneShot, Replay::Never);
        let follow = Follow::new(Rules::default(), self.scheme, &head, send, &self.budget).expect("a request");
        self.client.send(follow, operation).await.expect("a connection")
    }

    /// The answer to `request`, its version, and why the client took the connection.
    async fn send(&self, request: Request<Vec<u8>>) -> (Version, Reason, Response<Vec<u8>>) {
        let (mut operation, length) = (operation(), request.body().len() as u64);
        let mut sent = self.open(&request, Some(length), &mut operation).await;
        if length > 0 {
            sent.write(&Lease::from(request.body().clone()))
                .await
                .expect("the body");
            sent.finish().await.expect("the end of the body");
        }
        let response = self.answer(&mut sent).await.expect("a whole response");
        (sent.report().version, sent.report().reason, response)
    }

    /// Closes each connection, as a browser that quits.
    async fn quit(self) {
        self.client.close(Clock.deadline(PATIENCE)).await.expect("the close");
    }

    /// The whole response to `sent`.
    async fn answer(&self, sent: &mut Sent<'_>) -> Result<Response<Vec<u8>>, Error> {
        let head = sent.response().await?;
        let mut body = WriteLoan::new(Vec::with_capacity(1 << 20));
        let collected = sent.collect(&mut body).await?;
        assert!(matches!(collected, Collect::Complete(None)), "{collected:?}");
        Adapter::new(client::Limits::DEFAULT.head, &self.budget).response(&head, body.into_inner())
    }
}

fn operation() -> Operation {
    Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(8).expect("work"))
}

fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.expect("a runtime").block_on(test);
}

fn request(method: &str, target: &str, body: &[u8]) -> Request<Vec<u8>> {
    let request = Request::builder().method(method).uri(target);
    request.body(body.to_vec()).expect("a request")
}

/// The answers of a site to a person who signs up, signs in, reads their account, and signs out.
async fn journey(
    routes: &Routes<Memory>,
    send: impl AsyncFn(Request<Vec<u8>>) -> Response<Vec<u8>>,
) -> Vec<(StatusCode, HeaderMap, Vec<u8>)> {
    let mut answers = Vec::new();
    let mut cookies: Vec<(String, String)> = Vec::new();
    let mut page = async |method: &str, target: &str, body: &[u8]| {
        let mut request = request(method, target, body);
        let fields = request.headers_mut();
        // Another site cannot give the origin of this one.
        if !target.ends_with("?forged") {
            fields.insert("origin", ORIGIN.parse().expect("a value"));
            fields.insert("sec-fetch-site", "same-origin".parse().expect("a value"));
        }
        fields.insert("content-type", "application/json".parse().expect("a value"));
        for (name, value) in &cookies {
            // HTTP/2 and HTTP/3 clients send one field for each cookie.
            fields.append("cookie", format!("{name}={value}").parse().expect("a value"));
        }
        let (mut head, body) = send(request).await.into_parts();
        for set in head.headers.get_all("set-cookie") {
            let set = set.to_str().expect("a cookie");
            let (name, value) = set
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .expect("a pair");
            cookies.retain(|(kept, _)| kept != name);
            cookies.push((name.to_owned(), value.to_owned()));
        }
        // The connection adds these.
        head.headers.remove("content-length");
        head.headers.remove("alt-svc");
        answers.push((head.status, head.headers, body.clone()));
        body
    };

    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let options = page("POST", "/sign-up/options", br#"{"name":"Alice"}"#).await;
    let made = Registration::new(&passkey, "app.example", ORIGIN, authenticator::challenge(&options));
    page("POST", "/sign-up/finish", &made.json()).await;
    let party = routes.auth().relying_party();
    let account = party
        .find(&mut routes.auth().store(), &Name::new("alice").expect("a name"))
        .await;
    let handle = account.expect("a read").expect("the account").handle().to_bytes();
    let options = page("POST", "/sign-in/options", b"{}").await;
    let signed = Get::new(
        &passkey,
        "app.example",
        ORIGIN,
        authenticator::challenge(&options),
        handle,
    );
    page("POST", "/sign-in/finish", &signed.json()).await;
    for target in [
        "/session",
        "/account",
        "/sessions",
        "/rsauthnz-components.js",
        "/unknown",
    ] {
        page("GET", target, b"").await;
    }
    page("POST", "/sessions/assertion", b"{}").await;
    page("POST", "/sign-out?forged", b"{}").await;
    page("POST", "/sign-out", b"{}").await;
    page("GET", "/session", b"").await;
    answers
}

/// The route set of a site whose secret is in `dir`. Each one gives the same answers to the same requests.
async fn site(dir: &std::path::Path) -> Routes<Memory> {
    let seconds = Arc::new(AtomicU64::new(1_800_000_000));
    let clock = {
        let seconds = Arc::clone(&seconds);
        move || {
            let now = Duration::from_secs(seconds.load(Ordering::SeqCst));
            Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
        }
    };
    let custody = FileCustody::open(dir, Isolation::User).expect("a custody");
    let auth = Auth::builder(ORIGIN, "Example")
        .sign_up(SignUp::Open)
        .random(ChaCha20Rng::from_seed([1; 32]))
        .build(
            Memory::new(Schedule::None).with_clock(Arc::new(clock.clone())),
            &custody,
            clock,
        );
    let routes = Routes::new(auth.await.expect("an auth")).expect("the routes");
    // The first challenge comes after the time that a clock before the start can have.
    seconds.fetch_add(10, Ordering::SeqCst);
    routes
}

/// Contract: a person gets the same status, fields, and body over each version as from the route set in the process, also
/// for a refused request. The application gets each problem with its method and its path.
#[test]
fn each_version_gives_the_answers_of_the_route_set() {
    let dir = std::env::temp_dir().join(format!("rsauthnz-host-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    run(async {
        let (routes, expected) = (site(&dir).await, Problems::default());
        let answers = journey(&routes, async |request| {
            let (method, path) = (request.method().to_string(), request.uri().path().to_owned());
            let response = routes.serve(request).await;
            if let Some(problem) = response.extensions().get::<Problem>() {
                expected
                    .lock()
                    .expect("the problems")
                    .push((method, path, problem.kind()));
            }
            response
        });
        let answers = answers.await;
        let statuses: Vec<_> = answers.iter().map(|(status, ..)| status.as_u16()).collect();
        assert_eq!(
            statuses,
            [200, 200, 200, 200, 200, 200, 200, 200, 404, 200, 403, 200, 403]
        );
        for (&on, path) in RUNTIMES.iter().flat_map(|on| PATHS.map(|path| (on, path))) {
            let (routes, problems) = (Arc::new(site(&dir).await), Problems::default());
            let served = Arc::clone(&routes);
            let running = Running::start(on, host(path.0, Limits::DEFAULT, &problems), move |request| {
                let routes = Arc::clone(&served);
                async move { routes.serve(request).await }
            });
            let running = running.await;
            let browser = Browser::only(path, running.address);
            let given = journey(&routes, async |request| {
                let (version, _, response) = browser.send(request).await;
                assert_eq!(version, path.1);
                response
            });
            assert_eq!(given.await, answers, "{on:?} {path:?}");
            assert_eq!(
                *problems.lock().expect("the problems"),
                *expected.lock().expect("the problems")
            );
            browser.quit().await;
            running.stop(PATIENCE).await;
        }
    });
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

/// Contract: a response over TCP names HTTP/3, so the next connection of the client uses it. A client whose network
/// drops UDP stays on HTTP/2.
#[test]
fn a_client_moves_to_http3_and_stays_on_http2_when_the_network_drops_udp() {
    run(async {
        // This socket never answers, as a port behind a firewall.
        let dropped = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let dropped = dropped.local_addr().expect("an address").port();
        for &on in RUNTIMES {
            let host = host(true, Limits::DEFAULT, &Problems::default());
            let running = Running::start(on, host, move |request: Request<Vec<u8>>| async move {
                let mut response = Response::new(Vec::new());
                if request.uri().path() == "/dropped" {
                    let value = format!("h3=\":{dropped}\"; ma=60").parse().expect("a value");
                    response.headers_mut().insert("alt-svc", value);
                }
                response
            });
            let running = running.await;
            let port = running.address.port();
            for (target, named, then) in [("/", port, Version::Http3), ("/dropped", dropped, Version::Http2)] {
                let browser = Browser::new(true, Versions::ALL, running.address, Duration::ZERO);
                let (version, _, response) = browser.send(request("GET", target, b"")).await;
                assert_eq!(version, Version::Http2);
                let value = response.headers()["alt-svc"].to_str().expect("text");
                assert!(value.starts_with(&format!("h3=\":{named}\";")), "{value}");
                let (version, ..) = browser.send(request("GET", target, b"")).await;
                assert_eq!(version, then, "{on:?} {target}");
                browser.quit().await;
            }
            running.stop(PATIENCE).await;
        }
    });
}

/// Contract: a handler that does not read the method answers `HEAD` with the length of its body and no body, and the
/// connection then serves the next request. The application gets the problem of a response that has no valid form.
#[test]
fn a_handler_answers_head_as_get_and_learns_of_its_invalid_response() {
    run(async {
        for (&on, path) in RUNTIMES.iter().flat_map(|on| PATHS.map(|path| (on, path))) {
            let problems = Problems::default();
            let handler = |request: Request<Vec<u8>>| async move {
                let mut response = Response::new(b"Hello".to_vec());
                if request.uri().path() == "/invalid" {
                    *response.status_mut() = StatusCode::NO_CONTENT;
                }
                response
            };
            let running = Running::start(on, host(path.0, Limits::DEFAULT, &problems), handler).await;
            let browser = Browser::only(path, running.address);
            let (.., head) = browser.send(request("HEAD", "/", b"")).await;
            assert_eq!(head.headers()["content-length"], "5", "{on:?} {path:?}");
            assert_eq!(head.body(), b"");
            let (_, reason, get) = browser.send(request("GET", "/", b"")).await;
            assert_eq!(
                (reason, &get.body()[..]),
                (Reason::Pooled, &b"Hello"[..]),
                "{on:?} {path:?}"
            );

            let (invalid, mut operation) = (request("GET", "/invalid", b""), operation());
            let mut sent = browser.open(&invalid, Some(0), &mut operation).await;
            browser.answer(&mut sent).await.expect_err("no response");
            let problem = (
                "GET".to_owned(),
                "/invalid".to_owned(),
                ProblemKind::Recovery(Recovery::Lookup),
            );
            assert_eq!(*problems.lock().expect("the problems"), [problem], "{on:?} {path:?}");
            drop(sent);
            browser.quit().await;
            running.stop(PATIENCE).await;
        }
    });
}

/// Contract: a body over the limit gets `413` while its bytes are still at the client, and its connection serves the
/// next request. The application gets the problem without the query, which can hold a secret. A body at the limit serves.
#[test]
fn a_body_over_the_limit_gets_413_before_it_arrives() {
    const LIMIT: usize = 1_000;
    run(async {
        for (&on, path) in RUNTIMES.iter().flat_map(|on| PATHS.map(|path| (on, path))) {
            let problems = Problems::default();
            let limits = Limits {
                memory_mib_max: NonZeroU16::new(8).expect("memory"),
                body_bytes_max: LIMIT,
                ..Limits::DEFAULT
            };
            let echo = |request: Request<Vec<u8>>| async { Response::new(request.into_body()) };
            let running = Running::start(on, host(path.0, limits, &problems), echo).await;
            let browser = Browser::only(path, running.address);
            let large = Lease::from(vec![b'a'; LIMIT + 1]);
            for length in [Some(LIMIT as u64 + 1), None] {
                let (request, mut operation) = (request("POST", "/large?token=secret", b""), operation());
                let mut sent = browser.open(&request, length, &mut operation).await;
                if length.is_none() {
                    sent.write(&large).await.expect("a part of the body");
                }
                let refused = browser.answer(&mut sent).await.expect("an answer");
                assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE, "{on:?} {path:?}");
                assert_eq!(refused.body(), br#"{"recovery":"refuse"}"#);
                // On HTTP/1.1 the next request comes after the end of this one. HTTP/2 and HTTP/3 stop the body.
                if length.is_some() {
                    let _stopped = sent.write(&large).await;
                }
                let _stopped = sent.finish().await;
            }
            let whole = vec![b'a'; LIMIT];
            let (_, reason, response) = browser.send(request("POST", "/", &whole)).await;
            assert_eq!((reason, response.body()), (Reason::Pooled, &whole), "{on:?} {path:?}");
            let refused = (
                "POST".to_owned(),
                "/large".to_owned(),
                ProblemKind::Refusal(Refusal::BodyBytes),
            );
            assert_eq!(*problems.lock().expect("the problems"), [refused.clone(), refused]);
            browser.quit().await;
            running.stop(PATIENCE).await;
        }
    });
}

/// Contract: a stop waits for each request that the host took, and its client gets the whole response: a commit can be
/// in it. A client that does not read its response cannot hold the stop after the grace time.
#[test]
fn a_stop_completes_each_request_and_ends_a_slow_client_after_the_grace_time() {
    run(async {
        for (&on, path) in RUNTIMES.iter().flat_map(|on| PATHS.map(|path| (on, path))) {
            let (taken, commit) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
            let (takes, commits) = (Arc::clone(&taken), Arc::clone(&commit));
            let handler = move |request: Request<Vec<u8>>| {
                let (taken, commit) = (Arc::clone(&takes), Arc::clone(&commits));
                async move {
                    if request.uri().path() == "/slow" {
                        // No buffer between the host and the client holds so many bytes.
                        return Response::new(vec![0; 32 << 20]);
                    }
                    taken.notify_one();
                    commit.notified().await;
                    Response::new(b"committed".to_vec())
                }
            };
            for slow in [false, true] {
                let host = host(path.0, Limits::DEFAULT, &Problems::default());
                let running = Running::start(on, host, handler.clone()).await;
                let browser = Browser::only(path, running.address);
                let request = request("GET", if slow { "/slow" } else { "/" }, b"");
                let mut operation = operation();
                let mut sent = browser.open(&request, Some(0), &mut operation).await;
                if slow {
                    sent.response().await.expect("the start of the response");
                    running.stop(Duration::from_millis(200)).await;
                    continue;
                }
                taken.notified().await;
                let mut stop = pin!(running.stop(PATIENCE));
                let waits = tokio::time::timeout(Duration::from_millis(100), stop.as_mut()).await;
                assert!(waits.is_err(), "{on:?} {path:?}: the stop waits for the request");
                commit.notify_one();
                let response = browser.answer(&mut sent).await.expect("the whole response");
                assert_eq!(response.body(), b"committed");
                drop(sent);
                browser.quit().await;
                stop.await;
            }
        }
    });
}

/// Contract: a request whose body stalls ends after its time, and the other requests of its client go on.
#[test]
fn a_body_that_stalls_ends_its_request_alone() {
    run(async {
        for (&on, path) in RUNTIMES.iter().flat_map(|on| PATHS.map(|path| (on, path))) {
            let limits = Limits {
                body_time_max: Duration::from_millis(200),
                ..Limits::DEFAULT
            };
            let echo = |request: Request<Vec<u8>>| async { Response::new(request.into_body()) };
            let running = Running::start(on, host(path.0, limits, &Problems::default()), echo).await;
            let browser = Browser::only(path, running.address);
            let (stalls, mut operation) = (request("POST", "/", b""), operation());
            let start = Instant::now();
            let mut sent = browser.open(&stalls, Some(10), &mut operation).await;
            sent.write(&Lease::from(b"half".to_vec()))
                .await
                .expect("a part of the body");
            browser
                .answer(&mut sent)
                .await
                .expect_err("a request with half of a body");
            assert!(start.elapsed() < PATIENCE / 2, "{on:?} {path:?}");
            let (_, reason, response) = browser.send(request("POST", "/", b"whole")).await;
            assert_eq!(response.body(), b"whole");
            let shares = path.1 != Version::Http11;
            assert_eq!(reason == Reason::Pooled, shares, "{on:?} {path:?}");
            drop(sent);
            browser.quit().await;
            running.stop(PATIENCE).await;
        }
    });
}

/// Contract: the memory limit counts the responses that slow clients do not read. A response that does not fit becomes
/// `500`, and its client looks up its state. A body that does not fit gets `503`. The application gets both problems. The
/// memory comes back with the end of a client.
#[test]
fn slow_clients_take_no_memory_over_the_limit() {
    run(async {
        for &on in RUNTIMES {
            let problems = Problems::default();
            let limits = Limits {
                memory_mib_max: NonZeroU16::new(80).expect("memory"),
                body_bytes_max: 32 << 20,
                ..Limits::DEFAULT
            };
            let large = |_| async { Response::new(vec![0; 32 << 20]) };
            let running = Running::start(on, host(false, limits, &problems), large).await;
            let browser = Browser::only(PATHS[0], running.address);
            let (get, mut operations) = (request("GET", "/", b""), [operation(), operation()]);
            let mut slow = Vec::new();
            for operation in &mut operations {
                let mut sent = browser.open(&get, Some(0), operation).await;
                assert_eq!(
                    sent.response().await.expect("a response").status(),
                    Status::OK,
                    "{on:?}"
                );
                slow.push(sent);
            }
            let (.., lost) = browser.send(request("GET", "/", b"")).await;
            assert_eq!(lost.status(), StatusCode::INTERNAL_SERVER_ERROR, "{on:?}");
            assert_eq!(lost.body(), br#"{"recovery":"check"}"#);
            let (post, mut last) = (request("POST", "/", b""), operation());
            let mut sent = browser.open(&post, Some(32 << 20), &mut last).await;
            sent.write(&Lease::from(vec![0])).await.expect("a part of the body");
            let refused = browser.answer(&mut sent).await.expect("an answer");
            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(refused.body(), br#"{"recovery":"restart"}"#);
            let problem = |method: &str, recovery| (method.to_owned(), "/".to_owned(), ProblemKind::Recovery(recovery));
            let given = [problem("GET", Recovery::Lookup), problem("POST", Recovery::Wait)];
            assert_eq!(*problems.lock().expect("the problems"), given);

            drop(slow);
            drop(sent);
            drop(browser);
            let start = Instant::now();
            loop {
                let (browser, mut operation) = (Browser::only(PATHS[0], running.address), operation());
                let mut sent = browser.open(&get, Some(0), &mut operation).await;
                if sent.response().await.expect("a response").status() == Status::OK {
                    break;
                }
                assert!(start.elapsed() < PATIENCE, "{on:?}: the memory does not come back");
            }
            running.stop(Duration::ZERO).await;
        }
    });
}
