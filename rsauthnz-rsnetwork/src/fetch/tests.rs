//! The contracts of the client, with a server on loopback that has the public test identity of `server.test`.

use core::fmt::Write as _;
use core::future::pending;
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicU64, Ordering};
use std::io;
use std::sync::Mutex;

use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, ProviderAction, SignUp};
use rsauthnz::client::Client as Label;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody as _, FileCustody, Handle, Isolation, KeyId};
use rsauthnz::oidc::{ApiCall, Callback, IssParameter, Metadata, Security, TlsIdentity, TokenBinding};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::{auth, jose, oidc, session, x509};
use rsauthnz_conformance::memory::{self, Memory, Schedule};
use rscodec::base64::Profile::Url;
use rscrypto::{ChaCha20Rng, SecretVec};
use rsnetwork::bind::quic::Endpoint;
use rsnetwork::body::Part;
use rsnetwork::buffer::Buffer as _;
use rsnetwork::client::establish::{ConnectError, Dial};
use rsnetwork::http::{Request as Received, Response};
use rsnetwork::tls::{CertificateDer, Identity, PrivateKeyDer, ServerConfig, ServerOptions, Stream, StreamLimits};
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::client::Dialer as Tokio;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::host::{self, Host, Server};

const SITE: &str = "https://server.test";
const URL: &str = "https://server.test/client.json?v=1";
const REDIRECT: &str = "https://app.example/provider/callback/test";
const BODY: &str = r#"{"client_id":"https://server.test/client.json","redirect_uris":["https://server.test/cb"]}"#;

/// The network of one test.
#[derive(Default)]
struct Net {
    /// The answers of the lookups, the next one last. With none, a lookup does not end.
    lookups: Vec<Vec<SocketAddr>>,
    connects: Vec<SocketAddr>,
    failures: Vec<(String, Error)>,
}

/// The dialer of a runtime, with the lookups of the test.
#[derive(Clone)]
struct Local<D>(D, Arc<Mutex<Net>>);

impl<D: Dialer> Dialer for Local<D> {
    type Udp = D::Udp;
    type Tcp = D::Tcp;

    async fn connect(&self, peer: SocketAddr) -> Result<<D::Tcp as rsnetwork::bind::Transport>::Stream, ConnectError> {
        self.1.lock().expect("the network").connects.push(peer);
        // No request of a test leaves this computer.
        if !peer.ip().is_loopback() {
            return Err(ConnectError::Io(io::ErrorKind::ConnectionRefused));
        }
        self.0.connect(peer).await
    }

    async fn lookup(&self, name: &str, _: u16, _: &Dial, _: &mut Operation) -> Result<Vec<SocketAddr>, ConnectError> {
        assert_eq!(name, "server.test");
        let next = self.1.lock().expect("the network").lookups.pop();
        match next {
            Some(addresses) => Ok(addresses),
            None => pending().await,
        }
    }

    fn endpoint(&self) -> Option<&Endpoint<D::Udp>> {
        None
    }
}

fn client<D: Dialer>(dialer: D, egress: Egress) -> (Fetch<Local<D>>, Arc<Mutex<Net>>) {
    let net = Arc::new(Mutex::new(Net::default()));
    let failures = {
        let net = Arc::clone(&net);
        move |host: &str, error: &Error| net.lock().expect("the network").failures.push((host.into(), *error))
    };
    let root = CertificateDer::from(include_bytes!("../../tests/support/ca.der").as_slice());
    let fetch = Fetch::new(Local(dialer, Arc::clone(&net)), Some(Trust::Roots(&[root])), failures);
    let mut fetch = fetch.expect("the test root");
    fetch.egress = egress;
    (fetch, net)
}

fn tokio_client(egress: Egress) -> (Fetch<Local<Tokio>>, Arc<Mutex<Net>>) {
    client(
        Tokio::new(rsnetwork_tokio::Blocking::new(NonZeroUsize::MIN), None),
        egress,
    )
}

fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.expect("a runtime").block_on(test);
}

fn identity() -> Identity {
    let key = include_bytes!("../../tests/support/server.key.der").to_vec();
    Identity {
        chain: vec![CertificateDer::from(
            include_bytes!("../../tests/support/server.der").to_vec(),
        )],
        key: PrivateKeyDer::try_from(key).expect("the test key"),
    }
}

const GET: &str = "\r\n\r\n";

/// A client of a server that reads one HTTP/1.1 request up to `end`, writes the parts of `answer` 900 ms apart, and closes.
/// The task gives the request.
async fn peer(end: &'static str, answer: &[&str]) -> (Fetch<Local<Tokio>>, Arc<Mutex<Net>>, JoinHandle<String>) {
    let (fetch, net) = tokio_client(Egress::Loopback);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a listener");
    // A second request finds the server, too.
    let address = listener.local_addr().expect("an address");
    net.lock().expect("the network").lookups = vec![vec![address]; 2];
    let answer: Vec<_> = answer.iter().map(|part| (*part).to_owned()).collect();
    let served = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("a connection");
        let budget = Budget::new(MEMORY);
        let options = ServerOptions::new(identity(), &[b"http/1.1"], &budget);
        let config = ServerConfig::new(options).expect("a server");
        let limits = StreamLimits {
            tls: tls::Limits::DEFAULT,
            queue: rsnetwork::client::Limits::DEFAULT.queue,
            handshake_timeout: None,
        };
        let core = Stream::accept(&config, limits, Clock.domain(), &budget).expect("TLS");
        let pools = pools::<{ tls::RECORD_BYTES_MAX }>(&budget);
        let mut stream = rsnetwork_tokio::tls::Stream::new(core, tcp, pools).expect("a stream");
        let mut request = Vec::new();
        while !request.ends_with(end.as_bytes()) {
            let Part::Data(data) = stream.next().await.expect("the request") else {
                panic!("the request is not complete")
            };
            request.extend_from_slice(data.bytes());
        }
        for (index, part) in answer.into_iter().enumerate() {
            // A client that waits too long gets the whole answer.
            if index > 0 && timeout(Duration::from_millis(900), stream.next()).await.is_ok() {
                break;
            }
            stream.write(&Lease::from(part.into_bytes())).await.expect("the answer");
        }
        let _closed = stream.close().await;
        String::from_utf8(request).expect("text")
    });
    (fetch, net, served)
}

/// Contract: only a complete `200` document within the limit gives its body and its cache lifetime. A provider gives each
/// complete answer. The request holds nothing about the site or a person, and the application learns the host and the
/// cause of each failure.
#[test]
fn only_a_complete_answer_within_its_limit_gives_its_body() {
    run(async {
        let full = format!("{BODY:width$}", width = DOCUMENT_BYTES_MAX);
        let fields = "ETag: 7\r\nCache-Control: private, x=\"one, max-age=1, two\"\r\nCache-Control: MaX-AgE=\"620\"";
        let document = DocumentBody {
            bytes: full.as_bytes().to_vec(),
            max_age: Some(Duration::from_secs(620)),
        };
        let long = "x".repeat(ANSWER_BYTES_MAX + 1);
        for (answer, document, reply) in [
            (
                format!("200 OK\r\n{fields}\r\nContent-Length: 5120\r\n\r\n{full}"),
                Ok(document),
                Ok((200, "etag")),
            ),
            (
                "302 Found\r\nLocation: https://server.test/other\r\nContent-Length: 2\r\n\r\n{}".into(),
                Err(STATUS),
                Ok((302, "location")),
            ),
            (
                format!("200 OK\r\nContent-Length: 5121\r\n\r\n{full}X"),
                Err(LONG),
                Ok((200, "")),
            ),
            (
                format!("200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20001\r\n{long}\r\n0\r\n\r\n"),
                Err(LONG),
                Err(FetchError::TooLarge),
            ),
            (
                format!("200 OK\r\nContent-Length: 5120\r\n\r\n{BODY}"),
                Err(CUT),
                Err(FetchError::Truncated),
            ),
            (
                "200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}".into(),
                Err(CODED),
                Err(FetchError::Transport),
            ),
        ] {
            let answer = format!("HTTP/1.1 {answer}");
            let (fetch, net, served) = peer(GET, &[&answer]).await;
            let given = fetch.document(URL).await;
            let failure = net.lock().expect("the network").failures.pop();
            let expected = document.map_err(|error| Some(("server.test".into(), error)));
            assert_eq!(given.ok_or(failure), expected);
            assert_eq!(
                served.await.expect("a request"),
                "GET /client.json?v=1 HTTP/1.1\r\nhost: server.test\r\naccept: application/json\r\n\
                 accept-encoding: identity\r\nuser-agent: rsauthnz\r\n\r\n"
            );
            let (fetch, ..) = peer(GET, &[&answer]).await;
            let given = fetch.provider(ProviderRequest::Get(URL)).await;
            let given = given.as_ref().map(|given| {
                let names: String = given.fields().iter().map(|(name, _)| &**name).collect();
                (given.status(), names)
            });
            assert_eq!(
                given.map_err(|error| *error),
                reply.map(|(status, names)| (status, names.to_owned()))
            );
        }
    });
}

/// Contract: a key set can be longer than the document of a client. The answers at one time take no more memory than the
/// client has.
#[test]
fn a_key_set_takes_no_more_memory_than_the_client_has() {
    run(async {
        let set = "x".repeat(ANSWER_BYTES_MAX);
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {ANSWER_BYTES_MAX}\r\n\r\n{set}");
        for (memory, expected) in [
            (ANSWER_BYTES_MAX * 2, Ok(set.into_bytes())),
            (ANSWER_BYTES_MAX / 2, Err(FULL)),
        ] {
            let (mut fetch, net, _served) = peer(GET, &[&answer]).await;
            fetch.budget = Budget::new(NonZeroU64::new(memory as u64).expect("memory"));
            let given = fetch.get(URL).await;
            let failure = net.lock().expect("the network").failures.pop();
            assert_eq!(
                given.ok_or(failure),
                expected.map_err(|error| Some(("server.test".into(), error)))
            );
        }
    });
}

/// Contract: a name server or a server that is slow cannot hold a request of the site longer than the timeout.
#[test]
fn the_timeout_stops_a_pending_lookup_and_a_body_that_ends_late() {
    run(async {
        let (mut fetch, _net) = tokio_client(Egress::Loopback);
        fetch.timeout = Duration::from_millis(20);
        let given = fetch.provider(ProviderRequest::Get(URL)).await;
        assert_eq!(given.err(), Some(FetchError::Deadline));
        let (mut fetch, ..) = peer(GET, &["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{", "}"]).await;
        fetch.timeout = Duration::from_millis(500);
        let given = fetch.provider(ProviderRequest::Get(URL)).await;
        assert_eq!(given.err(), Some(FetchError::Deadline));
    });
}

/// Contract: a URL that another party selects reaches no address inside the network of the site, in any position of the
/// answer of the name server.
#[test]
fn a_refused_address_in_any_position_stops_the_request_before_a_connection() {
    run(async {
        let (mut fetch, net) = tokio_client(Egress::Public);
        let blocked = "0.0.0.0 10.1.2.3 100.64.0.1 127.0.0.1 169.254.1.2 172.31.0.1 192.0.0.9 192.0.2.1
            192.31.196.3 192.52.193.1 192.88.99.2 192.168.0.1 192.175.48.4 198.18.0.1 198.51.100.1 203.0.113.1
            224.0.0.1 255.255.255.255 ::1 fe80::1 fc00::1 ::ffff:8.8.8.8 64:ff9b::808:808 2001:1::1 2001:db8::1
            2002::1 2620:4f:8000::1 3fff:fff::1 ff02::1";
        let public = SocketAddr::from(([8, 8, 8, 8], 443));
        for ip in blocked.split_ascii_whitespace() {
            let special = SocketAddr::new(ip.parse().expect("an address"), 443);
            for addresses in [vec![special], vec![public, special], vec![special, public]] {
                net.lock().expect("the network").lookups.push(addresses);
                assert_eq!(fetch.document(URL).await, None);
            }
        }
        assert_eq!(fetch.document("https://[::1]/client.json").await, None);
        fetch.egress = Egress::Loopback;
        assert_eq!(fetch.document("https://[2606:4700:4700::1111]/client.json").await, None);
        assert_eq!(fetch.document("http://127.0.0.1/client.json").await, None);
        assert_eq!(net.lock().expect("the network").connects, []);
        // An application names its own provider inside its network.
        fetch.egress = Egress::Any;
        let inside = SocketAddr::from(([10, 1, 2, 3], 443));
        net.lock().expect("the network").lookups.push(vec![inside]);
        assert_eq!(fetch.document(URL).await, None);
        assert_eq!(net.lock().expect("the network").connects, [inside]);
    });
}

/// Contract: a service on this computer needs no certificate. On the way to another computer, each request has TLS.
#[test]
fn a_call_with_no_tls_reaches_this_computer_alone() {
    run(async {
        let host = Host::plain(host::Limits::DEFAULT, |_, _, _| {});
        let echo = |request: Received<Vec<u8>>| {
            let asked = request.headers().get("mcp-method").cloned();
            let answer = Response::builder()
                .status(202)
                .header("mcp-method", asked.expect("the field"));
            core::future::ready(answer.body(request.into_body()).expect("an answer"))
        };
        let server = host
            .tokio((Ipv4Addr::LOCALHOST, 0).into(), echo)
            .await
            .expect("a server");
        let request = |host: &str| {
            let request = Received::post(format!("http://{host}/mcp")).header("mcp-method", "ping");
            request.body(b"{}".to_vec()).expect("a request")
        };
        let (fetch, net) = tokio_client(Egress::Any);
        let here = server.local_addr();
        let given = fetch.call(request(&here.to_string())).await.expect("an answer");
        assert_eq!((given.status().as_u16(), &given.body()[..]), (202, &b"{}"[..]));
        assert_eq!(
            given.headers().get("mcp-method"),
            Some(&"ping".parse().expect("a value"))
        );

        net.lock().expect("the network").lookups = vec![vec![here, ([10, 1, 2, 3], 80).into()]];
        assert_eq!(
            fetch.call(request("server.test")).await.err(),
            Some(FetchError::Transport)
        );
        let (fetch, _net) = tokio_client(Egress::Public);
        let refused = fetch.call(request(&here.to_string())).await.err();
        assert_eq!(refused, Some(FetchError::Transport));
        assert_eq!(net.lock().expect("the network").connects, [here]);
        server.close(Duration::ZERO).await;
    });
}

/// Contract: a name server that changes its answer cannot move the connection to an address that the check did not see.
#[test]
fn dns_rebinding_cannot_move_the_connection_to_loopback() {
    run(async {
        let (fetch, net) = tokio_client(Egress::Public);
        let public = SocketAddr::from(([8, 8, 8, 8], 443));
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        net.lock().expect("the network").lookups = vec![vec![loopback], vec![public]];
        assert_eq!(fetch.document(URL).await, None);
        let net = net.lock().expect("the network");
        assert_eq!(
            (&net.lookups[..], &net.connects[..]),
            (&[vec![loopback]][..], &[public][..])
        );
    });
}

/// Contract: a server can have a request whose answer is lost, so the client does not send it a second time.
#[test]
fn a_push_whose_answer_is_lost_does_not_go_again() {
    run(async {
        let (fetch, net, served) = peer("a.b.c", &[]).await;
        let push = Push {
            address: "https://server.test/events".into(),
            authorization: Some(SecretVec::from_vec(b"Bearer one".to_vec())),
            token: "a.b.c".into(),
        };
        assert_eq!(fetch.push(push).await, None);
        assert_eq!(
            served.await.expect("a request"),
            "POST /events HTTP/1.1\r\nhost: server.test\r\naccept: application/json\r\n\
             content-type: application/secevent+jwt\r\nauthorization: Bearer one\r\naccept-encoding: identity\r\n\
             user-agent: rsauthnz\r\ncontent-length: 5\r\n\r\na.b.c"
        );
        assert_eq!(net.lock().expect("the network").connects.len(), 1);
    });
}

/// The requests that a provider got: the head in one line, and the body.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// A provider with the answer `answer` to the path and the count of each request.
async fn provider(answer: fn(&str, usize) -> Response<Vec<u8>>) -> (Server, Seen) {
    let seen = Seen::default();
    let host = Host::tls(identity(), host::Limits::DEFAULT, |_, _, _| {}).expect("a host");
    let handler = {
        let seen = Arc::clone(&seen);
        move |request: Received<Vec<u8>>| {
            let mut seen = seen.lock().expect("the requests");
            let mut head = format!("{} {}", request.method(), request.uri());
            for (name, value) in request.headers() {
                write!(head, " {name}={}", value.to_str().expect("text")).expect("a line");
            }
            let body = String::from_utf8(request.body().clone()).expect("text");
            seen.push((head, body));
            core::future::ready(answer(request.uri().path(), seen.len()))
        }
    };
    let server = host.tokio((Ipv4Addr::LOCALHOST, 0).into(), handler).await;
    (server.expect("a server"), seen)
}

fn answer(status: u16, fields: &[(&str, &str)], body: &str) -> Response<Vec<u8>> {
    let mut answer = Response::builder().status(status);
    for (name, value) in fields {
        answer = answer.header(*name, *value);
    }
    answer.body(body.into()).expect("an answer")
}

/// Contract: 256 persons can sign in at a provider at one time, also before the first connection to it.
#[test]
fn a_burst_of_requests_shares_the_first_connection() {
    run(async {
        let (server, _seen) = provider(|_, _| answer(200, &[], BODY)).await;
        let (fetch, net) = tokio_client(Egress::Loopback);
        net.lock().expect("the network").lookups.push(vec![server.local_addr()]);
        for given in [(); 256].map(|()| tokio::spawn(fetch.get(URL))) {
            assert_eq!(given.await.expect("a task"), Some(BODY.into()));
        }
        server.close(Duration::ZERO).await;
    });
}

/// The site with the custody in `dir`, which signs in at the provider of `config` through `fetch`.
async fn site(dir: &std::path::Path, config: &oidc::Config<'_>, fetch: Fetch<Local<Tokio>>) -> Auth<Memory> {
    let custody = || FileCustody::open(dir, Isolation::User).expect("a custody");
    let seconds = Arc::new(AtomicU64::new(1_800_000_000));
    let clock = {
        let seconds = Arc::clone(&seconds);
        move || {
            let now = Duration::from_secs(seconds.load(Ordering::SeqCst));
            Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
        }
    };
    let store = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
    let builder = Auth::builder("https://app.example", "Example").sign_up(SignUp::Open);
    let builder = builder.identity_providers(&[*config], custody(), move |request| Box::pin(fetch.provider(request)));
    let builder = builder.expect("the provider").provider_api(SITE, SITE, &["invoices"]);
    let auth = builder
        .expect("the API")
        .build(store, &custody(), clock)
        .await
        .expect("a site");
    // The first challenge comes after the time that a clock before the start can have.
    seconds.fetch_add(10, Ordering::SeqCst);
    auth
}

/// The session of a person who does `action` at the provider and comes back.
async fn back(auth: &Auth<Memory>, action: ProviderAction<'_>) -> Result<session::Issued, auth::Error<memory::Error>> {
    let start = auth.provider_start(SITE, action).await?;
    let (_, state) = start.address.split_once("state=").expect("a state");
    let state = state.split('&').next().expect("a state");
    let query = format!("state={state}&code=one");
    let finish = auth.provider_finish(REDIRECT, Callback::Query(&query), &start.binding, None, Label::UNKNOWN);
    Ok(finish.await?.expect("a session").session)
}

/// Contract: a person signs in at a provider, and the site calls the API of the provider for them. Each request has the
/// fields that the library gives and nothing about the site or the person. The reply has the fields that the library reads.
#[test]
fn a_site_signs_a_person_in_at_a_provider_and_calls_its_api() {
    let dir = tempdir("journey");
    run(async {
        let (server, seen) = provider(|path, _| match path {
            "/token" => answer(
                200,
                &[],
                r#"{"access_token":"one","token_type":"bearer","scope":"invoices"}"#,
            ),
            "/user" => answer(200, &[], r#"{"id":42,"login":"alice"}"#),
            _ => answer(
                201,
                &[
                    ("etag", "\"7\""),
                    ("x-ratelimit-remaining", "59"),
                    ("set-cookie", "a=b"),
                ],
                "made",
            ),
        })
        .await;
        let (fetch, net) = tokio_client(Egress::Loopback);
        net.lock().expect("the network").lookups.push(vec![server.local_addr()]);
        let config = oidc::Config {
            issuer: SITE,
            metadata: Metadata::UserInfo {
                authorization_endpoint: "https://server.test/authorize",
                token_endpoint: "https://server.test/token",
                user_endpoint: "https://server.test/user",
            },
            ..oidc::Config::github("app", REDIRECT, "secret")
        };
        let auth = site(&dir, &config, fetch.clone()).await;
        let name = Name::new("alice").expect("a name");
        back(&auth, ProviderAction::SignUp(&name)).await.expect("a sign-up");
        let session = back(&auth, ProviderAction::Api(&["invoices"]))
            .await
            .expect("a sign-in");
        let (access, account) = auth.session(session.identifier()).await.expect("a session");
        let link = auth
            .provider_links(&account)
            .await
            .expect("the links")
            .pop()
            .expect("a link");
        let url = "https://server.test/invoices/7?draft=1";
        let request = auth
            .provider_request(&access, &link, "PUT", url, None)
            .await
            .expect("a request");
        let call = ApiCall {
            method: "PUT",
            url,
            fields: &[("if-match", "\"6\"")],
            body: b"{}",
        };
        let reply = fetch
            .provider(ProviderRequest::Api(&call, &request))
            .await
            .expect("a reply");
        let fields = [("etag", "\"7\""), ("x-ratelimit-remaining", "59")];
        let fields = fields.map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!((reply.status(), reply.fields()), (201, &fields[..]));
        assert_eq!(reply.into_body(), b"made");
        let seen = core::mem::take(&mut *seen.lock().expect("the requests"));
        let (heads, bodies): (Vec<_>, Vec<_>) = seen.into_iter().unzip();
        let own = "accept-encoding=identity user-agent=rsauthnz";
        let form = "accept=application/json content-type=application/x-www-form-urlencoded";
        let token = format!("POST {SITE}/token {form} {own} content-length=199");
        let user = format!("GET {SITE}/user accept=application/json authorization=Bearer one {own}");
        let api = format!(r#"PUT {url} if-match="6" authorization=Bearer one {own} content-length=2"#);
        assert_eq!(heads, [&*token, &user, &token, &user, &api]);
        assert!(bodies[0].starts_with("grant_type=authorization_code&code=one&"));
        assert_eq!(bodies[4], "{}");
        server.close(Duration::ZERO).await;
    });
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

/// A certificate for a client with `key`. The library leaves the check of its signature to the provider.
fn certificate(key: &Handle) -> TlsIdentity {
    let mut leaf = include_bytes!("../../../tests/x509/es256-leaf.der").to_vec();
    let other = x509::Certificate::parse(&leaf).expect("a certificate").key().to_bytes();
    let at = leaf
        .windows(other.len())
        .position(|part| part == other)
        .expect("its key");
    leaf[at..at + other.len()].copy_from_slice(&key.public_key());
    TlsIdentity::new(key, &leaf).expect("an identity")
}

/// Whether the DPoP proof in the request `head` has the nonce of the provider.
fn fresh((head, _): &(String, String)) -> bool {
    let (_, proof) = head.split_once(" dpop=").expect("a proof");
    let claims = proof.split('.').nth(1).expect("the claims").as_bytes();
    let mut text = vec![0; claims.len()];
    Url.decode(claims, &mut text).expect("base64url");
    String::from_utf8_lossy(&text).contains(r#""nonce":"fresh""#)
}

/// Contract: a provider can ask for its nonce in the proof of a token request, and the next proof has it. A request that
/// needs a client certificate does not go without it.
#[test]
fn a_provider_gets_the_proof_that_it_asks_for_and_no_request_without_its_certificate() {
    let dir = tempdir("proof");
    run(async {
        let (server, seen) = provider(|_, count| match count {
            1 => answer(400, &[("dpop-nonce", "fresh")], r#"{"error":"use_dpop_nonce"}"#),
            _ => answer(400, &[], r#"{"error":"invalid_grant"}"#),
        })
        .await;
        let custody = FileCustody::open(&dir, Isolation::User).expect("a custody");
        let mut random = ChaCha20Rng::from_seed([1; 32]);
        let key = custody
            .key(KeyId::from_bytes([1; 16]), Algorithm::Es256, &mut random)
            .await;
        let key = key.expect("a key");
        let keys = jose::key_set(&[&key]).expect("a key set");
        let github = oidc::Config::github("app", REDIRECT, "secret");
        let sign_up = async |token_binding| {
            let (fetch, net) = tokio_client(Egress::Loopback);
            net.lock().expect("the network").lookups.push(vec![server.local_addr()]);
            let config = oidc::Config {
                issuer: SITE,
                security: Security {
                    token_binding,
                    ..github.security
                },
                algorithms: &[Algorithm::Es256],
                metadata: Metadata::Static {
                    authorization_endpoint: "https://server.test/authorize",
                    token_endpoint: "https://server.test/token",
                    pushed_authorization_request_endpoint: None,
                    end_session_endpoint: None,
                    backchannel_logout_supported: false,
                    iss_parameter: IssParameter::Optional,
                    key_set: keys.as_bytes(),
                },
                ..github
            };
            let name = Name::new("alice").expect("a name");
            let auth = site(&dir, &config, fetch).await;
            let refused = back(&auth, ProviderAction::SignUp(&name)).await.err();
            (refused, core::mem::take(&mut *seen.lock().expect("the requests")))
        };
        let (_, seen) = sign_up(TokenBinding::Dpop(&key)).await;
        assert_eq!(seen.iter().map(fresh).collect::<Vec<_>>(), [false, true]);
        let (refused, seen) = sign_up(TokenBinding::Certificate(&certificate(&key))).await;
        let expected = oidc::Error::Fetch(FetchError::TlsIdentity);
        assert!(matches!(refused, Some(auth::Error::Provider(error)) if error == expected));
        assert_eq!(seen, []);
        server.close(Duration::ZERO).await;
    });
    std::fs::remove_dir_all(&dir).expect("remove the directory");
}

fn tempdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("rsauthnz-fetch-{name}-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a directory");
    dir
}

/// Contract: the client serves a task that moves between the workers of rsasync.
#[cfg(all(
    feature = "rsasync",
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn a_movable_rsasync_task_reads_a_document() {
    use core::alloc::Layout;
    use core::num::NonZeroU32;
    use rsasync::runtime::{ReceiveBuffers, Runtime};

    let slot = Layout::new::<[u8; tls::RECORD_BYTES_MAX]>();
    let buffers = ReceiveBuffers::new(NonZeroU32::new(16).expect("slots"), slot);
    let runtime = Runtime::builder().movable_workers(1).receive_buffers(Some(buffers));
    let runtime = runtime.build().expect("a runtime");
    let blocking = runtime.handle().expect("a handle");
    let blocking = rsnetwork_rsasync::Blocking::new(blocking.blocking().expect("a blocking service").clone());
    let given = runtime.block_on(async {
        let host = Host::tls(identity(), host::Limits::DEFAULT, |_, _, _| {}).expect("a host");
        let handler = |_: Received<Vec<u8>>| core::future::ready(answer(200, &[], BODY));
        let server = host
            .rsasync((Ipv4Addr::LOCALHOST, 0).into(), handler)
            .await
            .expect("a server");
        let dialer = rsnetwork_rsasync::client::Dialer::<rsasync::movable::UdpSocket>::new(blocking, None);
        let (fetch, net) = client(dialer, Egress::Loopback);
        net.lock().expect("the network").lookups.push(vec![server.local_addr()]);
        let task = rsasync::task::spawn_movable(async move { fetch.document(URL).await });
        let given = task.expect("a task").await;
        server.close(Duration::ZERO).await;
        given
    });
    let document = given.expect("the runtime").expect("the task").expect("a document");
    assert_eq!((&document.bytes[..], document.max_age), (BODY.as_bytes(), None));
}
