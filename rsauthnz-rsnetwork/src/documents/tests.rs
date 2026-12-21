//! A loopback HTTPS peer with the public test identity for server.test.

use core::cell::Cell;
use core::future::{pending, ready};
use core::net::Ipv4Addr;
use std::assert_matches;
use std::net::TcpListener;
use std::thread;
use std::time::Instant;

use rsnetwork::body::Part;
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::tls::{CertificateDer, Identity, PrivateKeyDer, ServerConfig, ServerOptions, Stream, StreamLimits};
use rsnetwork_tokio::Clock;
use tokio::net::TcpStream;
use tokio::runtime::{Builder, Runtime};

use super::*;

type Socket = rsnetwork_tokio::Socket<client::Http1>;
const WAIT: Duration = Duration::from_secs(5);
const BODY: &str = r#"{"client_id":"https://server.test/client.json","redirect_uris":["https://server.test/cb"]}"#;

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Tokio runtime")
}

fn loopback() -> Fetch {
    let root = include_bytes!("../../tests/support/ca.der");
    let mut fetch = Fetch::with_trust(Trust::Roots(&[CertificateDer::from(root.as_slice())])).expect("test root");
    fetch.egress = Egress::Loopback;
    fetch
}

fn local(name: &str, port: u16, _: NonZeroUsize) -> core::future::Ready<Result<io::Result<Vec<SocketAddr>>, Error>> {
    assert_eq!(name, "server.test");
    ready(Ok(Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))])))
}

// The peer can send an incomplete HTTP body on a clean TLS stream.
fn peer(answer: String, delay: Duration) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port();
    let server = thread::spawn(move || {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).expect("Tokio listener");
            let (tcp, _) = tokio::time::timeout(WAIT, listener.accept())
                .await
                .expect("connection")
                .expect("accept");
            let budget = Budget::new(NonZeroU64::new(8 << 20).expect("positive budget"));
            let server = ServerConfig::new(ServerOptions {
                profile: tls::Profile::default(),
                identity: Identity {
                    chain: vec![CertificateDer::from(
                        include_bytes!("../../tests/support/server.der").to_vec(),
                    )],
                    key: PrivateKeyDer::try_from(include_bytes!("../../tests/support/server.key.der").to_vec())
                        .expect("test key"),
                },
                client_roots: None,
                protocols: &[b"http/1.1"],
                resumption: Resumption::Off,
                budget: &budget,
                clock: Arc::new(DefaultTimeProvider),
                entropy: Entropy::System,
                diagnostics: Default::default(),
            })
            .expect("test server");
            let limits = StreamLimits {
                tls: tls::Limits::DEFAULT,
                queue: client::Limits::DEFAULT.queue,
                handshake_timeout: Some(WAIT),
            };
            let core = Stream::accept(&server, limits, Clock.domain(), &budget).expect("TLS");
            let pools = Pools::new(
                &budget,
                NonZeroU32::new(8).expect("slots"),
                Layout::new::<[u8; tls::RECORD_BYTES_MAX]>(),
            );
            let mut stream = rsnetwork_tokio::tls::Stream::new(core, tcp, pools).expect("TLS socket");
            let mut bytes = Vec::new();
            const HEAD_MAX: usize = 1024;
            while !bytes.ends_with(b"\r\n\r\n") {
                let part = tokio::time::timeout(WAIT, stream.next())
                    .await
                    .expect("request timeout")
                    .expect("request");
                let Part::Data(data) = part else {
                    panic!("incomplete request")
                };
                assert!(!data.bytes().is_empty() && bytes.len() + data.bytes().len() <= HEAD_MAX);
                bytes.extend_from_slice(data.bytes());
            }
            let request = str::from_utf8(&bytes).expect("ASCII request").to_ascii_lowercase();
            assert!(request.starts_with("get /client.json http/1.1\r\n"));
            assert!(request.contains(&format!("\r\nhost: server.test:{port}\r\n")));
            assert!(request.contains("\r\naccept: application/json\r\n"));
            assert!(request.contains("\r\naccept-encoding: identity\r\n"));
            assert!(!request.contains("\r\ncookie:"));
            if !delay.is_zero() {
                stream
                    .write(&Lease::from(&b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{"[..]))
                    .await
                    .expect("first byte");
                // Drive the first byte to the peer. A client that waits too long gets the whole document.
                if tokio::time::timeout(delay, stream.next()).await.is_err() {
                    let _sent = stream.write(&Lease::from(&b"}"[..])).await;
                }
            } else {
                stream.write(&Lease::from(answer.into_bytes())).await.expect("answer");
            }
            let _closed = stream.close().await;
        });
    });
    (format!("https://server.test:{port}/client.json"), server)
}

#[test]
fn only_a_complete_200_document_within_the_limit_gives_its_body_and_cache_lifetime() {
    let fetch = loopback();
    runtime().block_on(async {
        let full = format!("{BODY:width$}", width = DOCUMENT_BYTES_MAX);
        let headers = "Cache-Control: private, x=\"one, max-age=1, two\"\r\nCache-Control: MaX-AgE=\"620\"";
        let (url, server) = peer(
            format!("HTTP/1.1 200 OK\r\n{headers}\r\nContent-Length: 5120\r\n\r\n{full}"),
            Duration::ZERO,
        );
        let document = fetch.get::<Socket, _, _>(&url, local, TcpStream::connect).await;
        server.join().expect("complete answer");
        assert_eq!(
            document,
            Some(DocumentBody {
                bytes: full.as_bytes().to_vec(),
                max_age: Some(Duration::from_secs(620))
            })
        );

        for (reason, answer) in [
            (
                "redirect",
                "302 Found\r\nLocation: https://server.test/other\r\nContent-Length: 2\r\n\r\n{}".to_owned(),
            ),
            ("missing", "404 Not Found\r\nContent-Length: 2\r\n\r\n{}".to_owned()),
            ("too long", format!("200 OK\r\nContent-Length: 5121\r\n\r\n{full}X")),
            (
                "too large",
                format!("200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1400\r\n{full}\r\n1\r\nX\r\n0\r\n\r\n"),
            ),
            ("truncated", format!("200 OK\r\nContent-Length: 5120\r\n\r\n{BODY}")),
            (
                "content coding",
                "200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}".to_owned(),
            ),
        ] {
            let (url, server) = peer(format!("HTTP/1.1 {answer}"), Duration::ZERO);
            let result = fetch.get::<Socket, _, _>(&url, local, TcpStream::connect).await;
            server.join().expect("peer");
            assert_eq!(result, None, "{reason}");
        }
    });
}

#[test]
fn the_deadline_stops_a_pending_lookup_and_a_body_that_ends_late() {
    let mut fetch = loopback();
    runtime().block_on(async {
        fetch.timeout = Duration::from_millis(20);
        let lookup = fetch.get::<Socket, _, _>(
            "https://server.test/client.json",
            |_, _, _| pending(),
            TcpStream::connect,
        );
        assert_eq!(tokio::time::timeout(WAIT, lookup).await.expect("lookup deadline"), None);
        fetch.timeout = Duration::from_millis(500);
        let (url, server) = peer(String::new(), Duration::from_millis(900));
        let start = Instant::now();
        let document = fetch.get::<Socket, _, _>(&url, local, TcpStream::connect).await;
        assert!(start.elapsed() >= fetch.timeout);
        server.join().expect("late answer");
        assert_eq!(document, None);
    });
}

#[test]
fn a_refused_address_in_any_position_stops_the_fetch_before_connect() {
    async fn refused(address: SocketAddr) -> io::Result<TcpStream> {
        panic!("attempt to connect to {address}")
    }

    let mut fetch = Fetch::new().expect("system roots");
    runtime().block_on(async {
        let blocked = "0.0.0.0 10.1.2.3 100.64.0.1 127.0.0.1 169.254.1.2 172.31.0.1 192.0.0.9 192.0.2.1
            192.31.196.3 192.52.193.1 192.88.99.2 192.168.0.1 192.175.48.4 198.18.0.1 198.51.100.1 203.0.113.1
            224.0.0.1 255.255.255.255 ::1 fe80::1 fc00::1 ::ffff:8.8.8.8 64:ff9b::808:808 2001:1::1 2001:db8::1
            2002::1 2620:4f:8000::1 3fff:fff::1 ff02::1";
        for ip in blocked.split_ascii_whitespace() {
            let special = SocketAddr::new(ip.parse().expect("address"), 443);
            let public = SocketAddr::from(([8, 8, 8, 8], 443));
            for addresses in [vec![special], vec![public, special], vec![special, public]] {
                let result = fetch
                    .get::<Socket, _, _>(
                        "https://server.test/client.json",
                        |_, _, _| ready(Ok(Ok(addresses.clone()))),
                        refused,
                    )
                    .await;
                assert_eq!(result, None);
            }
        }
        fetch.egress = Egress::Loopback;
        let result = fetch
            .get::<Socket, _, _>("https://[2606:4700:4700::1111]/client.json", local, refused)
            .await;
        assert_eq!(result, None);
    });
}

#[test]
fn dns_rebinding_cannot_redirect_the_connection_to_loopback() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("refused destination");
    listener.set_nonblocking(true).expect("nonblocking");
    let refused = listener.local_addr().expect("address");
    let url = format!("https://server.test:{}/client.json", refused.port());
    let public = SocketAddr::from(([8, 8, 8, 8], refused.port()));
    let lookups = Cell::new(0);
    let destination = Cell::new(None);
    let mut fetch = Fetch::new().expect("system trust");
    fetch.timeout = Duration::from_millis(250);
    runtime().block_on(async {
        let result = fetch
            .get::<Socket, _, _>(
                &url,
                |name, port, _| {
                    assert_eq!((name, port), ("server.test", refused.port()));
                    lookups.update(|count| count + 1);
                    ready(Ok(Ok(vec![if lookups.get() == 1 { public } else { refused }])))
                },
                |address| {
                    destination.set(Some(address));
                    async move {
                        if address == refused {
                            TcpStream::connect(address).await
                        } else {
                            Err(io::ErrorKind::ConnectionRefused.into())
                        }
                    }
                },
            )
            .await;
        assert_eq!(result, None);
    });
    assert_matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock);
    assert_eq!((lookups.get(), destination.get()), (1, Some(public)));
}

#[cfg(all(
    feature = "rsasync",
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn a_movable_rsasync_fetch_reads_a_complete_chunked_document() {
    use rsasync::runtime::{ReceiveBuffers, Runtime};
    use rsasync::task::{Outcome, spawn_movable};

    let buffers = ReceiveBuffers::new(NonZeroU32::new(16).expect("slots"), Layout::new::<[u8; 17 * 1024]>());
    let runtime = Runtime::builder()
        .movable_workers(1)
        .receive_buffers(Some(buffers))
        .build()
        .expect("movable runtime");
    let (url, server) = peer(
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{BODY}\r\n0\r\n\r\n",
            BODY.len()
        ),
        Duration::ZERO,
    );
    let result = runtime
        .block_on(async {
            let task = spawn_movable(async move {
                type Movable = rsnetwork_rsasync::Socket<rsasync::movable::TcpStream, client::Http1>;
                loopback()
                    .get::<Movable, _, _>(&url, local, Fetch::connect_movable)
                    .await
            })
            .expect("spawn");
            task.join().await
        })
        .expect("root");
    server.join().expect("chunked answer");
    assert_matches!(result, Outcome::Completed(Some(body)) if body.bytes == BODY.as_bytes() && body.max_age.is_none());
}
