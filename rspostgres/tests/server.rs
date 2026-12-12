//! The client against the PostgreSQL servers of Homebrew on this Mac: 15, the oldest supported release, and 19, the
//! newest. Each test starts a cluster of its own in a temporary directory, on a free loopback port, and stops it at
//! its end. A missing server fails the test.
#![cfg(all(target_os = "macos", feature = "tokio", feature = "rsasync"))]

use core::alloc::Layout;
use core::assert_matches;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64};
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use std::fs::{self, File};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

use rsasync::driver::TcpOptions;
use rsasync::runtime::{ReceiveBuffers, Runtime};
use rscrypto::{ChaCha20Rng, SecretString};
use rsnetwork::capacity::Budget;
use rsnetwork::diagnostic::Sinks;
use rsnetwork::host::Pools;
use rsnetwork::tls::{self, CertificateDer, ClientOptions, DefaultTimeProvider, Entropy, Resumption};
use rspostgres::{Bound, ChannelBinding, Entry, Error, Isolation, Limits, Options, Param, Password, SqlState, Tls};

const PASSWORD: &str = "the password of the test superuser";
const CA: &[u8] = include_bytes!("tls/ca.der");
const ED25519_CA: &[u8] = include_bytes!("tls/ed25519-ca.der");

/// The longest wait for a cluster to accept connections.
const PATIENCE: Duration = Duration::from_secs(60);

/// The certificate of a cluster: ECDSA P-256 signed with ECDSA and SHA-256, Ed25519 signed with Ed25519, or no TLS.
#[derive(Clone, Copy)]
enum Certificate {
    Ecdsa,
    Ed25519,
    None,
}

/// A running cluster, which stops and leaves no file at its drop.
struct Cluster {
    dir: PathBuf,
    server: Child,
    port: u16,
}

impl Cluster {
    fn start(version: u32, certificate: Certificate) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let bin = PathBuf::from(format!("/opt/homebrew/opt/postgresql@{version}/bin"));
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rspostgres-{}-{version}-{id}", std::process::id()));
        let data = dir.join("data");
        fs::create_dir_all(&dir).expect("the directory of the cluster");
        let password = dir.join("password");
        fs::write(&password, PASSWORD).expect("the password file");
        let initdb = Command::new(bin.join("initdb"))
            .arg("-D")
            .arg(&data)
            .args(["-U", "postgres", "--auth=scram-sha-256", "-E", "UTF8", "--no-sync"])
            .arg(format!("--pwfile={}", password.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let made = initdb.as_ref().is_ok_and(std::process::ExitStatus::success);
        assert!(made, "initdb of PostgreSQL {version} at {}: {initdb:?}", bin.display());
        let (ssl, host, files) = match certificate {
            Certificate::Ecdsa => ("on", "hostssl", Some(("server.pem", "server.key.pem"))),
            Certificate::Ed25519 => ("on", "hostssl", Some(("ed25519-server.pem", "ed25519-server.key.pem"))),
            Certificate::None => ("off", "host", None),
        };
        fs::write(
            data.join("pg_hba.conf"),
            format!("{host} all all 127.0.0.1/32 scram-sha-256\n"),
        )
        .expect("the pg_hba.conf of the cluster");
        if let Some((certificate, key)) = files {
            let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/tls");
            fs::copy(fixtures.join(certificate), data.join("server.crt")).expect("the certificate of the server");
            // PostgreSQL refuses a key that the group or others can read.
            let key = fs::read(fixtures.join(key)).expect("the key fixture");
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(data.join("server.key"));
            file.and_then(|mut file| file.write_all(&key))
                .expect("the key of the server");
        }
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).and_then(|listener| listener.local_addr());
        let port = free.expect("a free loopback port").port();
        let log = dir.join("log");
        let server = Command::new(bin.join("postgres"))
            .arg("-D")
            .arg(&data)
            .args(["-c", &format!("port={port}"), "-c", "listen_addresses=127.0.0.1"])
            .args([
                "-c",
                &format!("unix_socket_directories={}", dir.display()),
                "-c",
                &format!("ssl={ssl}"),
            ])
            .args(["-c", "fsync=off"])
            .stdout(Stdio::null())
            .stderr(File::create(&log).expect("the log of the server"))
            .spawn()
            .expect("the server");
        let cluster = Self { dir, server, port };
        let start = Instant::now();
        let read = || fs::read_to_string(&log).expect("the log of the server");
        while !read().contains("ready to accept connections") {
            assert!(
                start.elapsed() < PATIENCE,
                "PostgreSQL {version} did not start: {}",
                read()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        cluster
    }

    fn address(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        // The fast shutdown, which ends each connection and removes the shared memory of the cluster.
        let pid = self.server.id().to_string();
        let stopped = Command::new("/bin/kill")
            .args(["-INT", &pid])
            .status()
            .is_ok_and(|status| status.success());
        if !stopped {
            drop(self.server.kill());
        }
        drop(self.server.wait());
        drop(fs::remove_dir_all(&self.dir));
    }
}

/// The TLS of a client that trusts `ca`.
fn tls(ca: &[u8]) -> Tls {
    let budget = Budget::new(NonZeroU64::new(1 << 26).expect("not zero"));
    let slot = Layout::array::<u8>(tls::RECORD_BYTES_MAX).expect("the layout of a record");
    let pools = Pools::new(&budget, NonZeroU32::new(16).expect("not zero"), slot);
    let options = ClientOptions {
        roots: &[CertificateDer::from(ca.to_vec())],
        identity: None,
        protocols: &[],
        resumption: Resumption::Off,
        budget: &budget,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::Seeded(tls::ChaCha20Rng::from_seed([1; 32])),
        diagnostics: Sinks::default(),
    };
    Tls::new(options, pools).expect("the TLS of the client")
}

/// A client of the Tokio binding, as the superuser, with `password`.
async fn connect(
    cluster: &Cluster,
    tls: &Tls,
    password: &str,
    channel_binding: ChannelBinding,
    limits: Limits,
    entry: Entry,
) -> Result<rspostgres::tokio::Client, Error> {
    let password = Password::new(SecretString::from_string(password.to_owned()))?;
    let options = options(&password, channel_binding, limits, entry);
    let tcp = tokio::net::TcpStream::connect(cluster.address())
        .await
        .map_err(|error| Error::Io(error.kind()))?;
    rspostgres::tokio::start(tcp, tls, &options, &mut ChaCha20Rng::from_seed([2; 32])).await
}

fn options(password: &Password, channel_binding: ChannelBinding, limits: Limits, entry: Entry) -> Options<'_> {
    Options {
        server: "server.test",
        entry,
        user: "postgres",
        database: "postgres",
        password,
        channel_binding,
        limits,
    }
}

/// A client with the defaults: TLS by the SSLRequest, and channel binding required.
async fn client(cluster: &Cluster, tls: &Tls) -> rspostgres::tokio::Client {
    let connected = connect(
        cluster,
        tls,
        PASSWORD,
        ChannelBinding::Required,
        Limits::default(),
        Entry::Request,
    );
    connected.await.expect("a client")
}

fn run<F: Future>(test: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.expect("a runtime").block_on(test)
}

/// The value of the first column of the first row of `sql`.
async fn single<B>(client: &mut rspostgres::Client<B>, sql: &str) -> Result<i64, Error>
where
    B: rsnetwork::bind::Transport<Connection = tls::Stream>,
{
    client.query(sql, &[]).await?.get(0).ok_or(Error::Value)?.get(0)
}

fn write_skew(version: u32) {
    let cluster = Cluster::start(version, Certificate::Ecdsa);
    let tls = tls(CA);
    run(async {
        let mut setup = client(&cluster, &tls).await;
        let created = setup.execute("CREATE TABLE oncall (id int8 PRIMARY KEY, active bool NOT NULL)", &[]);
        created.await.expect("the table");
        let inserted = setup.execute(
            "INSERT INTO oncall VALUES ($1, true), ($2, true)",
            &[Param::I64(1), Param::I64(2)],
        );
        assert_eq!(inserted.await, Ok(2));
        let (mut a, mut b) = (client(&cluster, &tls).await, client(&cluster, &tls).await);
        let count = "SELECT count(*) FROM oncall WHERE active";
        let leave = "UPDATE oncall SET active = false WHERE id = $1";
        // Each transaction sees two people on call, so each lets one leave: together they leave none.
        let mut first = a.transaction(Isolation::Serializable).await.expect("a transaction");
        let mut second = b.transaction(Isolation::Serializable).await.expect("a transaction");
        for transaction in [&mut first, &mut second] {
            let rows = transaction.query(count, &[]).await.expect("the count");
            assert_eq!(rows.get(0).expect("a row").get::<i64>(0), Ok(2));
        }
        assert_eq!(first.execute(leave, &[Param::I64(1)]).await, Ok(1));
        let left = second.execute(leave, &[Param::I64(2)]).await;
        let outcomes = [
            first.commit().await,
            async {
                left?;
                second.commit().await
            }
            .await,
        ];
        let conflict = Err(Error::Conflict(SqlState::SERIALIZATION_FAILURE));
        assert_eq!(
            outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
            1,
            "{outcomes:?}"
        );
        assert!(outcomes.contains(&conflict), "{outcomes:?}");
        assert_eq!(single(&mut setup, count).await, Ok(1));
        for client in [setup, a, b] {
            client.close().await.expect("a clean close");
        }
    });
}

fn wrong_password(version: u32) {
    let cluster = Cluster::start(version, Certificate::Ecdsa);
    let tls = tls(CA);
    let wrong = "a password that the server does not know";
    let refused = run(connect(
        &cluster,
        &tls,
        wrong,
        ChannelBinding::Required,
        Limits::default(),
        Entry::Request,
    ));
    let error = refused.expect_err("a wrong password");
    assert_eq!(error, Error::Authentication);
    assert!(!format!("{error:?} {error}").contains(wrong));
}

fn no_tls(version: u32) {
    let cluster = Cluster::start(version, Certificate::None);
    let tls = tls(CA);
    let refused = run(connect(
        &cluster,
        &tls,
        PASSWORD,
        ChannelBinding::Required,
        Limits::default(),
        Entry::Request,
    ));
    assert_eq!(refused.expect_err("a server with no TLS"), Error::TlsRefused);
}

fn message_bound(version: u32) {
    let cluster = Cluster::start(version, Certificate::Ecdsa);
    let tls = tls(CA);
    let limits = Limits {
        message_bytes_max: 4096,
        ..Limits::default()
    };
    run(async {
        let mut client = connect(
            &cluster,
            &tls,
            PASSWORD,
            ChannelBinding::Required,
            limits,
            Entry::Request,
        )
        .await
        .expect("a client");
        let large = client.query("SELECT repeat('x', 8192)", &[]).await;
        assert_eq!(large, Err(Error::Bound(Bound::Message)));
        assert_eq!(single(&mut client, "SELECT 1::int8").await, Err(Error::Closed));
    });
}

fn row_bound(version: u32) {
    let cluster = Cluster::start(version, Certificate::Ecdsa);
    let tls = tls(CA);
    let limits = Limits {
        rows_max: 2,
        ..Limits::default()
    };
    run(async {
        let mut client = connect(
            &cluster,
            &tls,
            PASSWORD,
            ChannelBinding::Required,
            limits,
            Entry::Request,
        )
        .await
        .expect("a client");
        let many = client.query("SELECT generate_series(1, 3)::int8", &[]).await;
        assert_eq!(many, Err(Error::Bound(Bound::Rows)));
        assert_eq!(single(&mut client, "SELECT 7::int8").await, Ok(7));
        client.close().await.expect("a clean close");
    });
}

fn no_endpoint_hash(version: u32) {
    let cluster = Cluster::start(version, Certificate::Ed25519);
    let tls = tls(ED25519_CA);
    run(async {
        let required = connect(
            &cluster,
            &tls,
            PASSWORD,
            ChannelBinding::Required,
            Limits::default(),
            Entry::Request,
        );
        assert_matches!(required.await, Err(Error::ChannelBinding));
        let offered = connect(
            &cluster,
            &tls,
            PASSWORD,
            ChannelBinding::Offered,
            Limits::default(),
            Entry::Request,
        );
        let mut client = offered.await.expect("a client with no channel binding");
        assert_eq!(single(&mut client, "SELECT 1::int8").await, Ok(1));
        client.close().await.expect("a clean close");
    });
}

fn rsasync_binding(version: u32) {
    let cluster = Cluster::start(version, Certificate::Ecdsa);
    let address = cluster.address();
    let buffer = Layout::array::<u8>(17 * 1024).expect("the layout of a buffer");
    let buffers = || Some(ReceiveBuffers::new(NonZeroU32::new(64).expect("not zero"), buffer));
    let local = Runtime::builder()
        .receive_buffers(buffers())
        .build()
        .expect("a runtime");
    let served = local.block_on(async {
        let connect = rsasync::local::TcpStream::connect(address, TcpOptions::default()).expect("a driver");
        let tcp = connect.await.expect("the driver").expect("a TCP connection");
        let password = Password::new(SecretString::from_string(PASSWORD.to_owned())).expect("an ASCII password");
        let options = options(&password, ChannelBinding::Required, Limits::default(), Entry::Request);
        let mut random = ChaCha20Rng::from_seed([3; 32]);
        let started = rspostgres::rsasync::start_local(tcp, &tls(CA), &options, &mut random).await;
        let mut client = started.expect("a client on a local stream");
        let served = single(&mut client, "SELECT 1::int8").await;
        client.close().await.expect("a clean close");
        served
    });
    assert_eq!(served.expect("the root of the runtime"), Ok(1));
    let movable = Runtime::builder()
        .movable_workers(2)
        .receive_buffers(buffers())
        .build()
        .expect("a runtime");
    let served = movable.block_on(async move {
        let task = rsasync::task::spawn_movable(async move {
            let connect = rsasync::movable::TcpStream::connect(address, TcpOptions::default()).expect("a driver");
            let tcp = connect.await.expect("the driver").expect("a TCP connection");
            let password = Password::new(SecretString::from_string(PASSWORD.to_owned())).expect("an ASCII password");
            let options = options(&password, ChannelBinding::Required, Limits::default(), Entry::Request);
            let mut random = ChaCha20Rng::from_seed([4; 32]);
            let started = rspostgres::rsasync::start_movable(tcp, &tls(CA), &options, &mut random).await;
            let mut client = started.expect("a client on a movable stream");
            let served = single(&mut client, "SELECT 2::int8").await;
            client.close().await.expect("a clean close");
            served
        });
        match task {
            Ok(task) => match task.join().await {
                rsasync::task::Outcome::Completed(served) => Some(served),
                _ => None,
            },
            Err(_) => None,
        }
    });
    let completed = served.expect("the root of the runtime");
    assert_eq!(completed.expect("the movable task completed"), Ok(2));
}

macro_rules! versions {
    ($($version:literal => $module:ident),*) => {$(
        mod $module {
            const VERSION: u32 = $version;

            #[test]
            fn a_serializable_write_skew_gives_the_conflict_error() {
                super::write_skew(VERSION);
            }

            #[test]
            fn a_wrong_password_refuses_with_the_authentication_error_and_does_not_show_it() {
                super::wrong_password(VERSION);
            }

            #[test]
            fn a_server_with_no_tls_refuses() {
                super::no_tls(VERSION);
            }

            #[test]
            fn a_message_over_its_bound_refuses_and_closes_the_connection() {
                super::message_bound(VERSION);
            }

            #[test]
            fn a_result_over_its_row_bound_refuses_and_the_connection_serves_again() {
                super::row_bound(VERSION);
            }

            #[test]
            fn a_certificate_with_no_hash_for_channel_binding_refuses_by_default_and_connects_when_offered() {
                super::no_endpoint_hash(VERSION);
            }

            #[test]
            fn the_rsasync_binding_serves_on_a_local_and_a_movable_stream() {
                super::rsasync_binding(VERSION);
            }
        }
    )*};
}

versions!(15 => postgresql_15, 19 => postgresql_19);

/// Direct TLS needs PostgreSQL 17 or later.
#[test]
fn a_direct_tls_connection_with_the_alpn_of_postgresql_serves() {
    let cluster = Cluster::start(19, Certificate::Ecdsa);
    let tls = tls(CA);
    run(async {
        let direct = connect(
            &cluster,
            &tls,
            PASSWORD,
            ChannelBinding::Required,
            Limits::default(),
            Entry::Direct,
        );
        let mut client = direct.await.expect("a client with direct TLS");
        assert_eq!(single(&mut client, "SELECT 1::int8").await, Ok(1));
        client.close().await.expect("a clean close");
    });
}
