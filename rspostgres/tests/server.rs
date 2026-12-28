//! The client against the PostgreSQL servers 15, the oldest supported release, and 19, the newest: of Homebrew on
//! macOS, and of the PostgreSQL apt repository on Linux. Each test starts a cluster of its own in a temporary
//! directory, on a free loopback port, and stops it at its end. A missing server fails the test.
#![cfg(all(
    any(target_os = "macos", target_os = "linux"),
    feature = "tokio",
    feature = "rsasync"
))]

use core::alloc::Layout;
use core::assert_matches;
use core::num::{NonZeroU32, NonZeroUsize};
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::task::Wake;

use rsasync::driver::TcpOptions;
use rsasync::runtime::{ReceiveBuffers, Runtime};
use rscrypto::ChaCha20Rng;
use rsnetwork::tls;
use rspostgres::{
    Bound, ChannelBinding, Connect, Entry, Error, Isolation, Limits, Options, Param, Password, Pool, SqlState, Tls,
};

mod cluster;

use cluster::{CA, Cluster, ECDSA, PASSWORD, tls};

const ED25519_CA: &[u8] = include_bytes!("tls/ed25519-ca.pem");

/// The certificate and the key of a cluster signed with Ed25519.
const ED25519: Option<(&[u8], &[u8])> = Some((
    include_bytes!("tls/ed25519-server.pem"),
    include_bytes!("tls/ed25519-server.key.pem"),
));

/// A client of the Tokio binding, as the superuser, with `password`.
async fn connect(
    cluster: &Cluster,
    tls: &Tls,
    password: &str,
    channel_binding: ChannelBinding,
    limits: Limits,
    entry: Entry,
) -> Result<rspostgres::tokio::Client, Error> {
    let password = Password::new(password.to_owned())?;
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
    let cluster = Cluster::start(version, ECDSA);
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
    let cluster = Cluster::start(version, ECDSA);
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
    let cluster = Cluster::start(version, None);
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
    let cluster = Cluster::start(version, ECDSA);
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
    let cluster = Cluster::start(version, ECDSA);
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
    let cluster = Cluster::start(version, ED25519);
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
    let cluster = Cluster::start(version, ECDSA);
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
        let password = Password::new(PASSWORD.to_owned()).expect("an ASCII password");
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
            let password = Password::new(PASSWORD.to_owned()).expect("an ASCII password");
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
    let cluster = Cluster::start(19, ECDSA);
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

/// Contract: a pool never opens more connections than its bound. At the bound, a caller waits until a connection
/// returns, and gets that connection. A connection that the server closed leaves the pool, so the next caller gets a
/// new one and not a dead one.
#[test]
fn a_pool_waits_at_its_bound_and_drops_a_closed_connection() {
    let cluster = Cluster::start(19, ECDSA);
    let password = Password::new(PASSWORD.to_owned()).expect("an ASCII password");
    let connect = rspostgres::tokio::Connector {
        host: cluster.address().ip().to_string(),
        port: cluster.address().port(),
        tls: tls(CA),
        server: "server.test".into(),
        user: "postgres".into(),
        database: "postgres".into(),
        password,
        entry: Entry::Request,
        channel_binding: ChannelBinding::Required,
        limits: Limits::default(),
        random: std::sync::Mutex::new(ChaCha20Rng::from_seed([3; 32])),
    };
    let pool = Pool::new(connect, NonZeroUsize::MIN);
    run(async {
        let pid = "SELECT pg_backend_pid()::int8";
        let mut first = pool.get().await.expect("a connection");
        let first_pid = single(&mut first, pid)
            .await
            .expect("the process of the first connection");
        let mut waiting = pin!(pool.get());
        let mut context = Context::from_waker(Waker::noop());
        assert!(
            waiting.as_mut().poll(&mut context).is_pending(),
            "a second connection opened past the bound"
        );
        drop(first);
        let mut second = waiting.await.expect("the returned connection");
        assert_eq!(single(&mut second, pid).await, Ok(first_pid));
        let ended = second
            .execute("SELECT pg_terminate_backend(pg_backend_pid())", &[])
            .await;
        assert!(ended.is_err() && second.closed(), "{ended:?}");
        drop(second);
        let mut third = pool.get().await.expect("a new connection");
        assert_ne!(single(&mut third, pid).await, Ok(first_pid));
    });
}

/// Contract: a dropped call leaves nothing in the pool. A server drops the call of a request when its browser goes away.
/// A call that waits leaves no waker, because a waker holds the memory of its task. A call that opens a connection gives
/// its place to a waiting call, or the pool gets smaller with each such browser.
#[test]
fn a_dropped_call_leaves_nothing_in_the_pool() {
    /// A database that never answers its first connection, and refuses each later one.
    struct Slow(AtomicBool);

    impl Connect for Slow {
        type Transport = <rspostgres::tokio::Connector as Connect>::Transport;

        async fn connect(&self) -> Result<rspostgres::tokio::Client, Error> {
            if !self.0.swap(true, Ordering::Relaxed) {
                core::future::pending::<()>().await;
            }
            Err(Error::Closed)
        }
    }

    /// A task, and whether a call woke it.
    #[derive(Default)]
    struct Task(AtomicBool);

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let pool = Pool::new(Slow(AtomicBool::new(false)), NonZeroUsize::MIN);
    let [gone, next] = [(); 2].map(|()| Arc::new(Task::default()));
    let poll = |call: Pin<&mut _>, task: &Arc<Task>| {
        let waker = Waker::from(Arc::clone(task));
        Future::poll(call, &mut Context::from_waker(&waker))
    };
    let [mut opening, mut dropped, mut waiting] = [(); 3].map(|()| Box::pin(pool.get()));
    assert!(poll(opening.as_mut(), &gone).is_pending());
    assert!(poll(dropped.as_mut(), &gone).is_pending());
    assert!(poll(waiting.as_mut(), &next).is_pending());
    drop(dropped);
    assert_eq!(Arc::strong_count(&gone), 1, "the pool holds the task of a dropped call");
    drop(opening);
    assert!(next.0.load(Ordering::Relaxed), "the place of a dropped call is lost");
    assert_matches!(poll(waiting.as_mut(), &next), Poll::Ready(Err(Error::Closed)));
}
