//! A PostgreSQL cluster for one test, in a temporary directory and on a free loopback port, and the TLS of a client
//! that trusts it. The binaries come from Homebrew on macOS, and from the packages of the PostgreSQL apt repository on
//! Linux. The tests of `rspostgres` and of `rsauthnz-postgres` share it.

use core::alloc::Layout;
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

use rsnetwork::capacity::Budget;
use rsnetwork::diagnostic::Sinks;
use rsnetwork::host::Pools;
use rsnetwork::tls::{self, CertificateDer, ClientOptions, DefaultTimeProvider, Entropy, Resumption};
use rspostgres::Tls;

pub(crate) const PASSWORD: &str = "the password of the test superuser";
pub(crate) const CA: &[u8] = include_bytes!("../tls/ca.der");

/// The longest wait for a cluster to accept connections.
const PATIENCE: Duration = Duration::from_secs(60);

/// The certificate and the key of a cluster, in PEM: ECDSA P-256 signed with ECDSA and SHA-256.
pub(crate) const ECDSA: Option<(&[u8], &[u8])> = Some((
    include_bytes!("../tls/server.pem"),
    include_bytes!("../tls/server.key.pem"),
));

/// A running cluster, which stops and leaves no file at its drop.
pub(crate) struct Cluster {
    dir: PathBuf,
    command: Command,
    server: Option<Child>,
    port: u16,
}

impl Cluster {
    /// A new cluster of PostgreSQL `version` with TLS on `certificate`, a certificate and its key in PEM, or with no TLS
    /// for `None`.
    pub(crate) fn start(version: u32, certificate: Option<(&[u8], &[u8])>) -> Self {
        Self::configured(version, certificate, &["-c", "fsync=off"])
    }

    /// Use explicit server options so a measurement can keep the default durable writes.
    pub(crate) fn configured(version: u32, certificate: Option<(&[u8], &[u8])>, options: &[&str]) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let bin = PathBuf::from(if cfg!(target_os = "macos") {
            format!("/opt/homebrew/opt/postgresql@{version}/bin")
        } else {
            format!("/usr/lib/postgresql/{version}/bin")
        });
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rspostgres-{}-{version}-{id}", std::process::id()));
        let data = dir.join("data");
        fs::create_dir_all(&dir).expect("the directory of the cluster");
        let password = dir.join("password");
        fs::write(&password, PASSWORD).expect("the password file");
        let initdb = Command::new(bin.join("initdb"))
            .arg("-D")
            .arg(&data)
            .args(["-U", "postgres", "--auth=scram-sha-256", "-E", "UTF8"])
            .arg(format!("--pwfile={}", password.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let made = initdb.as_ref().is_ok_and(std::process::ExitStatus::success);
        assert!(made, "initdb of PostgreSQL {version} at {}: {initdb:?}", bin.display());
        let (ssl, host) = if certificate.is_some() {
            ("on", "hostssl")
        } else {
            ("off", "host")
        };
        fs::write(
            data.join("pg_hba.conf"),
            format!("{host} all all 127.0.0.1/32 scram-sha-256\n"),
        )
        .expect("the pg_hba.conf of the cluster");
        if let Some((certificate, key)) = certificate {
            fs::write(data.join("server.crt"), certificate).expect("the certificate of the server");
            // PostgreSQL refuses a key that the group or others can read.
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(data.join("server.key"));
            file.and_then(|mut file| file.write_all(key))
                .expect("the key of the server");
        }
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).and_then(|listener| listener.local_addr());
        let port = free.expect("a free loopback port").port();
        let mut command = Command::new(bin.join("postgres"));
        command
            .env("LC_MESSAGES", "C")
            .arg("-D")
            .arg(&data)
            .args(["-c", &format!("port={port}"), "-c", "listen_addresses=127.0.0.1"])
            .args([
                "-c",
                &format!("unix_socket_directories={}", dir.display()),
                "-c",
                &format!("ssl={ssl}"),
            ])
            .args(options)
            .stdout(Stdio::null());
        let mut cluster = Self {
            dir,
            command,
            server: None,
            port,
        };
        cluster.launch();
        cluster
    }

    /// Start the same data directory with the same options. Read only this start's log.
    pub(crate) fn launch(&mut self) {
        assert!(self.server.is_none());
        self.server = Some(
            self.command
                .stderr(File::create(self.dir.join("log")).expect("the log of the server"))
                .spawn()
                .expect("the server"),
        );
        let start = Instant::now();
        while !self.log().contains("ready to accept connections") {
            assert!(
                start.elapsed() < PATIENCE
                    && self
                        .server
                        .as_mut()
                        .expect("the server")
                        .try_wait()
                        .expect("status")
                        .is_none(),
                "PostgreSQL did not start: {}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn stop(&mut self, signal: &str) {
        let Some(mut server) = self.server.take() else { return };
        if server.try_wait().expect("status").is_some() {
            return;
        }
        let stopped = Command::new("/bin/kill")
            .args([signal, &server.id().to_string()])
            .status()
            .is_ok_and(|status| status.success());
        if !stopped {
            drop(server.kill());
        }
        drop(server.wait());
    }

    pub(crate) fn log(&self) -> String {
        fs::read_to_string(self.dir.join("log")).expect("the log of the server")
    }

    pub(crate) fn address(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        // The fast shutdown, which ends each connection and removes the shared memory of the cluster.
        self.stop("-INT");
        drop(fs::remove_dir_all(&self.dir));
    }
}

/// The TLS of a client that trusts `ca`.
pub(crate) fn tls(ca: &[u8]) -> Tls {
    let budget = Budget::new(NonZeroU64::new(1 << 26).expect("not zero"));
    let slot = Layout::array::<u8>(tls::RECORD_BYTES_MAX).expect("the layout of a record");
    let pools = Pools::new(&budget, NonZeroU32::new(16).expect("not zero"), slot);
    let options = ClientOptions {
        profile: tls::Profile::default(),
        trust: tls::Trust::Roots(&[CertificateDer::from(ca)]),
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
