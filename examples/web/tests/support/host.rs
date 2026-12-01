//! The host of the resource runs: the example on a loopback port as its binaries serve it.

use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::Memory;
use rscrypto::ChaCha20Rng;
use tokio::sync::oneshot;

/// The origin of the site of each run.
pub(crate) const ORIGIN: &str = "http://localhost:8080";

/// The example on a loopback port, as its binaries serve it: `web::serve` on a thread with the runtime of
/// `web::runtime`, and the clock of the system.
pub(crate) struct Host {
    pub(crate) address: SocketAddr,
    stop: oneshot::Sender<()>,
    server: JoinHandle<std::io::Result<()>>,
    issuer_dir: std::path::PathBuf,
}

impl Host {
    /// Starts the example on `store`.
    pub(crate) fn start(store: Memory) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let issuer_dir = std::env::temp_dir().join(format!(
            "rsauthnz-web-load-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let clock: web::Clock = Arc::new(|| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("a time after 1970");
            Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::SystemClock)
        });
        let store = store.with_clock(Arc::clone(&clock));
        let app = web::App::new(ORIGIN, store, clock, ChaCha20Rng::from_seed([5; 32]), &issuer_dir).expect("the app");
        let app = Arc::new(app);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
        listener.set_nonblocking(true).expect("a listener that does not block");
        let address = listener.local_addr().expect("an address");
        let (stop, stopped) = oneshot::channel();
        let server = std::thread::spawn(move || {
            web::runtime()?.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let shutdown = async {
                    stopped.await.expect("the run stops the server");
                };
                web::serve(listener, web::router(app), shutdown).await
            })
        });
        Self {
            address,
            stop,
            server,
            issuer_dir,
        }
    }

    /// Stops the server as Ctrl-C does. Gives the result of `web::serve` after the thread of the server ends. The
    /// wait does not block the runtime of the caller: the server ends a connection only after its client answers.
    pub(crate) async fn stop(self) -> std::io::Result<()> {
        self.stop.send(()).expect("the server runs");
        let server = self.server;
        let result = tokio::task::spawn_blocking(move || server.join().expect("the thread of the server"))
            .await
            .expect("the wait for the server");
        std::fs::remove_dir_all(&self.issuer_dir).expect("remove the issuer directory");
        result
    }
}
