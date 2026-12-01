//! The bank of the operation approval example on `http://localhost:8090`. The store is in memory, so a restart loses
//! each account, grant, approval, and payment. The site secret and the issuer key are in file custody.
//!
//! ```sh
//! cargo run --locked -p operation-approval --bin bank [-- DIRECTORY]
//! ```

#[cfg(not(target_os = "linux"))]
use core::time::Duration;
use std::path::PathBuf;
use std::sync::Arc;

use operation_approval::{Bank, Clock, Error, ORIGIN};
use rsasync::clock::PhysicalClock;

/// The bound of the system clock that the operator states, on a system that gives none: macOS and Windows. On Linux,
/// the kernel gives its maximum error, and a clock that is not synchronized has no bound, so the start refuses.
#[cfg(not(target_os = "linux"))]
const STATED_BOUND: Duration = Duration::from_secs(1);

#[tokio::main]
#[expect(
    clippy::print_stdout,
    reason = "the example prints the address of the bank for the operator"
)]
async fn main() -> Result<(), Error> {
    let directory = match std::env::args_os().nth(1) {
        Some(directory) => PathBuf::from(directory),
        None => std::env::home_dir()
            .ok_or("no home directory for the keys of the bank")?
            .join(".rsauthnz-bank-example"),
    };
    let system = PhysicalClock::new()?;
    #[cfg(not(target_os = "linux"))]
    let system = system.with_bound(STATED_BOUND);
    let clock: Clock = Arc::new(move || system.read());
    let bank = Bank::start(ORIGIN, &directory, clock).await?;
    let listener = tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 8090)).await?;
    println!("Serving {ORIGIN}. The store is in memory: a restart of this process loses each account.");
    axum::serve(listener, bank.router()).await?;
    Ok(())
}
