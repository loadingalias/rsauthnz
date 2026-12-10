//! The regional health record on `https://localhost:8445`, behind a TLS listener that sends each request to
//! `127.0.0.1:8095`, and its bedside port for the native sessions of the agents on `127.0.0.1:8446`. The store is in
//! memory, so a restart loses each account, grant, and chart entry. The site secret and the issuer key are in file
//! custody.
//!
//! ```sh
//! cargo run --locked -p native-agent --bin health-record -- CERTIFICATE.der KEY.der [DIRECTORY]
//! ```
//!
//! `CERTIFICATE.der` and `KEY.der` are the certificate of `localhost` and its private key for the bedside port, in DER.

#[cfg(not(target_os = "linux"))]
use core::time::Duration;
use std::path::PathBuf;
use std::sync::Arc;

use native_agent::{BEDSIDE_PORT, Clock, Error, HTTP_PORT, HealthRecord, ORIGIN, bedside};
use rsasync::clock::PhysicalClock;

/// The bound of the system clock that the operator states, on a system that gives none: macOS and Windows. On Linux,
/// the kernel gives its maximum error, and a clock that is not synchronized has no bound, so the start refuses.
#[cfg(not(target_os = "linux"))]
const STATED_BOUND: Duration = Duration::from_secs(1);

const USAGE: &str = "Use: health-record CERTIFICATE.der KEY.der [DIRECTORY]";

#[tokio::main]
#[expect(
    clippy::print_stdout,
    reason = "the example prints the addresses of the record for the operator"
)]
async fn main() -> Result<(), Error> {
    let mut args = std::env::args_os().skip(1);
    let (Some(certificate), Some(key)) = (args.next(), args.next()) else {
        return Err(USAGE.into());
    };
    let directory = match args.next() {
        Some(directory) => PathBuf::from(directory),
        None => std::env::home_dir()
            .ok_or("no home directory for the keys of the record")?
            .join(".rsauthnz-health-record"),
    };
    let system = PhysicalClock::new()?;
    #[cfg(not(target_os = "linux"))]
    let system = system.with_bound(STATED_BOUND);
    let clock: Clock = Arc::new(move || system.read());
    let config = bedside::config(vec![std::fs::read(certificate)?], std::fs::read(key)?, &clock)?;
    let record = HealthRecord::local(&directory, clock).await?;
    let localhost = core::net::Ipv4Addr::LOCALHOST;
    let http = tokio::net::TcpListener::bind((localhost, HTTP_PORT)).await?;
    let beds = tokio::net::TcpListener::bind((localhost, BEDSIDE_PORT)).await?;
    println!("Serving {ORIGIN} through 127.0.0.1:{HTTP_PORT}, and the bedside port 127.0.0.1:{BEDSIDE_PORT}.");
    println!("The store is in memory: a restart of this process loses each account.");
    tokio::spawn(bedside::serve(beds, record.clone(), Arc::new(config)));
    axum::serve(http, record.router()).await?;
    Ok(())
}
