//! A browser approves the CLI key. Later calls use the same key and the saved connection.
//!
//! By default the CLI listens on the loopback interface, opens the approval page in the browser of this computer, and
//! takes the one-use code that the browser brings after the approval. With `--device-code`, the CLI polls with its
//! device code alone, for a browser on another computer.

use core::net::Ipv4Addr;
use core::time::Duration;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, IsTerminal as _, Write as _};
use std::path::Path;

use rsauthnz::agent::{ENROLLMENT_LIFETIME, POLL_INTERVAL};
use rsauthnz::cbor::{self, Value};
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::transition::Recovery;
use rsauthnz_http::ProblemKind;
use rsauthnz_http::client::{Cli, Client, Listener, open};
use tokio::time::{Instant, sleep};

use super::{Failure, clock, native::Connection};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const USAGE: &str =
    "Use native-cli enroll DIRECTORY NAME [PORT] [--device-code], native-cli status DIRECTORY, or native-cli keycloak.";
/// The file of the port of the site and of the connected CLI.
const SAVED: &str = "cli";

pub(super) fn run(command: &OsStr, mut args: impl Iterator<Item = OsString>) -> Result<(), Failure> {
    let directory = args.next().ok_or(USAGE)?;
    let directory = Path::new(&directory);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    match command.to_str() {
        Some("enroll") => {
            let name = args.next().ok_or(USAGE)?;
            let name = name.to_str().ok_or("the device name needs UTF-8 text")?;
            // The listener starts before the request, so that the request names its address.
            let (mut port, mut listener) = (8080, Some(Listener::bind()?));
            for arg in args {
                match arg.to_str().ok_or(USAGE)? {
                    "--device-code" => listener = None,
                    text => port = text.parse().map_err(|_| USAGE)?,
                }
            }
            runtime.block_on(enroll(directory, name, port, listener))
        }
        Some("status") if args.next().is_none() => {
            let saved = fs::read(directory.join(SAVED))?;
            let (port, cli) = saved.split_first_chunk().ok_or("invalid CLI file")?;
            let cli = Cli::from_bytes(cli).ok_or("invalid CLI file")?;
            runtime.block_on(async {
                let client = connect(directory, u16::from_be_bytes(*port)).await?;
                status(&client, &cli).await
            })
        }
        _ => Err(USAGE.into()),
    }
}

/// The client of the site on `port` of this computer, with the key in `directory`.
async fn connect(directory: &Path, port: u16) -> Result<Client, Failure> {
    let connection = Connection::connect((Ipv4Addr::LOCALHOST, port).into(), REQUEST_TIMEOUT).await?;
    let origin = format!("http://localhost:{port}");
    Ok(connection.client(&origin, directory, clock).await?.0)
}

#[expect(
    clippy::print_stdout,
    reason = "the CLI shows the code, the key fingerprint, and the approving account"
)]
async fn enroll(directory: &Path, name: &str, port: u16, listener: Option<Listener>) -> Result<(), Failure> {
    let saved = directory.join(SAVED);
    if saved.try_exists()? {
        return Err("this directory already has an approval. Run native-cli status with this directory.".into());
    }
    let client = connect(directory, port).await?;
    let deadline = Instant::now() + ENROLLMENT_LIFETIME;
    let loopback = listener.as_ref().map(Listener::address);
    let request = client.enroll_cli(name, loopback).await?;
    let code = &request.user_code;
    let query = loopback.map_or(String::new(), |_| format!("?code={code}"));
    let page = format!("http://localhost:{port}/cli{query}");
    println!("Open {page}");
    println!("User code {code}");
    println!("Key fingerprint {}", client.handle().fingerprint());
    io::stdout().flush()?;
    let redirect = match listener {
        Some(listener) => {
            // A run with no terminal, such as a script, prints the address and opens no browser.
            if io::stdout().is_terminal()
                && let Err(error) = open(&page)
            {
                println!("The browser did not open ({error}). Open the address in a browser on this computer.");
            }
            Some(tokio::task::spawn_blocking(move || listener.receive(ENROLLMENT_LIFETIME)).await??)
        }
        None => None,
    };
    let cli = loop {
        match client.finish_cli(&request, redirect.as_deref()).await {
            Ok(Some(cli)) => break cli,
            Err(problem) if problem.kind() != ProblemKind::Recovery(Recovery::Wait) => return Err(problem.into()),
            _ if Instant::now() >= deadline => return Err("the approval code expired. Start enrollment again.".into()),
            // The request waits for its person, or no answer came.
            _ => sleep(POLL_INTERVAL).await,
        }
    };
    let mut file = File::create_new(saved)?;
    file.write_all(&[&port.to_be_bytes()[..], &cli.to_bytes()].concat())?;
    file.sync_all()?;
    println!("Approved account {} ({})", cli.account, cli.id.account);
    status(&client, &cli).await
}

#[expect(
    clippy::print_stdout,
    reason = "the CLI prints the account of its admitted status call"
)]
async fn status(client: &Client, cli: &Cli) -> Result<(), Failure> {
    let mut operation = [0; 32];
    rsauthnz::random::system().fill_bytes(&mut operation);
    let answer = client.call(cli, "/cli/status", &operation, Value::Null).await?;
    let account = Id::from_cbor(&cbor::decode(&answer, Limits::default())?)?;
    if account != cli.id.account {
        return Err("the admitted account differs from the approved account".into());
    }
    println!("Status admitted for {account}");
    Ok(())
}
