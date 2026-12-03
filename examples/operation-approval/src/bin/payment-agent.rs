//! The payment agent of the operation approval example. It talks to the bank on `http://localhost:8090`.
//!
//! ```sh
//! cargo run --locked -p operation-approval --bin payment-agent -- pair CODE
//! cargo run --locked -p operation-approval --bin payment-agent -- pay AMOUNT PAYEE
//! ```
//!
//! The agent keeps its key and its identity in `.rsauthnz-payment-agent` in the home directory.

#[cfg(not(target_os = "linux"))]
use core::time::Duration;
use std::sync::Arc;

use operation_approval::agent::{Agent, Client};
use operation_approval::{Clock, Error, Payment};
use rsasync::clock::PhysicalClock;

/// The bound of the system clock that the operator states, on a system that gives none: macOS and Windows.
#[cfg(not(target_os = "linux"))]
const STATED_BOUND: Duration = Duration::from_secs(1);

const USAGE: &str = "Use: payment-agent pair CODE, or payment-agent pay AMOUNT PAYEE, with AMOUNT in euros.";

/// A command of the agent.
enum Command {
    /// Pair with the pairing code of the owner.
    Pair(String),
    /// Ask for the approval of the payment, wait for it, and send the payment.
    Pay(Payment),
}

#[tokio::main(flavor = "current_thread")]
#[expect(
    clippy::print_stdout,
    reason = "the agent prints the approval page and the answer of the bank"
)]
async fn main() -> Result<(), Error> {
    let directory = std::env::home_dir()
        .ok_or("no home directory for the agent")?
        .join(".rsauthnz-payment-agent");
    let system = PhysicalClock::new()?;
    #[cfg(not(target_os = "linux"))]
    let system = system.with_bound(STATED_BOUND);
    let clock: Clock = Arc::new(move || system.read());
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["pair", code] => Command::Pair((*code).to_owned()),
        ["pay", amount, payee] => {
            Command::Pay(Payment::new(amount, payee).ok_or("a payment is like 120.00 DE89370400440532013000")?)
        }
        _ => return Err(USAGE.into()),
    };
    let random = rsauthnz::random::system();
    let client = Client::connect((core::net::Ipv4Addr::LOCALHOST, 8090).into()).await?;
    match command {
        Command::Pair(code) => {
            Agent::pair(&directory, client, &code, random, clock).await?;
            println!("Paired. Allow payments with approval on the page of the bank, then run `pay`.");
        }
        Command::Pay(payment) => {
            let mut agent = Agent::open(&directory, client, random, clock)?;
            let asked = agent.ask(&payment).await?;
            println!(
                "Approve the payment of {} EUR to {} on {}",
                payment.amount(),
                payment.payee,
                asked.page
            );
            agent.wait(&asked.instance).await?;
            let (status, answer) = agent.pay(&asked.instance, &payment).await?;
            println!("The bank answered {status}: {answer}");
        }
    }
    Ok(())
}
