//! The payment agent of the operation approval example. It talks to the bank on `http://localhost:8090`.
//!
//! ```sh
//! cargo run --locked -p operation-approval --bin payment-agent -- pair
//! cargo run --locked -p operation-approval --bin payment-agent -- pay AMOUNT PAYEE
//! ```
//!
//! `pair` reads the pairing code from standard input, so the code never enters the process arguments, where another
//! process can read it. The agent keeps its key and its identity in `.rsauthnz-payment-agent` in the home directory.

use core::time::Duration;
use std::io::{BufRead as _, Read as _};
use std::sync::Arc;

use operation_approval::agent::{Agent, Answer, Connection};
use operation_approval::{Clock, Error, Payment, PaymentId};
use rsasync::clock::PhysicalClock;

/// The bound of the system clock that the operator states, on a system that gives none: macOS and Windows.
#[cfg(not(target_os = "linux"))]
const STATED_BOUND: Duration = Duration::from_secs(1);

/// The longest wait for one answer of the bank. A request for the status of an approval stays open for 50 seconds.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

const USAGE: &str = "Use: payment-agent pair, with the pairing code on standard input, or payment-agent pay AMOUNT PAYEE, with AMOUNT in euros.";

/// The most bytes of the line that holds the pairing code. A code has 37 bytes.
const CODE_LINE_MAX: u64 = 64;

/// A command of the agent.
enum Command {
    /// Pair with the pairing code of the owner.
    Pair(String),
    /// Send the payment. For a payment over the threshold, wait for the approval of the owner, and send it again.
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
        ["pair"] => {
            println!("Paste the pairing code of the owner, then press Return.");
            let mut line = String::new();
            let read = std::io::stdin().lock().take(CODE_LINE_MAX + 1).read_line(&mut line)?;
            (u64::try_from(read).is_ok_and(|read| read <= CODE_LINE_MAX))
                .ok_or("the line of the pairing code is too long")?;
            Command::Pair(line.trim_end_matches(['\n', '\r']).to_owned())
        }
        ["pay", amount, payee] => {
            let payment = Payment::new(PaymentId::draw(&mut rsauthnz::random::system()), amount, payee);
            Command::Pay(payment.ok_or("a payment is like 120.00 DE89370400440532013000")?)
        }
        _ => return Err(USAGE.into()),
    };
    let address = (core::net::Ipv4Addr::LOCALHOST, 8090).into();
    let connection = Connection::connect(address, ANSWER_TIMEOUT).await?;
    match command {
        Command::Pair(code) => {
            Agent::pair(&directory, connection, &code, clock).await?;
            println!("Paired. Run `pay` to send a payment.");
        }
        Command::Pay(payment) => {
            let agent = Agent::open(&directory, connection, clock).await?;
            let (amount, id) = (payment.amount(), payment.id.text());
            println!("Payment {id}: {amount} EUR to {}.", payment.payee);
            let mut answer = agent.pay(&payment).await?;
            if let Answer::Asked(asked) = &answer {
                println!("The payment is over the threshold. Approve it on {}", asked.page);
                agent.wait(asked).await?;
                answer = agent.pay(&payment).await?;
            }
            match answer {
                Answer::Paid(paid) => println!("The bank paid: {paid}"),
                Answer::Refused(status, refused) => println!("The bank refused the payment ({status}): {refused}"),
                Answer::Asked(_) => return Err("the bank asked again for an approved payment".into()),
            }
        }
    }
    Ok(())
}
