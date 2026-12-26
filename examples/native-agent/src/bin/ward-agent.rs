//! The ward agent of the native agent example. It talks to the record on `127.0.0.1:8095` and to its bedside port on
//! `127.0.0.1:8446`.
//!
//! ```sh
//! cargo run --locked -p native-agent --bin ward-agent -- enroll
//! cargo run --locked -p native-agent --bin ward-agent -- chart WARD
//! cargo run --locked -p native-agent --bin ward-agent -- vitals ROOT.der WARD PATIENT
//! cargo run --locked -p native-agent --bin ward-agent -- dose WARD PATIENT DRUG MG
//! cargo run --locked -p native-agent --bin ward-agent -- outcome DOSE WARD PATIENT DRUG MG
//! ```
//!
//! The agent keeps its key and its identity in `.rsauthnz-ward-agent` in the home directory. `vitals` streams one
//! synthetic reading every 2 seconds until the record refuses one, and renews the session every 10 minutes. A dose
//! whose reply is lost is unknown: the agent prints its `outcome` command, and never sends the dose again.

use core::net::{Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::sync::Arc;

use native_agent::agent::{Agent, Answer, Client, Dose, DoseId, Enrollment, Outcome, Reply};
use native_agent::{BEDSIDE_PORT, Clock, Error, HTTP_PORT, loopback};
use rsasync::clock::PhysicalClock;

/// The bound of the system clock that the operator states, on a system that gives none: macOS and Windows.
#[cfg(not(target_os = "linux"))]
const STATED_BOUND: Duration = Duration::from_secs(1);

/// The longest wait for one answer of the record.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// The time between two readings of the vital signs.
const READING_INTERVAL: Duration = Duration::from_secs(2);

/// The time after which the session renews with a new credential: before the end of a credential, 15 minutes after its
/// issue.
const RENEW_INTERVAL: Duration = Duration::from_secs(10 * 60);

const USAGE: &str = "Use: ward-agent enroll | chart WARD | vitals ROOT.der WARD PATIENT | dose WARD PATIENT DRUG MG \
                     | outcome DOSE WARD PATIENT DRUG MG";

#[tokio::main(flavor = "current_thread")]
#[expect(
    clippy::print_stdout,
    reason = "the agent prints the approval page and the answers of the record"
)]
async fn main() -> Result<(), Error> {
    let directory = std::env::home_dir()
        .ok_or("no home directory for the agent")?
        .join(".rsauthnz-ward-agent");
    let system = PhysicalClock::new()?;
    #[cfg(not(target_os = "linux"))]
    let system = system.with_bound(STATED_BOUND);
    let clock: Clock = Arc::new(move || system.read());
    let mut random = rsauthnz::random::system();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, HTTP_PORT));
    let mut client = Client::connect(address, ANSWER_TIMEOUT).await?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let open = |client| Agent::open(&directory, client, rsauthnz::random::system(), Arc::clone(&clock));
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["enroll"] => {
            let enrollment = Enrollment::start(&directory, &mut client, &mut random).await?;
            println!(
                "Approve the agent with the code {} on {}",
                enrollment.code(),
                enrollment.page()
            );
            println!("Key fingerprint {}", enrollment.fingerprint());
            loopback::open(enrollment.page())?;
            let agent = enrollment
                .finish(&directory, client, random, Arc::clone(&clock))
                .await?;
            println!("Enrolled as {}. Grant it a ward on the page of the record.", agent.id());
        }
        ["chart", ward] => {
            let (status, chart) = open(client).await?.chart(ward).await?;
            println!("{status}: {chart}");
        }
        ["vitals", root, ward, patient] => {
            let mut agent = open(client).await?;
            let bedside = SocketAddr::from((Ipv4Addr::LOCALHOST, BEDSIDE_PORT));
            let mut session = agent.bedside(bedside, "localhost", std::fs::read(root)?).await?;
            let mut proved = tokio::time::Instant::now();
            for reading in 0_u16.. {
                if proved.elapsed() >= RENEW_INTERVAL {
                    session.renew().await?;
                    proved = tokio::time::Instant::now();
                }
                // A synthetic patient: a pulse between 68 and 79, and a saturation between 95 and 99.
                let (pulse, spo2) = (68 + reading % 12, 95 + u8::try_from(reading % 5)?);
                match session.reading(ward, patient, pulse, spo2).await? {
                    Reply::Kept => println!("Kept pulse {pulse}, SpO2 {spo2}."),
                    Reply::Refused(refused) => {
                        println!("The record refused the reading: {refused}");
                        break;
                    }
                }
                tokio::time::sleep(READING_INTERVAL).await;
            }
        }
        ["dose", ward, patient, drug, mg] => {
            let id = DoseId::draw(&mut random);
            let dose = Dose::new(id, ward, patient, drug, mg).ok_or("a dose is like 4b-02 paracetamol 1000")?;
            match open(client).await?.dose(&dose).await? {
                Answer::Recorded => println!("Recorded dose {}.", id.text()),
                Answer::Refused(status, refused) => println!("The record refused the dose ({status}): {refused}"),
                Answer::Unknown => println!(
                    "The reply was lost. Do not give the dose again. Look it up:\n  ward-agent outcome {} {ward} \
                     {patient} {drug} {mg}",
                    id.text()
                ),
            }
        }
        ["outcome", id, ward, patient, drug, mg] => {
            let id = DoseId::parse(id).ok_or("a dose identity has 22 base64url characters")?;
            let dose = Dose::new(id, ward, patient, drug, mg).ok_or("a dose is like 4b-02 paracetamol 1000")?;
            match open(client).await?.outcome(&dose).await? {
                Outcome::Recorded => println!("The record has the dose."),
                Outcome::Refused => println!("The record refused the dose: it never commits."),
                Outcome::Unknown => println!("The outcome is still unknown. Ask the nurse before a new dose."),
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
