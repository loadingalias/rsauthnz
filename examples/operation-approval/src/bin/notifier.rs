//! The notifier of the operation approval example. It prints the address of the approval page of each payment that
//! waits, as another service would send it to the phone or the chat of the owner. It reads its secret from the
//! directory of the bank, so start it after the bank.
//!
//! ```sh
//! cargo run --locked -p operation-approval --bin notifier [-- DIRECTORY]
//! ```

use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use operation_approval::agent::Client;
use operation_approval::notifier::Notifier;
use operation_approval::{Error, NOTIFIER_SECRET, directory};

/// The time between two polls. An approval waits for at most 5 minutes.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

#[tokio::main(flavor = "current_thread")]
#[expect(clippy::print_stdout, reason = "the notifier prints each notice")]
async fn main() -> Result<(), Error> {
    let secret = std::fs::read_to_string(directory()?.join(NOTIFIER_SECRET))?;
    let client = Client::connect((core::net::Ipv4Addr::LOCALHOST, 8090).into()).await?;
    let mut notifier = Notifier::start(client, &secret).await?;
    println!("Waiting for a payment that needs an approval.");
    loop {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        for page in notifier.pages(now).await? {
            println!("A payment waits for your approval: {page}");
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}
