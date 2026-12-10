//! The clinical assistant of the native agent example: an OAuth client of the bearer bridge. It opens the consent
//! page in the browser of the nurse, takes the code on a loopback listener, and reads the chart of the approved ward
//! with the access token.
//!
//! ```sh
//! cargo run --locked -p native-agent --bin clinical-assistant -- WARD
//! ```

use core::net::{Ipv4Addr, SocketAddr};
use core::time::Duration;

use native_agent::agent::Client;
use native_agent::assistant::{self, Authorization};
use native_agent::{Error, HTTP_PORT, loopback};

/// The longest wait for one answer of the record.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::main(flavor = "current_thread")]
#[expect(clippy::print_stdout, reason = "the assistant prints the consent page and the chart")]
async fn main() -> Result<(), Error> {
    let ward = std::env::args().nth(1).ok_or("Use: clinical-assistant WARD")?;
    let mut random = rsauthnz::random::system();
    let mut client = Client::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, HTTP_PORT)), ANSWER_TIMEOUT).await?;
    let authorization = Authorization::start(&mut random).await?;
    println!("Allow the assistant on {}", authorization.url());
    loopback::open(authorization.url())?;
    let token = authorization.finish(&mut client).await?;
    let (status, chart) = assistant::chart(&mut client, &token, &ward).await?;
    println!("{status}: {chart}");
    Ok(())
}
