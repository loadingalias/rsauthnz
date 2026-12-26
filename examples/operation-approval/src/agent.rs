//! The payment agent: it pairs with a code of its owner and sends payments. For a payment over the threshold of its
//! budget, the bank asks the owner for an approval, and the agent waits for it and sends the payment again. Its key
//! stays in file custody, and each request to the bank carries an HTTP message signature with its credential.

#[path = "../../shared/native.rs"]
mod native;

use core::fmt;
use core::time::Duration;
use std::path::Path;

use http::{Request, StatusCode, header};
use rsauthnz::approval::LIFETIME_MAX;
use rsauthnz::id::{Agent as AgentId, Id};
use rsauthnz_http::client::Client;
use rscodec::json;

use super::{Clock, Error, ORIGIN, PAYMENTS, Payment, strings};
pub use native::Connection;

/// The time between two reads of the status of an approval.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The name of the file of the identity of the agent in the directory of the agent.
const AGENT_FILE: &str = "agent";

/// The request of a `POST` of the JSON `body` to `path` of the bank.
pub(crate) fn json_request(path: &str, body: Vec<u8>) -> Result<Request<Vec<u8>>, Error> {
    Ok(Request::post(format!("{ORIGIN}{path}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)?)
}

/// The JSON object of the string members `members`.
fn object(members: &[(&str, &str)]) -> Result<Vec<u8>, Error> {
    let bytes = 64
        + members
            .iter()
            .map(|(name, value)| name.len() + 6 * value.len() + 8)
            .sum::<usize>();
    let mut out = vec![0; bytes];
    let len = json::write(&mut out, |place| {
        place.object(|object| {
            members
                .iter()
                .try_for_each(|(name, value)| object.member(name).str(value))
        })
    })?;
    out.truncate(len);
    Ok(out)
}

/// An approval that the bank asked the owner for: the identity of its instance, and the address of the approval page
/// for the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The text of the identity of the instance.
    pub instance: String,
    /// The address of the approval page of the instance.
    pub page: String,
}

/// The answer of the bank to a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `200 OK`: the bank paid. The body of the answer.
    Paid(String),
    /// `202 Accepted`: the payment is over the threshold of the budget, and the bank asked the owner for an approval.
    /// Wait for it ([`Agent::wait`]), then send the payment again with the instance.
    Asked(Asked),
    /// The bank refused: the status and the body of the answer.
    Refused(StatusCode, String),
}

/// The payment agent: its identity, its client of the bank, and its connection for each payment.
pub struct Agent {
    id: Id<AgentId>,
    client: Client,
    connection: Connection,
}

impl Agent {
    /// Pairs a new agent with the pairing code `code` of its owner. Its key goes into the custody of the new directory
    /// `directory`, with the file of its identity.
    ///
    /// # Errors
    ///
    /// The errors of custody and of the bank, such as a code that serves no offer.
    pub async fn pair(directory: &Path, connection: Connection, code: &str, clock: Clock) -> Result<Self, Error> {
        (!directory.exists()).ok_or("the agent directory exists: give a new one")?;
        let (client, _) = connection.client(ORIGIN, directory, move || clock()).await?;
        let id = client.pair(code, "payment-agent").await?;
        std::fs::write(directory.join(AGENT_FILE), id.to_string())?;
        Ok(Self { id, client, connection })
    }

    /// The agent of the directory `directory`, which an earlier pairing made.
    ///
    /// # Errors
    ///
    /// The errors of the files and of custody.
    pub async fn open(directory: &Path, connection: Connection, clock: Clock) -> Result<Self, Error> {
        let id = std::fs::read_to_string(directory.join(AGENT_FILE))?.parse()?;
        let (client, _) = connection.client(ORIGIN, directory, move || clock()).await?;
        Ok(Self { id, client, connection })
    }

    /// Waits until the owner approves the instance `instance`, for at most the lifetime of an instance.
    ///
    /// # Errors
    ///
    /// An instance that the owner denied, an instance that ended with no approval, and the errors of the bank.
    pub async fn wait(&self, instance: &str) -> Result<(), Error> {
        let polls = LIFETIME_MAX.as_secs() / POLL_INTERVAL.as_secs() + 1;
        for _ in 0..polls {
            let body = object(&[("instance", instance)])?;
            let answer = self.connection.send(json_request("/approvals/status", body)?).await?;
            (answer.status() == StatusCode::OK).ok_or("the approval ended: ask again")?;
            let [state] = strings(answer.body(), ["status"]).ok_or("the answer has no status")?;
            match &*state {
                "approved" => return Ok(()),
                "denied" => return Err("the owner denied the payment".into()),
                _ => tokio::time::sleep(POLL_INTERVAL).await,
            }
        }
        Err("the owner did not approve in time".into())
    }

    /// Sends `payment`, with the approval of `instance` for a payment that the bank asked the owner to approve. A lost
    /// reply is an unknown outcome: send the same payment again, with its identity and its instance. The bank pays each
    /// identity one time and gives the answer again.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the signature, and an answer `202` with no instance.
    pub async fn pay(&self, payment: &Payment, instance: Option<&str>) -> Result<Answer, Error> {
        let (id, amount) = (payment.id.text(), payment.amount());
        let mut members = vec![("payment", id.as_str()), ("amount", &amount), ("payee", &payment.payee)];
        members.extend(instance.map(|instance| ("instance", instance)));
        let mut request = json_request(PAYMENTS, object(&members)?)?;
        self.client.sign(&self.id, &mut request).await?;
        let answer = self.connection.send(request).await?;
        let (status, answer) = (answer.status(), answer.into_body());
        Ok(match status {
            StatusCode::OK => Answer::Paid(String::from_utf8(answer)?),
            StatusCode::ACCEPTED => {
                let [instance, page] = strings(&answer, ["instance", "page"]).ok_or("the answer has no instance")?;
                Answer::Asked(Asked { instance, page })
            }
            status => Answer::Refused(status, String::from_utf8(answer)?),
        })
    }
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent").field("id", &self.id).finish_non_exhaustive()
    }
}
