//! The payment agent: it pairs with a code of its owner and sends payments. For a payment over the threshold of its
//! budget, the bank asks the owner for an approval, and the agent waits for it and sends the payment again. Its key
//! stays in file custody, and each payment carries an HTTP message signature with its credential.

#[path = "../../shared/native.rs"]
mod native;

use core::fmt;
use core::time::Duration;
use std::path::Path;

use http::{Request, StatusCode, header};
use rsauthnz::approval::{Status, WAIT_MAX, Waiting};
use rsauthnz::id::{Agent as AgentId, Id};
use rsauthnz::transition::Recovery;
use rsauthnz_http::client::Client;
use rsauthnz_http::{Problem, ProblemKind};
use rscodec::json;

use super::{Clock, Error, ORIGIN, PAYMENTS, Payment};
pub use native::Connection;

/// The pause between two requests for the status of an approval. The bank keeps each one open until the decision.
const PAUSE: Duration = Duration::from_secs(1);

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

/// The answer of the bank to a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `200 OK`: the bank paid. The body of the answer.
    Paid(String),
    /// The payment is over the threshold of the budget, and the bank asked the owner for an approval on its page. Wait
    /// for it ([`Agent::wait`]), then send the payment again.
    Asked(Waiting),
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

    /// Waits until the owner approves the payment that `waiting` names.
    ///
    /// # Errors
    ///
    /// A payment that the owner denied, with their reason, and a payment that waited until its end.
    pub async fn wait(&self, waiting: &Waiting) -> Result<(), Error> {
        for _ in 0..WAIT_MAX.as_secs() {
            match self.client.approval_status(&waiting.instance).await {
                Ok(Status::Approved) => return Ok(()),
                Ok(Status::Denied(None)) => return Err("the owner denied the payment".into()),
                Ok(Status::Denied(Some(reason))) => {
                    return Err(format!("the owner denied the payment: {reason}").into());
                }
                Ok(Status::Pending) => {}
                // The bank gave no answer.
                Err(problem) if problem.kind() == ProblemKind::Recovery(Recovery::Wait) => {}
                Err(_) => break,
            }
            tokio::time::sleep(PAUSE).await;
        }
        Err("the owner did not approve in time".into())
    }

    /// Sends `payment`. After its approval, or after a lost reply, which is an unknown outcome, send the same payment again
    /// with its identity. The bank pays each identity one time and gives the answer again.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the signature.
    pub async fn pay(&self, payment: &Payment) -> Result<Answer, Error> {
        let (id, amount) = (payment.id.text(), payment.amount());
        let members = [("payment", id.as_str()), ("amount", &amount), ("payee", &payment.payee)];
        let mut request = json_request(PAYMENTS, object(&members)?)?;
        self.client.sign(&self.id, &mut request).await?;
        let answer = self.connection.send(request).await?;
        if let Some(waiting) = Problem::of(&answer).as_ref().and_then(Problem::waiting) {
            return Ok(Answer::Asked(waiting.clone()));
        }
        let (status, answer) = (answer.status(), String::from_utf8(answer.into_body())?);
        Ok(match status {
            StatusCode::OK => Answer::Paid(answer),
            status => Answer::Refused(status, answer),
        })
    }
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent").field("id", &self.id).finish_non_exhaustive()
    }
}
