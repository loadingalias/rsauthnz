//! The ward agent. It enrolls on the loopback route, and its key stays in file custody. It reads the chart and records
//! doses with HTTP message signatures, and streams vital signs over a native session on the bedside port.

#[path = "../../shared/native.rs"]
mod native;

use core::fmt;
use core::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http::{Method, Request, Response, StatusCode, header};
use rsauthnz::agent::ENROLLMENT_LIFETIME;
use rsauthnz::custody::{Custody as _, FileCustody};
use rsauthnz::id::{Agent as AgentId, Id};
use rsauthnz::session_binding::to_be_signed;
use rsauthnz_http::client::{AgentRequest, Client, Listener};
use rsauthnz_rsnetwork::Tls;
use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;

use super::link::{self, Frame, Link};
use super::{Clock, Error, ORIGIN, PATIENTS, bedside_profile, object, strings};
pub use native::Connection;

/// The name of the file of the identity of the agent in the directory of the agent.
const AGENT_FILE: &str = "agent";

/// The name that the agent gives itself at its enrollment.
const NAME: &str = "ward-agent";

/// The identity of a dose: 16 random bytes that the agent draws for each dose. The record commits at most one dose for
/// each identity, so the identity names the dose also after a lost reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoseId(pub(crate) [u8; 16]);

impl DoseId {
    /// A new identity from `random`.
    #[must_use]
    pub fn draw(random: &mut ChaCha20Rng) -> Self {
        let mut id = [0; 16];
        random.fill_bytes(&mut id);
        Self(id)
    }

    /// The identity of the text `text`, or `None` for a text that is not the base64url form of 16 bytes.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut id = [0; 16];
        (Url.decoded_len(text.as_bytes()).ok()? == id.len()).then_some(())?;
        Url.decode(text.as_bytes(), &mut id).ok()?;
        Some(Self(id))
    }

    /// The text of the identity: 22 base64url characters.
    ///
    /// # Panics
    ///
    /// Never: 16 bytes have a base64url form of 22 characters.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = [0; 22];
        let text = Url
            .encode(&self.0, &mut out)
            .expect("16 bytes have 22 base64url characters");
        text.iter().map(|&byte| char::from(byte)).collect()
    }
}

/// A dose that a patient of a ward got: its identity, the drug, and the amount in milligrams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dose {
    /// The identity of the dose.
    pub id: DoseId,
    /// The ward of the patient, such as `north-general/ward-4b`.
    pub ward: String,
    /// The patient, such as `4b-02`.
    pub patient: String,
    /// The drug, such as `paracetamol`: 1 to 32 lowercase letters, digits, or `-`.
    pub drug: String,
    /// The amount in milligrams: 1 to 6 digits.
    pub mg: String,
}

impl Dose {
    /// The dose `id` of `mg` milligrams of `drug` for `patient` of `ward`, or `None` for a patient that the ward does
    /// not have, or a drug or an amount that is not of its form.
    #[must_use]
    pub fn new(id: DoseId, ward: &str, patient: &str, drug: &str, mg: &str) -> Option<Self> {
        let known = PATIENTS
            .iter()
            .any(|(name, patients)| *name == ward && patients.contains(&patient));
        let drug_valid = (1..=32).contains(&drug.len())
            && drug
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        let mg_valid = (1..=6).contains(&mg.len()) && mg.bytes().all(|byte| byte.is_ascii_digit());
        (known && drug_valid && mg_valid).then(|| Self {
            id,
            ward: ward.into(),
            patient: patient.into(),
            drug: drug.into(),
            mg: mg.into(),
        })
    }

    /// The JSON body of the dose.
    fn body(&self) -> Result<Vec<u8>, Error> {
        let id = self.id.text();
        object(&[
            ("dose", &id),
            ("ward", &self.ward),
            ("patient", &self.patient),
            ("drug", &self.drug),
            ("mg", &self.mg),
        ])
    }
}

/// The request `method` `path` of the record, with the JSON `body`.
///
/// # Errors
///
/// A path that does not form a URI.
pub fn request(method: Method, path: &str, body: Vec<u8>) -> Result<Request<Vec<u8>>, Error> {
    let mut request = Request::builder().method(method).uri(format!("{ORIGIN}{path}"));
    if !body.is_empty() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    Ok(request.body(body)?)
}

/// An enrollment that waits for the approval of the nurse.
#[derive(Debug)]
pub struct Enrollment {
    /// The request, with its user code and the address of the approval page for the browser of the nurse.
    pub request: AgentRequest,
    agent: Agent,
    listener: Listener,
    file: PathBuf,
}

impl Enrollment {
    /// Starts the enrollment of a new agent: its key goes into the custody of the new directory `directory`, and a
    /// loopback listener waits for the approval.
    ///
    /// # Errors
    ///
    /// A directory that exists, and the errors of custody and of the record.
    pub async fn start(directory: &Path, connection: Connection, clock: Clock) -> Result<Self, Error> {
        (!directory.exists()).ok_or("the agent directory exists: give a new one")?;
        let time = Arc::clone(&clock);
        let (client, custody) = connection.client(ORIGIN, directory, move || time()).await?;
        let listener = Listener::bind()?;
        let request = client.enroll_agent(NAME, Some(listener.address())).await?;
        let agent = Agent {
            id: request.agent.clone(),
            client,
            custody,
            connection,
            clock,
        };
        Ok(Self {
            request,
            agent,
            listener,
            file: directory.join(AGENT_FILE),
        })
    }

    /// The fingerprint of the key of the agent. The nurse compares it with the one on the page.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.agent.client.handle().fingerprint()
    }

    /// Waits for the approval, at most [`ENROLLMENT_LIFETIME`], and finishes the enrollment.
    ///
    /// # Errors
    ///
    /// No approval in time, and the errors of the record.
    pub async fn finish(self) -> Result<Agent, Error> {
        let listener = self.listener;
        let redirect = tokio::task::spawn_blocking(move || listener.receive(ENROLLMENT_LIFETIME)).await??;
        self.agent.client.finish_agent(&self.request, Some(&redirect)).await?;
        std::fs::write(self.file, self.agent.id.to_string())?;
        Ok(self.agent)
    }
}

/// The answer of the record to a dose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The record committed the dose.
    Recorded,
    /// The record refused the dose: the status and the body of the answer.
    Refused(StatusCode, String),
    /// No answer came: the dose can have committed. Look up its outcome with the same dose, and never send it again.
    Unknown,
}

/// The outcome of a dose that the record looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The record committed the dose once.
    Recorded,
    /// The record refused the dose: it never commits.
    Refused,
    /// No retained outcome establishes it yet. Ask the nurse before a new dose.
    Unknown,
}

/// The ward agent: its identity, its client of the record, and its connection for each signed request.
pub struct Agent {
    id: Id<AgentId>,
    client: Client,
    custody: Arc<FileCustody>,
    connection: Connection,
    clock: Clock,
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Agent {
    /// The agent of the directory `directory`, which an earlier enrollment made.
    ///
    /// # Errors
    ///
    /// The errors of the files and of custody.
    pub async fn open(directory: &Path, connection: Connection, clock: Clock) -> Result<Self, Error> {
        let id = std::fs::read_to_string(directory.join(AGENT_FILE))?.parse()?;
        let time = Arc::clone(&clock);
        let (client, custody) = connection.client(ORIGIN, directory, move || time()).await?;
        Ok(Self {
            id,
            client,
            custody,
            connection,
            clock,
        })
    }

    /// The identity of the agent.
    #[must_use]
    pub const fn id(&self) -> &Id<AgentId> {
        &self.id
    }

    /// The answer to `method` `path` with the JSON `body`, signed by the agent key with its credential.
    async fn signed(&self, method: Method, path: &str, body: Vec<u8>) -> Result<Response<Vec<u8>>, Error> {
        self.connection
            .send(self.signed_request(method, path, body).await?)
            .await
    }

    /// The request `method` `path` with the JSON `body`, signed by the agent key with its credential, for a host that
    /// sends it itself.
    ///
    /// # Errors
    ///
    /// The errors of the credential, such as for an agent with no grant, and of the signature.
    pub async fn signed_request(&self, method: Method, path: &str, body: Vec<u8>) -> Result<Request<Vec<u8>>, Error> {
        let mut request = request(method, path, body)?;
        self.client.sign(&self.id, &mut request).await?;
        Ok(request)
    }

    /// The chart of `ward`: the status and the JSON of the answer.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the signature.
    pub async fn chart(&self, ward: &str) -> Result<(StatusCode, String), Error> {
        let path = format!("/chart?ward={ward}");
        let answer = self.signed(Method::GET, &path, Vec::new()).await?;
        Ok((answer.status(), String::from_utf8(answer.into_body())?))
    }

    /// Records `dose`. A lost reply is [`Answer::Unknown`]: the agent never sends the dose again, and looks up its
    /// outcome ([`Self::outcome`]).
    ///
    /// # Errors
    ///
    /// The errors of the credential and of the signature, before the agent sends the dose.
    pub async fn dose(&self, dose: &Dose) -> Result<Answer, Error> {
        let request = self.signed_request(Method::POST, "/doses", dose.body()?).await?;
        Ok(match self.connection.send(request).await {
            Ok(answer) if answer.status() == StatusCode::OK => Answer::Recorded,
            Ok(answer) => Answer::Refused(answer.status(), String::from_utf8(answer.into_body())?),
            Err(_) => Answer::Unknown,
        })
    }

    /// The outcome of `dose`, which the record looks up with no commit.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the signature, and a refusal of the lookup.
    pub async fn outcome(&self, dose: &Dose) -> Result<Outcome, Error> {
        let answer = self.signed(Method::POST, "/doses/outcome", dose.body()?).await?;
        let status = answer.status();
        (status == StatusCode::OK).ok_or_else(|| format!("the record refused the lookup ({status})"))?;
        let [outcome] = strings(answer.body(), ["outcome"]).ok_or("the answer has no outcome")?;
        Ok(match &*outcome {
            "recorded" => Outcome::Recorded,
            "refused" => Outcome::Refused,
            _ => Outcome::Unknown,
        })
    }

    /// Opens the native session on the bedside port `address`, whose certificate has the name `name` under the root
    /// certificate `root` in DER.
    ///
    /// # Errors
    ///
    /// The errors of TLS, of the credential, and of the proof, such as an agent with no grant.
    pub async fn bedside(&self, address: SocketAddr, name: &str, root: Vec<u8>) -> Result<Bedside<'_>, Error> {
        let credential = self.client.credential(&self.id).await?;
        let mut seed = [0; 32];
        rsauthnz::random::system().fill_bytes(&mut seed);
        let config = link::client(root, &self.clock, seed)?;
        let link = Link::connect(&config, name, address).await?;
        let mut bedside = Bedside { agent: self, link };
        bedside.prove(&credential).await?;
        Ok(bedside)
    }
}

/// The reply of the record to a reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The record kept the reading.
    Kept,
    /// The record refused the reading and ended the session: the text of the refusal.
    Refused(String),
}

/// A native session of the agent on the bedside port.
pub struct Bedside<'a> {
    agent: &'a Agent,
    link: Link,
}

impl fmt::Debug for Bedside<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bedside")
            .field("agent", &self.agent.id)
            .finish_non_exhaustive()
    }
}

impl Bedside<'_> {
    /// Proves `credential` for the next instance of the record on this connection.
    async fn prove(&mut self, credential: &[u8]) -> Result<(), Error> {
        let Some((Frame::Instance, instance)) = self.link.receive().await? else {
            return Err("the record sent no challenge".into());
        };
        let instance: [u8; 32] = instance.try_into().map_err(|_| "a challenge instance has 32 bytes")?;
        let (custody, handle) = (&self.agent.custody, self.agent.client.handle());
        let trusted = handle.trusted().ok_or("the agent key signs no proof")?;
        let input = to_be_signed(
            &Tls(self.link.stream()),
            &bedside_profile(),
            &instance,
            credential,
            &trusted,
        )?;
        let mut random = rsauthnz::random::system();
        let signature = custody.sign(handle, handle.algorithm(), &input, &mut random).await?;
        let len = u32::try_from(credential.len())?;
        let proof = [&len.to_be_bytes(), credential, &signature].concat();
        self.link.send(Frame::Proof, &proof).await?;
        match self.link.receive().await? {
            Some((Frame::Accepted, _)) => Ok(()),
            Some((Frame::Refused, text)) => {
                Err(format!("the record refused the session: {}", String::from_utf8_lossy(&text)).into())
            }
            _ => Err("the record gave no answer to the proof".into()),
        }
    }

    /// Sends the vital signs of `patient` of `ward`: the pulse in beats each minute, and the oxygen saturation in
    /// percent.
    ///
    /// # Errors
    ///
    /// The errors of the connection, and a session that ended.
    pub async fn reading(&mut self, ward: &str, patient: &str, pulse: u16, spo2: u8) -> Result<Reply, Error> {
        let (pulse, spo2) = (pulse.to_string(), spo2.to_string());
        let reading = object(&[("ward", ward), ("patient", patient), ("pulse", &pulse), ("spo2", &spo2)])?;
        self.link.send(Frame::Vitals, &reading).await?;
        match self.link.receive().await? {
            Some((Frame::Accepted, _)) => Ok(Reply::Kept),
            Some((Frame::Refused, text)) => Ok(Reply::Refused(String::from_utf8(text)?)),
            _ => Err("the session ended".into()),
        }
    }

    /// Renews the session on this connection with a new credential, before the end of the earlier one.
    ///
    /// # Errors
    ///
    /// The errors of the connection, of the credential, and of the proof.
    pub async fn renew(&mut self) -> Result<(), Error> {
        self.agent.client.renew();
        let credential = self.agent.client.credential(&self.agent.id).await?;
        self.link.send(Frame::Renew, &[]).await?;
        self.prove(&credential).await
    }

    /// Ends the session.
    ///
    /// # Errors
    ///
    /// The errors of the connection.
    pub async fn close(self) -> Result<(), Error> {
        self.link.finish().await
    }
}
