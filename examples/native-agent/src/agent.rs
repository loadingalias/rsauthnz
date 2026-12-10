//! The ward agent. It enrolls on the loopback route, and its key stays in file custody. It reads the chart and records
//! doses with HTTP message signatures, and streams vital signs over a native session on the bedside port.

#[path = "../../shared/keys.rs"]
mod keys;

use core::fmt;
use core::net::SocketAddr;
use core::time::Duration;
use std::path::Path;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use rsauthnz::auth;
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::ProofDraft;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::Custody as _;
use rsauthnz::grant;
use rsauthnz::id::{Agent as AgentId, Id};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::session_binding::to_be_signed;
use rsauthnz_http::{add_signature, signature_draft};
use rsauthnz_rsnetwork::Tls;
use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;
use rsnetwork::tls::{
    CertificateDer, ChaCha20Rng as TlsRng, ClientConfig, ClientOptions, Entropy, KeyExchangeProfile, Resumption, Stream,
};
use tokio::net::{TcpListener, TcpStream};

use super::link::{self, Frame, Link, PROTOCOL};
use super::loopback::{self, parameter};
use super::{Clock, Error, ORIGIN, PATIENTS, bedside_profile, object, strings};
use keys::Keys;

/// The most bytes of an answer of the record.
const ANSWER_BYTES_MAX: usize = 512 * 1024;

/// The lifetime of the signature of each request. The agent signs each request just before it sends it.
const SIGNATURE_LIFETIME: Duration = Duration::from_secs(10);

/// The path of the loopback listener of the enrollment.
const LOOPBACK_PATH: &str = "/approved";

/// The time in which the nurse approves an enrollment: the lifetime of an enrollment request.
pub const ENROLLMENT_TIME: Duration = Duration::from_secs(10 * 60);

/// The name of the file of the agent key in the directory of the agent.
const KEY_FILE: &str = "agent-key";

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

/// An HTTP/2 connection to the record. The agent and the assistant use it.
#[derive(Debug)]
pub struct Client {
    sender: h2::client::SendRequest<Bytes>,
    timeout: Duration,
}

impl Client {
    /// A connection to the record at `address`, which waits at most `timeout` for each answer.
    ///
    /// # Errors
    ///
    /// The error of the connection or of the HTTP/2 handshake.
    pub async fn connect(address: SocketAddr, timeout: Duration) -> Result<Self, Error> {
        let tcp = TcpStream::connect(address).await?;
        let (sender, connection) = h2::client::handshake(tcp).await?;
        tokio::spawn(connection);
        Ok(Self { sender, timeout })
    }

    /// The status and the body of the answer to `request`.
    ///
    /// # Errors
    ///
    /// The errors of the connection, an answer over 512 KiB, and no answer within the timeout of the client.
    pub async fn send(&mut self, request: Request<Vec<u8>>) -> Result<(StatusCode, Vec<u8>), Error> {
        let (parts, body) = request.into_parts();
        let send = async {
            let mut sender = self.sender.clone().ready().await?;
            let (answer, mut stream) = sender.send_request(Request::from_parts(parts, ()), body.is_empty())?;
            if !body.is_empty() {
                stream.send_data(body.into(), true)?;
            }
            let answer = answer.await?;
            let status = answer.status();
            let mut body = answer.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk?;
                (chunk.len() <= ANSWER_BYTES_MAX - bytes.len())
                    .then_some(())
                    .ok_or("the answer is too long")?;
                bytes.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len())?;
            }
            Ok::<_, Error>((status, bytes))
        };
        tokio::time::timeout(self.timeout, send).await?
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

/// Refuses an answer of the record to `what` that is not `200 OK`.
fn accepted(status: StatusCode, answer: &[u8], what: &str) -> Result<(), Error> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        let answer = String::from_utf8_lossy(answer);
        Err(format!("the record refused {what} ({status}): {answer}").into())
    }
}

/// The base64url text of `bytes`.
fn base64url(bytes: &[u8]) -> Result<String, Error> {
    let mut out = vec![0; Url.encoded_len(bytes.len()).ok_or("a value that is too long")?];
    let len = Url.encode(bytes, &mut out)?.len();
    out.truncate(len);
    Ok(String::from_utf8(out)?)
}

/// An enrollment that waits for the approval of the nurse.
pub struct Enrollment {
    keys: Keys,
    agent: String,
    user_code: String,
    device_code: String,
    page: String,
    listener: TcpListener,
}

impl fmt::Debug for Enrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrollment")
            .field("agent", &self.agent)
            .field("user_code", &self.user_code)
            .finish_non_exhaustive()
    }
}

impl Enrollment {
    /// Starts the enrollment of a new agent: its key goes into the custody of the new directory `directory`, and a
    /// loopback listener waits for the approval.
    ///
    /// # Errors
    ///
    /// A directory that exists, and the errors of custody and of the record.
    pub async fn start(directory: &Path, client: &mut Client, random: &mut ChaCha20Rng) -> Result<Self, Error> {
        (!directory.exists())
            .then_some(())
            .ok_or("the agent directory exists: give a new one")?;
        let keys = Keys::open(directory, KEY_FILE, random).map_err(|error| error.to_string())?;
        let listener = TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let loopback = format!("http://127.0.0.1:{}{LOOPBACK_PATH}", listener.local_addr()?.port());
        let key = base64url(&keys.handle.public_key())?;
        let body = object(&[("name", NAME), ("key", &key), ("loopback", &loopback)])?;
        let (status, answer) = client.send(request(Method::POST, "/agents/enroll", body)?).await?;
        accepted(status, &answer, "the enrollment")?;
        let names = ["agent", "user_code", "device_code", "verification_uri_complete"];
        let [agent, user_code, device_code, page] = strings(&answer, names).ok_or("an enrollment with no code")?;
        Ok(Self {
            keys,
            agent,
            user_code,
            device_code,
            page,
            listener,
        })
    }

    /// The address of the approval page, with the user code in it. Open it in the browser of the nurse.
    #[must_use]
    pub fn page(&self) -> &str {
        &self.page
    }

    /// The user code of the enrollment.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.user_code
    }

    /// The address of the loopback listener, to which the approval sends the browser.
    ///
    /// # Errors
    ///
    /// The error of the socket.
    pub fn loopback(&self) -> Result<SocketAddr, Error> {
        Ok(self.listener.local_addr()?)
    }

    /// Waits for the approval, at most [`ENROLLMENT_TIME`], and finishes the enrollment in the directory `directory`.
    ///
    /// # Errors
    ///
    /// No approval in time, and the errors of the record.
    pub async fn finish(
        self,
        directory: &Path,
        mut client: Client,
        random: ChaCha20Rng,
        clock: Clock,
    ) -> Result<Agent, Error> {
        let deadline = tokio::time::Instant::now() + ENROLLMENT_TIME;
        let query = loopback::receive(self.listener, LOOPBACK_PATH, deadline).await?;
        let redirect = parameter(&query, "code").ok_or("the approval brought no code")?;
        let body = object(&[
            ("user_code", &self.user_code),
            ("device_code", &self.device_code),
            ("redirect_code", redirect),
        ])?;
        let (status, answer) = client.send(request(Method::POST, "/agents/finish", body)?).await?;
        accepted(status, &answer, "the end of the enrollment")?;
        std::fs::write(directory.join(AGENT_FILE), &self.agent)?;
        Agent::with(self.keys, &self.agent, client, random, clock)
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

/// The ward agent: its key in custody, its identity, and its connection to the record.
pub struct Agent {
    keys: Keys,
    id: Id<AgentId>,
    client: Client,
    random: ChaCha20Rng,
    clock: Clock,
    credential: Option<Vec<u8>>,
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
    pub fn open(directory: &Path, client: Client, mut random: ChaCha20Rng, clock: Clock) -> Result<Self, Error> {
        let keys = Keys::open(directory, KEY_FILE, &mut random).map_err(|error| error.to_string())?;
        let agent = std::fs::read_to_string(directory.join(AGENT_FILE))?;
        Self::with(keys, &agent, client, random, clock)
    }

    fn with(keys: Keys, agent: &str, client: Client, random: ChaCha20Rng, clock: Clock) -> Result<Self, Error> {
        let (namespace, value) = agent.split_once(':').ok_or("an agent identity is namespace:value")?;
        Ok(Self {
            keys,
            id: Id::new(namespace, value)?,
            client,
            random,
            clock,
            credential: None,
        })
    }

    /// The identity of the agent.
    #[must_use]
    pub const fn id(&self) -> &Id<AgentId> {
        &self.id
    }

    /// The key of the agent, which verifies its proofs and signatures.
    fn trusted(&self) -> Result<TrustedKey, Error> {
        let public = self.keys.handle.public_key();
        let public = public
            .as_slice()
            .try_into()
            .map_err(|_| "the agent key is not a composite key")?;
        let key = Key {
            kid: None,
            alg: None,
            public: PublicKey::MlDsa65EcdsaP256(public),
        };
        Ok(TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key)?)
    }

    /// The signature of `message` by the agent key in custody.
    fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let Keys { custody, handle } = &self.keys;
        Ok(custody.sign(handle, Algorithm::MlDsa65EcdsaP256, message, &mut self.random)?)
    }

    /// The credential of the agent under its grant, which the record gives for a proof by the current key. It lives at
    /// most 15 minutes, and never past the end of the grant: [`Self::renew`] drops it.
    async fn credential(&mut self) -> Result<Vec<u8>, Error> {
        if let Some(credential) = &self.credential {
            return Ok(credential.clone());
        }
        let audience = auth::audience();
        let statement = grant::statement(&auth::authority(), &self.id, &audience, None);
        let trusted = self.trusted()?;
        let mut nonce = [0; 32];
        self.random.fill_bytes(&mut nonce);
        let draft = ProofDraft::new(&trusted, &statement, &audience, &nonce, (self.clock)())?;
        let signature = self.sign(&draft.to_be_signed())?;
        let proof = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()))?;
        let (agent, audience) = (self.id.to_string(), audience.to_string());
        let (nonce, proof) = (base64url(&nonce)?, base64url(&proof)?);
        let body = object(&[
            ("agent", &agent),
            ("audience", &audience),
            ("nonce", &nonce),
            ("proof", &proof),
        ])?;
        let (status, answer) = self
            .client
            .send(request(Method::POST, "/agents/credential", body)?)
            .await?;
        accepted(status, &answer, "the credential: the nurse grants a ward first")?;
        let [credential] = strings(&answer, ["credential"]).ok_or("the answer has no credential")?;
        let mut bytes = vec![0; Url.decoded_len(credential.as_bytes())?];
        Url.decode(credential.as_bytes(), &mut bytes)?;
        self.credential = Some(bytes.clone());
        Ok(bytes)
    }

    /// Drops the credential, so the next request gets a new one: after a change of the grant, or before the end of the
    /// credential.
    pub fn renew(&mut self) {
        self.credential = None;
    }

    /// The answer to `method` `path` with the JSON `body`, signed by the agent key with its credential.
    async fn signed(&mut self, method: Method, path: &str, body: Vec<u8>) -> Result<(StatusCode, Vec<u8>), Error> {
        let credential = self.credential().await?;
        let mut request = request(method, path, body)?;
        let trusted = self.trusted()?;
        let mut nonce = [0; 16];
        self.random.fill_bytes(&mut nonce);
        let now = (self.clock)();
        let draft = signature_draft(&trusted, &credential, &request, &nonce, SIGNATURE_LIFETIME, now)?;
        let signature = self.sign(draft.to_be_signed())?;
        let signed = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()))?;
        add_signature(request.headers_mut(), &signed);
        self.client.send(request).await
    }

    /// The chart of `ward`: the status and the JSON of the answer.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the signature.
    pub async fn chart(&mut self, ward: &str) -> Result<(StatusCode, String), Error> {
        let (status, answer) = self
            .signed(Method::GET, &format!("/chart?ward={ward}"), Vec::new())
            .await?;
        Ok((status, String::from_utf8(answer)?))
    }

    /// Records `dose`. A lost reply is [`Answer::Unknown`]: the agent never sends the dose again, and looks up its
    /// outcome ([`Self::outcome`]).
    ///
    /// # Errors
    ///
    /// The errors of the credential and of the signature, before the agent sends the dose.
    pub async fn dose(&mut self, dose: &Dose) -> Result<Answer, Error> {
        self.credential().await?;
        Ok(match self.signed(Method::POST, "/doses", dose.body()?).await {
            Ok((StatusCode::OK, _)) => Answer::Recorded,
            Ok((status, answer)) => Answer::Refused(status, String::from_utf8(answer)?),
            Err(_) => Answer::Unknown,
        })
    }

    /// The outcome of `dose`, which the record looks up with no commit.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the signature, and a refusal of the lookup.
    pub async fn outcome(&mut self, dose: &Dose) -> Result<Outcome, Error> {
        let (status, answer) = self.signed(Method::POST, "/doses/outcome", dose.body()?).await?;
        accepted(status, &answer, "the lookup")?;
        let [outcome] = strings(&answer, ["outcome"]).ok_or("the answer has no outcome")?;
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
    pub async fn bedside(&mut self, address: SocketAddr, name: &str, root: Vec<u8>) -> Result<Bedside<'_>, Error> {
        let credential = self.credential().await?;
        let mut seed = [0; 32];
        self.random.fill_bytes(&mut seed);
        let budget = link::budget();
        let roots = [CertificateDer::from(root)];
        let options = ClientOptions {
            roots: &roots,
            identity: None,
            protocols: &[PROTOCOL],
            resumption: Resumption::Off,
            budget: &budget,
            clock: link::time(&self.clock),
            entropy: Entropy::Seeded(TlsRng::from_seed(seed)),
        };
        let config = ClientConfig::with_key_exchange(options, KeyExchangeProfile::Strict)?;
        let stream = Stream::connect(&config, name, link::limits(), link::domain(), &budget)?;
        let mut link = Link::new(stream, TcpStream::connect(address).await?, &budget)?;
        link.handshake().await?;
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
    agent: &'a mut Agent,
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
        let trusted = self.agent.trusted()?;
        let input = to_be_signed(
            &Tls(self.link.stream()),
            &bedside_profile(),
            &instance,
            credential,
            &trusted,
        )?;
        let signature = self.agent.sign(&input)?;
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
        self.agent.renew();
        let credential = self.agent.credential().await?;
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
