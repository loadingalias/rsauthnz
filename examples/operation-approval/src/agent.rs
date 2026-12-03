//! The payment agent: it pairs with a code of its owner, asks its owner to approve a payment, waits for the approval,
//! and sends the payment. Its key stays in file custody, and each request to the bank carries an HTTP message signature
//! with its credential.

#[path = "../../shared/keys.rs"]
mod keys;

use core::fmt;
use core::net::SocketAddr;
use core::time::Duration;
use std::path::Path;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use rsauthnz::approval::LIFETIME_MAX;
use rsauthnz::auth;
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::ProofDraft;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::Custody as _;
use rsauthnz::grant;
use rsauthnz::httpsig::LIFETIME_DEFAULT;
use rsauthnz::id::{Agent as AgentId, Id};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz_http::{add_signature, signature_draft};
use rscodec::base64::Profile::Url;
use rscodec::json;
use rscrypto::ChaCha20Rng;

use super::{ACCOUNT, Clock, Error, ORIGIN, PAYMENT, PAYMENTS, Payment, SEND, strings};
use keys::Keys;

/// The most bytes of an answer of the bank.
const ANSWER_BYTES_MAX: usize = 64 * 1024;

/// The longest wait for one answer of the bank.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// The time between two reads of the status of an approval.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The name of the file of the agent key in the directory of the agent.
const KEY_FILE: &str = "agent-key";

/// The name of the file of the identity of the agent in the directory of the agent.
const AGENT_FILE: &str = "agent";

/// An HTTP/2 connection to the bank.
#[derive(Debug)]
pub struct Client(h2::client::SendRequest<Bytes>);

impl Client {
    /// A connection to the bank at `address`.
    ///
    /// # Errors
    ///
    /// The error of the connection or of the HTTP/2 handshake.
    pub async fn connect(address: SocketAddr) -> Result<Self, Error> {
        let tcp = tokio::net::TcpStream::connect(address).await?;
        let (sender, connection) = h2::client::handshake(tcp).await?;
        tokio::spawn(connection);
        Ok(Self(sender))
    }

    /// The status and the body of the answer to `request`.
    async fn send(&mut self, request: Request<Vec<u8>>) -> Result<(StatusCode, Vec<u8>), Error> {
        let (parts, body) = request.into_parts();
        let send = async {
            let mut sender = self.0.clone().ready().await?;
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
        tokio::time::timeout(ANSWER_TIMEOUT, send).await?
    }

    /// The answer to a `POST` of the JSON `body` to `path`, with no signature.
    async fn post(&mut self, path: &str, body: Vec<u8>) -> Result<(StatusCode, Vec<u8>), Error> {
        self.send(json_request(path, body)?).await
    }
}

/// The request of a `POST` of the JSON `body` to `path` of the bank.
fn json_request(path: &str, body: Vec<u8>) -> Result<Request<Vec<u8>>, Error> {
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

/// Refuses an answer of the bank to `what` that is not `200 OK`.
fn accepted(status: StatusCode, what: &str) -> Result<(), Error> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(format!("the bank refused {what} ({status})").into())
    }
}

/// The base64url text of `bytes`.
fn base64url(bytes: &[u8]) -> Result<String, Error> {
    let mut out = vec![0; Url.encoded_len(bytes.len()).ok_or("a value that is too long")?];
    let len = Url.encode(bytes, &mut out)?.len();
    out.truncate(len);
    Ok(String::from_utf8(out)?)
}

/// An approval that the agent asked for: the identity of its instance, and the address of the approval page for the
/// owner.
#[derive(Clone, Debug)]
pub struct Asked {
    /// The text of the identity of the instance.
    pub instance: String,
    /// The address of the approval page of the instance.
    pub page: String,
}

/// The payment agent: its key in custody, its identity, and its connection to the bank.
pub struct Agent {
    keys: Keys,
    id: Id<AgentId>,
    client: Client,
    random: ChaCha20Rng,
    clock: Clock,
    credential: Option<Vec<u8>>,
}

impl Agent {
    /// Pairs a new agent with the pairing code `code` of its owner. Its key goes into the custody of the new directory
    /// `directory`, with the file of its identity.
    ///
    /// # Errors
    ///
    /// The errors of custody and of the bank, such as a code that serves no offer.
    pub async fn pair(
        directory: &Path,
        mut client: Client,
        code: &str,
        mut random: ChaCha20Rng,
        clock: Clock,
    ) -> Result<Self, Error> {
        (!directory.exists())
            .then_some(())
            .ok_or("the agent directory exists: give a new one")?;
        let keys = Keys::open(directory, KEY_FILE, &mut random).map_err(|error| error.to_string())?;
        let key = base64url(&keys.handle.public_key())?;
        let body = object(&[("code", code), ("key", &key), ("name", "payment-agent")])?;
        let (status, answer) = client.post("/agents/pair", body).await?;
        accepted(status, "the pairing")?;
        let [agent] = strings(&answer, ["agent"]).ok_or("the pairing answer has no agent")?;
        std::fs::write(directory.join(AGENT_FILE), &agent)?;
        Self::with(keys, &agent, client, random, clock)
    }

    /// The agent of the directory `directory`, which an earlier pairing made.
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
            public: PublicKey::MlDsa65Ed25519(public),
        };
        Ok(TrustedKey::new(Algorithm::MlDsa65Ed25519, &key)?)
    }

    /// The signature of `message` by the agent key in custody.
    fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let Keys { custody, handle } = &self.keys;
        Ok(custody.sign(handle, Algorithm::MlDsa65Ed25519, message, &mut self.random)?)
    }

    /// The credential of the agent under its grant: the bank checks a proof by the current key.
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
        let (status, answer) = self.client.post("/agents/credential", body).await?;
        accepted(status, "the credential: the owner allows payments first")?;
        let [credential] = strings(&answer, ["credential"]).ok_or("the answer has no credential")?;
        let mut bytes = vec![0; Url.decoded_len(credential.as_bytes())?];
        Url.decode(credential.as_bytes(), &mut bytes)?;
        self.credential = Some(bytes.clone());
        Ok(bytes)
    }

    /// The answer to a `POST` of the JSON `body` to `path`, signed by the agent key with its credential.
    async fn signed(&mut self, path: &str, body: Vec<u8>) -> Result<(StatusCode, Vec<u8>), Error> {
        let credential = self.credential().await?;
        let mut request = json_request(path, body)?;
        let trusted = self.trusted()?;
        let mut nonce = [0; 16];
        self.random.fill_bytes(&mut nonce);
        let draft = signature_draft(
            &trusted,
            &credential,
            &request,
            &nonce,
            LIFETIME_DEFAULT,
            (self.clock)(),
        )?;
        let signature = self.sign(draft.to_be_signed())?;
        let signed = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()))?;
        add_signature(request.headers_mut(), &signed);
        self.client.send(request).await
    }

    /// Asks the owner to approve `payment`: the bank commits a pending instance, which ends after 5 minutes.
    ///
    /// # Errors
    ///
    /// The errors of the bank, such as a grant with no approval mark.
    pub async fn ask(&mut self, payment: &Payment) -> Result<Asked, Error> {
        let (namespace, value, version) = PAYMENT;
        // The IBAN holds only capital letters and digits, so the body needs no escape.
        let body = format!(
            r#"{{"resource":"{}:{}","action":"{}:{}","type":"{namespace}:{value}","version":{version},"values":{{"amount":"{}","payee":"{}"}}}}"#,
            ACCOUNT.0, ACCOUNT.1, SEND.0, SEND.1, payment.cents, payment.payee
        );
        let (status, answer) = self.signed("/approvals", body.into_bytes()).await?;
        accepted(status, "the approval request")?;
        let [instance, page] = strings(&answer, ["instance", "page"]).ok_or("the answer has no instance")?;
        Ok(Asked { instance, page })
    }

    /// Waits until the owner approves the instance `instance`, for at most the lifetime of an instance.
    ///
    /// # Errors
    ///
    /// An instance that ended with no approval, and the errors of the bank.
    pub async fn wait(&mut self, instance: &str) -> Result<(), Error> {
        let polls = LIFETIME_MAX.as_secs() / POLL_INTERVAL.as_secs() + 1;
        for _ in 0..polls {
            let body = object(&[("instance", instance)])?;
            let (status, answer) = self.client.post("/approvals/status", body).await?;
            (status == StatusCode::OK)
                .then_some(())
                .ok_or("the approval ended: ask again")?;
            let [state] = strings(&answer, ["status"]).ok_or("the answer has no status")?;
            if state == "approved" {
                return Ok(());
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
        Err("the owner did not approve in time".into())
    }

    /// Sends `payment` with the approval of `instance`: the status and the body of the answer of the bank. A payment
    /// that is not the approved one refuses.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the signature.
    pub async fn pay(&mut self, instance: &str, payment: &Payment) -> Result<(StatusCode, String), Error> {
        let body = object(&[
            ("instance", instance),
            ("amount", &payment.amount()),
            ("payee", &payment.payee),
        ])?;
        let (status, answer) = self.signed(PAYMENTS, body).await?;
        Ok((status, String::from_utf8(answer)?))
    }
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent").field("id", &self.id).finish_non_exhaustive()
    }
}
