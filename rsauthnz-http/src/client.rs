//! The client of a native program, an agent or a CLI, that keeps its key in a custody and proves it at each request.
//!
//! [`Client`] speaks the machine routes of the [route set](crate::routes) through the HTTP client of the program. A
//! person approves the key one time, in a browser:
//!
//! ```
//! use std::error::Error;
//!
//! use http::Request;
//! use rsauthnz::agent::ENROLLMENT_LIFETIME;
//! use rsauthnz::id::{Agent, Id};
//! use rsauthnz_http::client::{Client, Listener, open};
//!
//! /// Enrolls the key of `client` on the computer of its owner. Save the identity for the next run.
//! async fn enroll(client: &Client) -> Result<Id<Agent>, Box<dyn Error>> {
//!     let listener = Listener::bind()?;
//!     let request = client.enroll_agent("build-agent", Some(listener.address())).await?;
//!     println!("Approve the key {} on {}", client.handle().fingerprint(), request.page);
//!     open(&request.page)?;
//!     // It blocks its thread, so give it a thread of its own in an async program.
//!     let redirect = listener.receive(ENROLLMENT_LIFETIME)?;
//!     client.finish_agent(&request, Some(&redirect)).await?;
//!     Ok(request.agent)
//! }
//!
//! /// A request to the application of the site. The owner first grants access to the agent.
//! async fn notes(client: &Client, agent: &Id<Agent>) -> Result<Request<Vec<u8>>, Box<dyn Error>> {
//!     let mut request = Request::get("https://app.example/notes").body(Vec::new())?;
//!     client.sign(agent, &mut request).await?;
//!     Ok(request)
//! }
//! ```

use core::fmt;
use core::net::Ipv4Addr;
use core::pin::Pin;
use core::time::Duration;
use std::io::{self, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Instant;

use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Request, Response, StatusCode};
use rsauthnz::agent::DeviceCode;
use rsauthnz::approval::{InstanceId, Status};
use rsauthnz::cbor::{self, Value};
use rsauthnz::cli::{Call, Challenge};
use rsauthnz::credential::{self, Serial};
use rsauthnz::custody::{Custody, Handle};
use rsauthnz::id::{Action, Agent, Id, Resource};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::local::enroll::CliId;
use rsauthnz::store::driver::Stamp;
use rsauthnz::time::Reading;
use rsauthnz::transition::{OperationId, Recovery};
use rsauthnz::{auth, grant, httpsig};
use rscodec::json;
use rscrypto::{ChaCha20Rng, SecretString};

use crate::routes::{
    ANSWER, BODY_BYTES_MAX, WEB_KEYS, base64url, fields_within, invalid, optional_fields, refuse, timed,
};
use crate::{Problem, ProblemKind, SignedBody, sign_request};

/// The path of the address of a [`Listener`].
const PATH: &str = "/approved";

/// The most connections with no request that a [`Listener`] takes, such as one that a browser opens early.
const CONNECTIONS_MAX: usize = 8;

/// The longest wait of a [`Listener`] for the request of one connection.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The time between two looks of a [`Listener`] for a connection.
const ACCEPT_INTERVAL: Duration = Duration::from_millis(50);

/// The most bytes of the head of the request of the browser.
const HEAD_BYTES_MAX: u64 = 8 * 1024;

/// The problem of a request with no complete answer that commits nothing, or that can repeat: send it again.
const AGAIN: ProblemKind = ProblemKind::Recovery(Recovery::Wait);

/// The problem of a request with no complete answer whose commit is unknown. Never send it again.
const UNKNOWN: ProblemKind = ProblemKind::Recovery(Recovery::Lookup);

/// A member of a JSON request.
enum Member<'a> {
    Text(&'a str),
    /// Its base64url text.
    Bytes(&'a [u8]),
    /// Each one as `{"resource","action"}`.
    Permissions(&'a [(&'a Id<Action>, &'a Id<Resource>)]),
}

/// An agent and its credential, with the time from which the next one replaces it.
type Kept = Option<(Id<Agent>, Arc<[u8]>, Duration)>;

/// The answer to a request, or `None` for no complete one.
type Answer = Pin<Box<dyn Future<Output = Option<Response<Vec<u8>>>> + Send>>;

/// An agent or a CLI of a site: its key in custody, and the HTTP client of the program.
///
/// Each error is the [`Problem`] of the site. [`Recovery::Wait`] means that no answer came, and that the program can
/// call the method again. [`Recovery::Lookup`] means that the site can have committed the request.
pub struct Client {
    origin: Box<str>,
    custody: Arc<dyn Custody>,
    handle: Handle,
    clock: Box<dyn Fn() -> Reading + Send + Sync>,
    random: Box<dyn Fn() -> ChaCha20Rng + Send + Sync>,
    send: Box<dyn Fn(Request<Vec<u8>>) -> Answer + Send + Sync>,
    credential: Mutex<Kept>,
}

/// The enrollment request of an agent, which waits for its owner.
#[derive(Debug)]
pub struct AgentRequest {
    /// The identity that the agent gets with the approval. Save it after [`Client::finish_agent`].
    pub agent: Id<Agent>,
    /// The address of the approval page, with the user code. Its site is the site of the client.
    pub page: String,
    /// The user code, for a person who types it.
    pub user_code: String,
    device: DeviceCode,
}

/// The enrollment request of a CLI, which waits for its person.
#[derive(Debug)]
pub struct CliRequest {
    /// The user code. The program puts it into the address of the approval page of the application, or shows it.
    pub user_code: String,
    device: DeviceCode,
}

/// A connected CLI: what the program saves for its next run. It holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cli {
    /// The account that approved the CLI, and the serial of the CLI.
    pub id: CliId,
    /// The name of the account at the approval.
    pub account: String,
    /// The credential of the key, which ends 365 days after the approval.
    pub credential: Vec<u8>,
}

impl Cli {
    /// The bytes of the CLI, for a file.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    ///
    /// # Panics
    ///
    /// Never: a credential has at most 8,192 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let value = Value::Array(vec![
            self.id.account.to_cbor(),
            self.id.serial.0.to_cbor(),
            Value::Text(&self.account),
            Value::Bytes(&self.credential),
        ]);
        cbor::encode(&value, Limits::default()).expect("a credential has at most 8,192 bytes")
    }

    /// The CLI of the bytes of [`Self::to_bytes`], or `None` for other bytes.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let Value::Array(values) = cbor::decode(bytes, Limits::default()).ok()? else {
            return None;
        };
        let [account, serial, Value::Text(name), Value::Bytes(credential)] = values.as_slice() else {
            return None;
        };
        Some(Self {
            id: identity(account, serial)?,
            account: (*name).into(),
            credential: credential.to_vec(),
        })
    }
}

impl Client {
    /// The client of the site at `origin`, such as `https://app.example`, with the key of `handle` in `custody`: an
    /// ML-DSA-65 + ECDSA P-256 key. `clock` is the clock of the computer, and `random` gives a new generator for each
    /// call, such as `rsauthnz::random::system`.
    ///
    /// `send` sends a request over TLS one time. It gives the complete response, or `None` when none came within the
    /// time and the size that the program permits.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    pub fn new<F, R>(
        origin: &str,
        custody: Arc<dyn Custody>,
        handle: Handle,
        clock: impl Fn() -> Reading + Send + Sync + 'static,
        random: impl Fn() -> ChaCha20Rng + Send + Sync + 'static,
        send: F,
    ) -> Self
    where
        F: Fn(Request<Vec<u8>>) -> R + Send + Sync + 'static,
        R: Future<Output = Option<Response<Vec<u8>>>> + Send + 'static,
    {
        Self {
            origin: origin.trim_suffix('/').into(),
            custody,
            handle,
            clock: Box::new(clock),
            random: Box::new(random),
            send: Box::new(move |request| Box::pin(send(request))),
            credential: Mutex::default(),
        }
    }

    /// The handle of the key. The person compares its [fingerprint](Handle::fingerprint) with the approval page.
    #[must_use]
    pub const fn handle(&self) -> &Handle {
        &self.handle
    }

    /// Asks the site to enroll the key as an agent with the name `name`. `loopback` is the address of the
    /// [`Listener`], to which the approval sends the browser. With `None`, the site must permit the route
    /// [`Remote::ShownCode`](rsauthnz::agent::Remote::ShownCode).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request.
    ///
    /// # Errors
    ///
    /// The refusal of the site, and [`Recovery::Wait`] for no answer.
    pub async fn enroll_agent(&self, name: &str, loopback: Option<&str>) -> Result<AgentRequest, Problem> {
        let key = self.handle.public_key();
        let mut members = vec![("name", Member::Text(name)), ("key", Member::Bytes(&key))];
        members.extend(loopback.map(|address| ("loopback", Member::Text(address))));
        let answer = self.json("/agents/enroll", &members, AGAIN).await?;
        let names = ["agent", "user_code", "device_code", "verification_uri_complete"];
        let [agent, user_code, device, page] = fields_within(answer.body(), &ANSWER, names)?;
        // The program opens the page, so it is a page of the site.
        let path = page.strip_prefix(&*self.origin).ok_or_else(refuse)?;
        path.starts_with('/').ok_or_else(refuse)?;
        Ok(AgentRequest {
            agent: agent.parse()?,
            device: device_code(&base64url(&device)?)?,
            page,
            user_code,
        })
    }

    /// Finishes the enrollment `request` with `redirect`, the query that the browser brought to the [`Listener`]. It
    /// gives `false` while the request waits for its owner. An agent with no listener calls it again every
    /// [`POLL_INTERVAL`](rsauthnz::agent::POLL_INTERVAL).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request.
    ///
    /// # Errors
    ///
    /// The refusal of the site, and [`Recovery::Wait`] for no answer: the same call gives the same agent.
    pub async fn finish_agent(&self, request: &AgentRequest, redirect: Option<&str>) -> Result<bool, Problem> {
        let device = Member::Bytes(request.device.as_bytes());
        let mut members = vec![("user_code", Member::Text(&request.user_code)), ("device_code", device)];
        members.extend(redirect.map(|query| ("redirect_code", Member::Text(code_of(query)))));
        let answer = self.json("/agents/finish", &members, AGAIN).await?;
        Ok(answer.status() == StatusCode::OK)
    }

    /// Enrolls the key as an agent with the pairing code `code` that its owner made
    /// ([`Auth::agent_offer`](auth::Auth::agent_offer)). A lost answer looks the pairing up.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request, and one after a lost answer.
    ///
    /// # Errors
    ///
    /// The refusal of the site, and [`Recovery::Wait`] for no answer: the same call gives the same agent.
    pub async fn pair(&self, code: &str, name: &str) -> Result<Id<Agent>, Problem> {
        let key = self.handle.public_key();
        let members = [
            ("code", Member::Text(code)),
            ("key", Member::Bytes(&key)),
            ("name", Member::Text(name)),
        ];
        let answer = match self.json("/agents/pair", &members, UNKNOWN).await {
            Err(problem) if problem.kind() == UNKNOWN => self.json("/agents/paired", &members, AGAIN).await,
            answer => answer,
        }?;
        let [agent] = fields_within(answer.body(), &ANSWER, ["agent"])?;
        Ok(agent.parse()?)
    }

    /// The credential of `agent` under its grant. The client keeps it until the site renews it, so most calls send no
    /// request.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). A new credential takes one custody signature and
    /// one request.
    ///
    /// # Errors
    ///
    /// The refusal of the site, such as for an agent with no grant, [`Recovery::Wait`] for no answer, and the errors of
    /// custody.
    pub async fn credential(&self, agent: &Id<Agent>) -> Result<Arc<[u8]>, Problem> {
        let latest = (self.clock)().latest().map_err(httpsig::Error::from)?;
        if let Some((holder, credential, renew_at)) = &*self.kept()
            && holder == agent
            && latest < *renew_at
        {
            return Ok(Arc::clone(credential));
        }
        let audience = auth::audience();
        let statement = grant::statement(&auth::authority(), agent, &audience, None);
        let mut nonce = [0; 32];
        (self.random)().fill_bytes(&mut nonce);
        let proof = self.prove(&statement, &nonce).await?;
        let [name, audience] = [agent.to_string(), audience.to_string()];
        let key = self.handle.public_key();
        let members = [
            ("agent", Member::Text(&name)),
            ("key", Member::Bytes(&key)),
            ("audience", Member::Text(&audience)),
            ("nonce", Member::Bytes(&nonce)),
            ("proof", Member::Bytes(&proof)),
        ];
        let answer = self.json("/agents/credential", &members, AGAIN).await?;
        let ([text], renew_at) = timed(answer.body(), &ANSWER, ["credential"], "renew_at")?;
        let (text, renew_at) = text.zip(renew_at).ok_or_else(refuse)?;
        let credential: Arc<[u8]> = base64url(&text)?.into();
        *self.kept() = Some((agent.clone(), Arc::clone(&credential), renew_at));
        Ok(credential)
    }

    /// Drops the credential of the agent, so the next request gets one of the current grant. Call it after a `403`.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    pub fn renew(&self) {
        *self.kept() = None;
    }

    /// Signs `request` as `agent`, with its credential ([`sign_request`]). Sign each request just before you send it,
    /// and never send a signed request again.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One custody signature, and the call of
    /// [`Self::credential`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::credential`] and of [`sign_request`].
    pub async fn sign<B: SignedBody>(&self, agent: &Id<Agent>, request: &mut Request<B>) -> Result<(), Problem> {
        let credential = self.credential(agent).await?;
        let (now, mut random) = ((self.clock)(), (self.random)());
        let lifetime = httpsig::LIFETIME_DEFAULT;
        let signed = sign_request(
            &*self.custody,
            &self.handle,
            &credential,
            request,
            lifetime,
            now,
            &mut random,
        );
        Ok(signed.await?)
    }

    /// The status of the operation `id` that waits for the owner of the agent ([`Problem::waiting`]): the decision, or
    /// [`Status::Pending`] after at most [`DECISION_WAIT_MAX`](crate::routes::DECISION_WAIT_MAX). So the HTTP client of the
    /// program must wait longer than that for an answer. Ask again after [`Status::Pending`], with a pause of one second.
    /// After [`Status::Approved`], sign and send the operation again.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request.
    ///
    /// # Errors
    ///
    /// The refusal of the site, such as for a request that ended, and [`Recovery::Wait`] for no answer.
    pub async fn approval_status(&self, id: &InstanceId) -> Result<Status, Problem> {
        let mut request = self.request("/approvals/status", &[("instance", Member::Text(&id.text()))])?;
        let wait = HeaderValue::from_static("wait=50");
        request.headers_mut().insert("prefer", wait);
        let answer = self.answer(request, AGAIN).await?;
        let [status, reason] = optional_fields(answer.body(), &ANSWER, ["status", "reason"])?;
        match status.as_deref() {
            Some("pending") => Ok(Status::Pending),
            Some("approved") => Ok(Status::Approved),
            Some("denied") => Ok(Status::Denied(reason.map(Into::into))),
            _ => Err(refuse()),
        }
    }

    /// A short secret of `agent` for `permissions`, each a resource and an action, with its end, for a program that
    /// cannot sign its requests, such as `docker push` ([`grant::Grants::secret`]). The program sends it as the password
    /// of HTTP Basic, with any user name, or as a bearer token.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request, and the calls of [`Self::sign`].
    ///
    /// # Errors
    ///
    /// The refusal of the site, the errors of [`Self::sign`], and [`Recovery::Wait`] for no answer: the same call gives
    /// another secret.
    pub async fn short_secret(
        &self,
        agent: &Id<Agent>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
    ) -> Result<(SecretString, Duration), Problem> {
        let mut request = self.request("/agents/secret", &[("permissions", Member::Permissions(permissions))])?;
        self.sign(agent, &mut request).await?;
        let answer = self.answer(request, AGAIN).await?;
        let ([secret], end) = timed(answer.body(), &ANSWER, ["secret"], "expires")?;
        let (secret, end) = secret.zip(end).ok_or_else(refuse)?;
        Ok((SecretString::from_string(secret), end))
    }

    /// Makes `web`, an Ed25519 key of the custody, the key that signs the requests of `agent` for other sites, in place of
    /// an earlier one. The site serves it to each verifier until the agent ends.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request, and the calls of [`Self::sign`].
    ///
    /// # Errors
    ///
    /// The refusal of the site, the errors of [`Self::sign`], and [`Recovery::Wait`] for no answer: the same call gives
    /// the same key.
    pub async fn add_web_key(&self, agent: &Id<Agent>, web: &Handle) -> Result<(), Problem> {
        let mut request = self.request("/agents/web-key", &[("key", Member::Bytes(&web.public_key()))])?;
        self.sign(agent, &mut request).await?;
        self.answer(request, AGAIN).await?;
        Ok(())
    }

    /// Signs `request`, of any site, with the key `web` of [`Self::add_web_key`], so that the site recognizes `agent`
    /// ([Web Bot Auth](httpsig::WebDraft)). The signature lasts 60 seconds, and it gives the other site no access to
    /// this one.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One custody signature.
    ///
    /// # Errors
    ///
    /// The errors of custody and of [`httpsig::WebDraft`], and [`httpsig::Error::Value`] for a request with no `https`
    /// address.
    pub async fn sign_web<B>(&self, agent: &Id<Agent>, web: &Handle, request: &mut Request<B>) -> Result<(), Problem> {
        let uri = request.uri();
        let https = uri.scheme_str() == Some("https");
        let host = uri.host().filter(|_| https).ok_or(httpsig::Error::Value)?;
        let authority = uri.port().map_or_else(|| host.into(), |port| format!("{host}:{port}"));
        let address = format!("{}{WEB_KEYS}{}", self.origin, agent.value());
        let parts = [request.method().as_str(), &authority, uri.path()];
        let draft = httpsig::WebDraft::new(web, &address, parts, httpsig::LIFETIME_DEFAULT, (self.clock)())?;
        let mut random = (self.random)();
        let signature = self
            .custody
            .sign(web, web.algorithm(), draft.to_be_signed(), &mut random);
        let signature = signature
            .await
            .map_err(credential::Error::from)
            .map_err(httpsig::Error::from)?;
        for (name, value) in draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()))? {
            let value = HeaderValue::try_from(value).map_err(invalid)?;
            request.headers_mut().insert(name, value);
        }
        Ok(())
    }

    /// Asks the site to connect the key as a CLI with the name `name`, such as the name of the computer. `loopback` is
    /// the address of the [`Listener`], or `None` for a browser on another computer.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request.
    ///
    /// # Errors
    ///
    /// The refusal of the site, and [`Recovery::Wait`] for no answer.
    pub async fn enroll_cli(&self, name: &str, loopback: Option<&str>) -> Result<CliRequest, Problem> {
        let public = self.handle.public_key();
        let loopback = loopback.map_or(Value::Null, Value::Text);
        let fields = vec![Value::Text(name), Value::Bytes(&public), loopback];
        let answer = self.cbor("/cli/enroll", fields, AGAIN).await?;
        match array(&answer)?.as_slice() {
            [Value::Text(code), Value::Bytes(device)] => Ok(CliRequest {
                user_code: (*code).into(),
                device: device_code(device)?,
            }),
            _ => Err(refuse()),
        }
    }

    /// Finishes the enrollment `request` with `redirect`, the query that the browser brought to the [`Listener`]. It
    /// gives `None` while the request waits for its person. A CLI with no listener calls it again every
    /// [`POLL_INTERVAL`](rsauthnz::agent::POLL_INTERVAL).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). Two requests, and one after a lost answer.
    ///
    /// # Errors
    ///
    /// The refusal of the site, and [`Recovery::Wait`] for no answer.
    pub async fn finish_cli(&self, request: &CliRequest, redirect: Option<&str>) -> Result<Option<Cli>, Problem> {
        let redirect = redirect.map(|query| base64url(code_of(query))).transpose()?;
        let redirect = redirect.as_deref().map_or(Value::Null, Value::Bytes);
        let (code, device) = (Value::Text(&request.user_code), Value::Bytes(request.device.as_bytes()));
        let fields = vec![code.clone(), device.clone(), redirect.clone()];
        let answer = self.cbor("/cli/poll", fields, AGAIN).await?;
        if decode(&answer)? == Value::Null {
            return Ok(None);
        }
        let approved = array(&answer)?;
        let [account, serial, Value::Text(name)] = approved.as_slice() else {
            return Err(refuse());
        };
        let id = identity(account, serial).ok_or_else(refuse)?;
        let fields = vec![code, device, account.clone(), redirect];
        let credential = match self.cbor("/cli/finish", fields, UNKNOWN).await {
            Err(problem) if problem.kind() == UNKNOWN => self.cli_credential(&id).await?,
            answer => content(&answer?)?,
        };
        Ok(Some(Cli {
            id,
            account: (*name).into(),
            credential,
        }))
    }

    /// A new credential of the connected CLI `id`, such as after an emergency rotation of the issuer key.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). One request.
    ///
    /// # Errors
    ///
    /// The refusal of the site, such as for a disconnected CLI, and [`Recovery::Wait`] for no answer.
    pub async fn cli_credential(&self, id: &CliId) -> Result<Vec<u8>, Problem> {
        content(
            &self
                .cbor("/cli/credential", bound(id, &self.handle.public_key()), AGAIN)
                .await?,
        )
    }

    /// Calls the route `path` of the application as `cli`, with `input` ([`Routes::cli`](crate::Routes::cli)), and gives
    /// the body of the answer. `operation` names the call for the lookup of a lost answer: 32 random bytes that the
    /// program makes for each call. A CLI has one open challenge, so make one call at a time.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External). Two requests and one custody signature.
    ///
    /// # Errors
    ///
    /// The refusal of the site, and the errors of custody. [`Recovery::Wait`] for no challenge, and
    /// [`Recovery::Lookup`] for no answer to the call: it can have run.
    pub async fn call(&self, cli: &Cli, path: &str, operation: &[u8], input: Value<'_>) -> Result<Vec<u8>, Problem> {
        let public = self.handle.public_key();
        let answer = self.cbor("/cli/challenge", bound(&cli.id, &public), AGAIN).await?;
        let challenge: [u8; 32] = content(&answer)?.try_into().map_err(|_| refuse())?;
        let signed = Value::Array(vec![Value::Text(path), input.clone()]);
        let operation_id = OperationId::new(operation)?;
        let call = Call::new(
            Challenge::from_bytes(challenge),
            operation_id,
            &signed,
            Limits::default(),
        )?;
        let proof = self.prove(&cli.credential, call.binding()).await?;
        let mut fields: Vec<Value<'_>> = [&*cli.credential, &proof, &challenge, operation]
            .map(Value::Bytes)
            .into();
        fields.push(input);
        self.cbor(path, fields, UNKNOWN).await
    }

    /// The proof of the key for `credential` and `challenge` at the site.
    async fn prove(&self, credential: &[u8], challenge: &[u8]) -> Result<Vec<u8>, Problem> {
        let (custody, now, mut random) = (&*self.custody, (self.clock)(), (self.random)());
        let audience = auth::audience();
        let proof = credential::prove(
            custody,
            &self.handle,
            credential,
            &audience,
            challenge,
            now,
            &mut random,
        );
        Ok(proof.await.map_err(httpsig::Error::from)?)
    }

    /// The answer to the JSON object of `members`.
    async fn json(
        &self,
        path: &str,
        members: &[(&str, Member<'_>)],
        lost: ProblemKind,
    ) -> Result<Response<Vec<u8>>, Problem> {
        self.answer(self.request(path, members)?, lost).await
    }

    /// The request with the JSON object of `members`.
    fn request(&self, path: &str, members: &[(&str, Member<'_>)]) -> Result<Request<Vec<u8>>, Problem> {
        let mut body = vec![0; BODY_BYTES_MAX];
        let len = json::write(&mut body, |place| {
            place.object(|object| {
                members.iter().try_for_each(|(name, value)| match value {
                    Member::Text(text) => object.member(name).str(text),
                    Member::Bytes(bytes) => object.member(name).base64url(bytes),
                    Member::Permissions(permissions) => object.member(name).array(|items| {
                        permissions.iter().try_for_each(|(action, resource)| {
                            items.item().object(|item| {
                                item.member("resource").str(&resource.to_string())?;
                                item.member("action").str(&action.to_string())
                            })
                        })
                    }),
                })
            })
        });
        body.truncate(len.map_err(invalid)?);
        self.post(path, "application/json", body)
    }

    /// The body of the answer to the CBOR array of `fields`.
    async fn cbor(&self, path: &str, fields: Vec<Value<'_>>, lost: ProblemKind) -> Result<Vec<u8>, Problem> {
        let body = cbor::encode(&Value::Array(fields), Limits::default()).map_err(invalid)?;
        let answer = self.answer(self.post(path, "application/cbor", body)?, lost).await?;
        Ok(answer.into_body())
    }

    fn post(&self, path: &str, media: &str, body: Vec<u8>) -> Result<Request<Vec<u8>>, Problem> {
        let request = Request::post(format!("{}{path}", self.origin)).header(CONTENT_TYPE, media);
        request.body(body).map_err(invalid)
    }

    /// The answer of the site to `request`: `200`, or `202` for a request that waits. No answer of the site gives
    /// `lost`.
    async fn answer(&self, request: Request<Vec<u8>>, lost: ProblemKind) -> Result<Response<Vec<u8>>, Problem> {
        let answer = (self.send)(request).await.ok_or(lost)?;
        match answer.status() {
            StatusCode::OK | StatusCode::ACCEPTED => Ok(answer),
            _ => Err(match Problem::of(&answer) {
                Some(problem) if problem.kind() == ProblemKind::Backend => refuse(),
                Some(problem) => problem,
                None => lost.into(),
            }),
        }
    }

    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.credential.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("origin", &self.origin)
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

/// The one-use code of `query`, the query `code=<base64url>` of the redirect of an approval.
fn code_of(query: &str) -> &str {
    query.strip_prefix("code=").unwrap_or(query)
}

fn device_code(bytes: &[u8]) -> Result<DeviceCode, Problem> {
    Ok(DeviceCode::from_bytes(bytes.try_into().map_err(|_| refuse())?))
}

fn identity(account: &Value<'_>, serial: &Value<'_>) -> Option<CliId> {
    Some(CliId {
        account: Id::from_cbor(account).ok()?,
        serial: Serial(Stamp::from_cbor(serial)?),
    })
}

/// The fields that name the CLI `id` and its key `public`.
fn bound<'a>(id: &'a CliId, public: &'a [u8]) -> Vec<Value<'a>> {
    vec![id.account.to_cbor(), id.serial.0.to_cbor(), Value::Bytes(public)]
}

fn decode(bytes: &[u8]) -> Result<Value<'_>, Problem> {
    cbor::decode(bytes, Limits::default()).map_err(invalid)
}

/// The items of the CBOR array `bytes`.
fn array(bytes: &[u8]) -> Result<Vec<Value<'_>>, Problem> {
    match decode(bytes)? {
        Value::Array(items) => Ok(items),
        _ => Err(refuse()),
    }
}

/// The content of the CBOR byte string `bytes`.
fn content(bytes: &[u8]) -> Result<Vec<u8>, Problem> {
    match decode(bytes)? {
        Value::Bytes(content) => Ok(content.to_vec()),
        _ => Err(refuse()),
    }
}

/// The listener of a program on the computer of the person, on a free port of `127.0.0.1`. After an approval, or a
/// consent of the bearer bridge, the browser brings a one-use code to it.
#[derive(Debug)]
pub struct Listener {
    listener: TcpListener,
    address: String,
}

impl Listener {
    /// Starts to listen.
    ///
    /// # Errors
    ///
    /// The error of the socket.
    pub fn bind() -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = format!("http://127.0.0.1:{}{PATH}", listener.local_addr()?.port());
        Ok(Self { listener, address })
    }

    /// The address of the listener: the `loopback` of an enrollment, or the redirect URI of an OAuth client.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The query that the browser brings within `timeout`, such as `code=…`. The listener answers the first request, and
    /// then closes. A connection with no request within 10 seconds does not count. The call blocks its thread.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::TimedOut`] with no request in time, another error for a request that is not the redirect of an
    /// approval, and the errors of the socket.
    pub fn receive(self, timeout: Duration) -> io::Result<String> {
        let deadline = Instant::now() + timeout;
        for _ in 0..CONNECTIONS_MAX {
            let mut stream = loop {
                match self.listener.accept() {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                        thread::sleep(ACCEPT_INTERVAL);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "no approval came in time"));
                    }
                    accepted => break accepted?.0,
                }
            };
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
            stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
            let mut head = Vec::new();
            // The complete head: a close with unread bytes resets the connection before the browser reads the answer.
            for byte in BufReader::new((&stream).take(HEAD_BYTES_MAX)).bytes() {
                let Ok(byte) = byte else { break };
                head.push(byte);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            if head.is_empty() {
                continue;
            }
            let query = query(&head);
            let (status, text) = match query {
                Some(_) => ("200 OK", "Done. Return to your program."),
                None => (
                    "400 Bad Request",
                    "This address takes only the redirect of an approval.",
                ),
            };
            let len = text.len();
            // The answer only informs the person. The program goes on after a failed write.
            let _written = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\
                 Connection: close\r\nContent-Length: {len}\r\n\r\n{text}"
            );
            return query.ok_or_else(|| io::Error::other("the browser brought no approval"));
        }
        Err(io::Error::other("too many connections brought no request"))
    }
}

/// The query of the request `GET /approved?<query> HTTP/1.1` at the start of `head`.
fn query(head: &[u8]) -> Option<String> {
    let line = head.split(|byte| *byte == b'\r').next()?;
    let target = str::from_utf8(line)
        .ok()?
        .strip_prefix("GET ")?
        .strip_suffix(" HTTP/1.1")?;
    Some(target.strip_prefix(PATH)?.strip_prefix('?')?.into())
}

/// Opens `address`, an `https://` or `http://` address, in the default browser of the computer. It does not wait for the
/// browser. A program with no terminal prints the address instead.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for another address, and the error of the start of the browser.
pub fn open(address: &str) -> io::Result<()> {
    let web = address.starts_with("https://") || address.starts_with("http://");
    web.ok_or(io::ErrorKind::InvalidInput)?;
    let (program, arguments): (&str, &[&str]) = cfg_select! {
        target_os = "macos" => ("open", &[]),
        windows => ("rundll32", &["url.dll,FileProtocolHandler"]),
        _ => ("xdg-open", &[]),
    };
    let mut opener = Command::new(program);
    opener.args(arguments).arg(address);
    let mut child = opener
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // An opener can wait for the browser to close, so a thread reaps it, and the program goes on.
    thread::spawn(move || drop(child.wait()));
    Ok(())
}
