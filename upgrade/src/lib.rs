//! The servers of a site and its headless host, for the evidence of an upgrade. Cargo builds this file one time for this
//! release (`upgrade`), and one time for the release before it (`earlier`). Thus a test runs both releases on one store.

#[path = "../../examples/storage-binding/src/lib.rs"]
pub mod files;
#[path = "../../rsauthnz-postgres/src/lib.rs"]
pub mod postgres;

use core::error::Error;
use core::net::SocketAddr;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::path::Path;
use std::sync::Arc;

use http::{Request, Response};
use rsauthnz::approval::{Field, FieldKind, FieldValue, Operation, Type};
use rsauthnz::auth::{self, Auth};
use rsauthnz::authz::{self, Permit, Policy};
use rsauthnz::cbor::Value;
use rsauthnz::cli::{Call, Challenge};
use rsauthnz::credential::{Serial, prove};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody as _, FileCustody, Isolation, KeyId, Recipient};
use rsauthnz::grant::DEADLINE_DEFAULT;
use rsauthnz::id::{AuthorityVersion, Id, Kind};
use rsauthnz::limits::Limits;
use rsauthnz::local::{Authority, Bootstrap, HostGrant, Offer};
use rsauthnz::random::system;
use rsauthnz::store::driver::{Driver, Plan, Status};
use rsauthnz::store::{Capacity, Journal, Profile, Restore, Retention, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{OperationId, Outcome};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_conformance::suite::Subject as _;
use rsauthnz_http::{Problem, Routes};
use rspostgres::tokio::Connector;

use files::Files;
use postgres::{Database, Password, Postgres, Settings};

/// The origin of the site.
pub const ORIGIN: &str = "https://app.example";

/// The answer of a server to one request.
pub type Answer = Pin<Box<dyn Future<Output = Response<Vec<u8>>> + Send>>;

/// A server of the site.
pub type Server = Arc<dyn Fn(Request<Vec<u8>>) -> Answer + Send + Sync>;

/// The cause of a server or a host that does not start.
pub type Failure = Box<dyn Error + Send + Sync>;

const RETENTION: Retention = Retention {
    audit: Duration::from_secs(2 * 86_400),
    outcome: Duration::from_secs(86_400),
};

/// The policy: a person has each action, and so has an agent that they give it to.
struct Each(AuthorityVersion);

impl Policy for Each {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &authz::Request<'_>) -> Option<Permit> {
        Some(request.permit(&self.0))
    }
}

fn id<K: Kind>(text: &str) -> Id<K> {
    text.parse().expect("an identifier")
}

/// The clock of each server and each store: `seconds` since the Unix epoch, with a bound of one second.
fn clock(seconds: &Arc<AtomicU64>) -> impl Fn() -> Reading + Send + Sync + 'static {
    let seconds = Arc::clone(seconds);
    move || {
        let now = Duration::from_secs(seconds.load(Ordering::SeqCst));
        Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
    }
}

/// A new memory store.
#[must_use]
pub fn memory(seconds: &Arc<AtomicU64>) -> Memory {
    Memory::new(Schedule::None).with_clock(Arc::new(clock(seconds)))
}

/// The store in the PostgreSQL database of the superuser with `password`, at `address`.
///
/// # Errors
///
/// The cause of a refused connection.
pub async fn connect(
    address: SocketAddr,
    password: &str,
    ca: &[u8],
    seconds: &Arc<AtomicU64>,
) -> Result<Postgres<Connector>, Failure> {
    let database = || {
        Ok::<_, Failure>(Database {
            host: address.ip().to_string(),
            port: address.port(),
            database: "postgres".into(),
            user: "postgres".into(),
            password: Password::new(password.into())?,
        })
    };
    let settings = Settings {
        store: "site".into(),
        clock_bound: Duration::from_secs(1),
        journal: "the database of the store".into(),
        failure_domain: "the test restores no snapshot".into(),
        retention: RETENTION,
        signatures: Capacity::default(),
    };
    let store = Postgres::connect(database()?, database()?, Some(ca), settings).await?;
    Ok(store.with_clock(clock(seconds)))
}

/// The type of the operation that an agent holds.
fn publication() -> Type {
    let fields = vec![Field::new("doc", "Document", FieldKind::Resource)];
    Type::new(id("test:publish"), 1, "Publish", fields, None).expect("a type")
}

/// The `Auth` of a server on `store`, with the keys of the site in `keys`.
async fn start<S: Store + Journal + Clone>(
    store: S,
    keys: &Path,
    seconds: &Arc<AtomicU64>,
) -> Result<Auth<S>, Failure> {
    let custody = Arc::new(FileCustody::open(keys, Isolation::User)?);
    let auth = Auth::builder(ORIGIN, "Example")
        .authorization(Each(AuthorityVersion::new(auth::authority(), &[1])?))
        .issuer(Arc::clone(&custody))
        .operation(publication())
        .build(store, &*custody, clock(seconds));
    Ok(auth.await?)
}

/// Starts a server on `store`, with the keys of the site in `keys`. `boxed` boxes the future of [`answer`], which is
/// `Send` only for a store that the caller knows.
///
/// # Errors
///
/// The cause of the refusal of the start.
pub async fn serve<S: Store + Journal + Clone + Send + Sync + 'static>(
    store: S,
    keys: &Path,
    seconds: &Arc<AtomicU64>,
    boxed: fn(Routes<S>, Request<Vec<u8>>) -> Answer,
) -> Result<Server, Failure> {
    let routes = Routes::new(start(store, keys, seconds).await?)?;
    Ok(Arc::new(move |request| boxed(routes.clone(), request)))
}

/// The answer of a server to `request`.
pub async fn answer<S: Store + Journal + Clone>(routes: Routes<S>, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
    let answer = application(&routes, request).await;
    answer.unwrap_or_else(|problem| problem.response(routes.site()))
}

/// The answer of the application to a call of a CLI, and to a read, a hold, and a capture of an agent. The body of the
/// last two names the operation. The route set answers each other request.
async fn application<S: Store + Journal + Clone>(
    routes: &Routes<S>,
    request: Request<Vec<u8>>,
) -> Result<Response<Vec<u8>>, Problem> {
    let (read, doc) = (id("test:doc.read"), id("test:doc-1"));
    let permissions = [(&read, &doc)];
    match request.uri().path() {
        "/status" => drop(routes.cli(&request).await?),
        "/doc-1" => drop(routes.agent(&request, &permissions).await?),
        "/publish" => {
            let mut scope = routes.agent_limited(&request, &permissions).await?;
            let operation = Operation::new(&publication(), vec![FieldValue::Text("test:doc-1".into())])?;
            let name = OperationId::new(request.body())?;
            let hold = routes.auth().hold(&mut scope, &name, &operation, DEADLINE_DEFAULT);
            hold.await?;
        }
        "/published" => drop(routes.auth().capture(&OperationId::new(request.body())?).await?),
        _ => return Ok(routes.serve(request).await),
    }
    Ok(Response::default())
}

/// The export of the site of `store` to the recipient `to`: its stream, and the fingerprint of the key that signs it.
///
/// # Errors
///
/// The cause of the refusal of the export.
pub async fn export<S: Store + Journal + Clone>(
    store: S,
    keys: &Path,
    seconds: &Arc<AtomicU64>,
    to: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), Failure> {
    let auth = start(store, keys, seconds).await?;
    let custody = FileCustody::open(keys, Isolation::User)?;
    let mut export = auth.export(&Recipient::from_bytes(to)?, &custody).await?;
    let mut stream = Vec::new();
    while let Some(part) = export.next().await? {
        stream.extend(part);
    }
    Ok((stream, export.fingerprint()))
}

/// The file store of a headless host in `dir`.
#[must_use]
pub fn files(dir: &Path, seconds: &Arc<AtomicU64>) -> Files {
    let restore = Restore::Journal {
        location: dir.join("journal").to_string_lossy().into(),
        failure_domain: "the test restores no snapshot".into(),
    };
    let files = Files::new(dir.join("store"), restore, RETENTION);
    files.set_clock(clock(seconds)());
    files
}

/// One run of a headless host on the files of `dir`: it starts, admits a call of the CLI of the administrator `name`,
/// and stops. With no `credential` of an earlier run, it first binds the CLI. It gives the credential.
///
/// # Errors
///
/// The cause of the refusal of the start, or of the call.
pub async fn host(
    dir: &Path,
    seconds: &Arc<AtomicU64>,
    name: &str,
    credential: Option<Vec<u8>>,
) -> Result<Vec<u8>, Failure> {
    let (now, limits, mut random) = (clock(seconds)(), Limits::default(), system());
    let mut store = files(dir, seconds);
    let mut driver = Driver::new(Profile::new(store.declaration())?, limits, &mut random)?;
    driver.start(now);
    driver.run(&mut store).await?;
    if let Status::Refused(error) = driver.status() {
        return Err(error.into());
    }

    let custody = FileCustody::open(dir.join("keys"), Isolation::User)?;
    let mut operations = system();
    let mut operation = || {
        let mut bytes = [0; 16];
        operations.fill_bytes(&mut bytes);
        OperationId::new(&bytes)
    };
    let suite = Algorithm::MlDsa65EcdsaP256;
    let issuer = custody.key(KeyId::from_bytes([1; 16]), suite, &mut random).await?;
    let id = KeyId::from_bytes(*format!("{name:16}").as_bytes().first_chunk().ok_or("a short name")?);
    let key = custody.key(id, suite, &mut random).await?;
    let grant = HostGrant {
        owner: Id::new("test", "owner")?,
        origin: Id::new("test", "host")?,
    };
    let id = Id::new("test", "authority")?;
    let authority = Authority::open(&mut store, &grant, id, issuer.clone(), limits).await?;
    let administrator = Id::new("test", name)?;
    let artifact = |outcome: Outcome| match outcome {
        Outcome::Accepted(receipt) => receipt
            .artifact()
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "no artifact".into()),
        outcome => Err(Failure::from(format!("{outcome:?}"))),
    };
    let credential = match credential {
        Some(credential) => credential,
        None => {
            let owner = &administrator;
            let issue = authority.issue(&mut store, &grant, owner.clone(), now, &mut random, operation()?);
            let (proposal, plan) = issue.await?;
            let value = artifact(driver.commit(&mut store, proposal, plan, now).await?)?;
            let value = Bootstrap::parse(core::str::from_utf8(&value)?)?;
            let holder = key.public_key().as_slice().try_into()?;
            let serial = Serial(driver.allocate()?);
            let pending = authority.bootstrap(&mut store, &value, &holder, serial, now).await?;
            let message = pending.to_be_signed();
            let signature = custody.sign(&issuer, suite, &message, &mut random).await?;
            let (proposal, plan) = pending.finish(&signature, operation()?)?;
            artifact(driver.commit(&mut store, proposal, plan, now).await?)?
        }
    };
    let offer = authority.challenge(&mut store, &administrator, now, &mut random, operation()?);
    let challenge = match offer.await? {
        Offer::Open(challenge) => challenge,
        Offer::New(proposal, plan) => {
            let challenge = artifact(driver.commit(&mut store, proposal, plan, now).await?)?;
            Challenge::from_bytes(challenge.as_slice().try_into()?)
        }
    };
    let call = Call::new(challenge, operation()?, &Value::Null, limits)?;
    let proof = prove(
        &custody,
        &key,
        &credential,
        &grant.origin,
        call.binding(),
        now,
        &mut random,
    )
    .await?;
    let admission = authority.admit(&mut store, &credential, &proof, &call, now, &mut random);
    let (proposal, admission) = admission.await?;
    let outcome = driver.commit(&mut store, proposal, Plan::default(), now).await?;
    admission.release(&outcome).ok_or("the host admits no call")?;
    Ok(credential)
}
