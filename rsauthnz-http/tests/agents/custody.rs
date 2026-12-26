//! A custody that does I/O, as a key service does (A723): a signature that waits holds no commit driver of the site, a
//! request that stops during the wait commits nothing, and a custody that cannot serve now answers `503`.

use core::future::poll_fn;

use rsauthnz::custody::{Error, Handle, Operation, Report};
use rscrypto::SecretBytes;

use super::approvals::poll;
use super::*;

/// What the key service of a test does with a signature.
#[derive(Clone, Copy)]
pub(super) enum Service {
    Serves,
    Waits,
    Down,
}

/// A custody that does I/O: its signature waits while the service waits, and refuses while the service is down. Each
/// other operation is the one of the file custody of the site.
pub(super) struct Remote {
    pub(super) files: FileCustody,
    pub(super) service: Arc<Mutex<Service>>,
}

impl Custody for Remote {
    fn report(&self) -> Report {
        self.files.report()
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.files.enroll(id, algorithm, random)
    }

    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.files.rotate(from, id, random)
    }

    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        Box::pin(async move {
            let served = poll_fn(|_| {
                let service = *self.service.lock().expect("the service");
                match service {
                    Service::Serves => Poll::Ready(Ok(())),
                    Service::Waits => Poll::Pending,
                    Service::Down => Poll::Ready(Err(Error::Unavailable)),
                }
            });
            served.await?;
            self.files.sign(handle, algorithm, message, random).await
        })
    }

    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        self.files.delete(id)
    }

    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        self.files.secret(id, random)
    }

    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        self.files.key(id, algorithm, random)
    }
}

/// The site `name` with a pool of one driver, whose issuer key is in a custody of the key service `service`.
fn site(name: &'static str, service: &Arc<Mutex<Service>>) -> Site {
    Site::with(name, |build| {
        build.issuer(Remote {
            files: FileCustody::open(directory(name), Isolation::User).expect("a custody"),
            service: Arc::clone(service),
        })
    })
}

/// A `POST` of `body` with the media type `media` to `path`, from a client that is no browser.
fn machine(path: &str, media: &str, body: &str) -> Request<Vec<u8>> {
    let request = Request::post(path).header("content-type", media);
    request.body(body.as_bytes().to_vec()).expect("a request")
}

/// The agent of `key` with a grant for the read of `test:doc-1`, and the browser of its owner `alice`.
fn granted(site: &Site, key: &AgentKey) -> (Browser, String) {
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let permissions = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let (agent, _) = site.granted(&mut browser, key, permissions);
    (browser, agent)
}

/// Contract: while the custody of the issuer key waits for the signature of an agent credential, the site commits other
/// work: its pool has one driver, and the issuance holds none during the wait. The issuance completes after the
/// signature, and its credential serves.
///
/// Wrong implementation caught: an issuance that keeps its driver during the signature makes the second commit wait,
/// and the sign-up of `bob` does not complete.
#[test]
fn a_signature_of_custody_that_waits_holds_no_commit_driver_of_the_site() {
    let service = Arc::new(Mutex::new(Service::Serves));
    let site = site("custody-waits", &service);
    let key = AgentKey::new(9);
    let (_browser, agent) = granted(&site, &key);

    *service.lock().expect("the service") = Service::Waits;
    let body = site.credential_body(&key, &agent, 6);
    let mut issuance = Box::pin(
        site.routes
            .serve(machine("/agents/credential", "application/json", &body)),
    );
    assert!(poll(&mut issuance).is_none(), "the issuance waits for the signature");
    // Each request of the sign-up and of the sign-in of `bob` commits through the one driver of the pool.
    site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    assert!(poll(&mut issuance).is_none(), "the issuance still waits");

    *service.lock().expect("the service") = Service::Serves;
    let response = poll(&mut issuance).expect("the issuance after the signature");
    assert_eq!(response.status(), StatusCode::OK);
    let released = String::from_utf8(response.into_body()).expect("text");
    let credential = decoded(member(&released, "credential"));
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    let request = Request::get("https://app.example/docs/doc-1")
        .body(Vec::new())
        .expect("a request");
    assert_eq!(site.agent(&site.signed(&key, &credential, request, 1)), Ok(()));
}

/// Contract: a credential request that stops while the custody waits for its signature commits nothing. The same
/// request serves again: its nonce is not used.
#[test]
fn a_request_that_stops_during_a_signature_of_custody_commits_nothing() {
    let service = Arc::new(Mutex::new(Service::Serves));
    let site = site("custody-stops", &service);
    let key = AgentKey::new(9);
    let (_browser, agent) = granted(&site, &key);

    *service.lock().expect("the service") = Service::Waits;
    let body = site.credential_body(&key, &agent, 6);
    let mut issuance = Box::pin(
        site.routes
            .serve(machine("/agents/credential", "application/json", &body)),
    );
    assert!(poll(&mut issuance).is_none(), "the issuance waits for the signature");
    drop(issuance);

    *service.lock().expect("the service") = Service::Serves;
    let again = ready(
        site.routes
            .serve(machine("/agents/credential", "application/json", &body)),
    );
    assert_eq!(again.status(), StatusCode::OK, "the same request serves");
}

/// Contract: a custody that cannot serve now answers `503` with `Retry-After` at the token endpoint, and the request
/// commits nothing: the same request gets its token when the custody serves again, so its code is not used.
#[test]
fn a_custody_that_cannot_serve_now_answers_503_and_the_token_request_commits_nothing() {
    let service = Arc::new(Mutex::new(Service::Serves));
    let site = site("custody-down", &service);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let form = site.token_form(&mut browser, MCP);
    let token = || {
        ready(
            site.routes
                .serve(machine("/oauth/token", "application/x-www-form-urlencoded", &form)),
        )
    };

    *service.lock().expect("the service") = Service::Down;
    let refused = token();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.headers()["retry-after"], "1");

    *service.lock().expect("the service") = Service::Serves;
    let issued = token();
    let body = String::from_utf8(issued.into_body()).expect("text");
    assert!(body.contains(r#""access_token":"#), "{body}");
}

/// Contract: two sites on one custody have their own site secret and their own issuer key, because each custody ID
/// comes from the relying-party ID of its site (A724). A second server of one site opens the keys of that site.
///
/// Wrong implementation caught: an `Auth` with one fixed ID gives both sites one issuer key and one secret, and the
/// custody then holds two items, not four.
#[test]
fn two_sites_on_one_custody_have_their_own_secret_and_issuer_key() {
    // The guard removes the keys of the test also when it fails.
    let dir = core::mem::DropGuard::new(directory("custody-two-sites"), |dir| {
        let _removed = std::fs::remove_dir_all(dir);
    });
    std::fs::create_dir(&*dir).expect("a directory");
    let custody = Arc::new(FileCustody::open(&*dir, Isolation::User).expect("a custody"));
    let seconds = Arc::new(AtomicU64::new(START));
    let store = || Memory::new(Schedule::None).with_clock(Arc::new(clock(&seconds)));
    let site = |origin: &str, store: Memory, seed: u8| {
        let builder = Auth::builder(origin, "Example")
            .random(ChaCha20Rng::from_seed([seed; 32]))
            .issuer(Arc::clone(&custody));
        ready(builder.build(store, &*custody, clock(&seconds))).expect("an auth")
    };
    let first_store = store();
    let first = site("https://app.example", first_store.clone(), 1);
    let other = site("https://other.example", store(), 2);
    let signs = |auth: &Auth<Memory>| {
        ready(auth.issuer_keys()).expect("the issuer keys")[0]
            .public_key()
            .to_vec()
    };
    // `assert!`, because a failure of `assert_ne!` prints both keys of 2,017 bytes.
    assert!(signs(&first) != signs(&other), "each site has its own issuer key");
    let items = || std::fs::read_dir(&*dir).expect("the directory").count();
    assert_eq!(items(), 4, "one secret and one issuer key for each site");

    // The public IDs are the IDs of the builds: each open finds its item and makes none.
    let mut random = ChaCha20Rng::from_seed([9; 32]);
    let mut secret = |rp_id| {
        let secret = ready(custody.secret(auth::site_secret(rp_id), &mut random)).expect("the site secret");
        *secret.as_bytes()
    };
    assert!(secret(RP_ID) != secret("other.example"), "each site has its own secret");
    let mut handle = |rp_id| {
        let key = custody.key(auth::issuer_key(rp_id), Algorithm::MlDsa65EcdsaP256, &mut random);
        ready(key).expect("the issuer key")
    };
    let (ours, theirs) = (handle(RP_ID), handle("other.example"));
    assert!(
        ours.public_key() == signs(&first),
        "the first issuer key of the site has its public ID"
    );
    assert_eq!(items(), 4);
    // A signature of the issuer key of one site does not verify with the issuer key of the other site.
    let signature = custody.sign(&ours, Algorithm::MlDsa65EcdsaP256, b"a credential", &mut random);
    let signature = ready(signature).expect("a signature");
    let verifies = |key: &Handle| {
        key.verify(
            b"a credential",
            &signature,
            &mut SignatureBudget::new(&Limits::default()),
        )
    };
    assert_eq!((verifies(&ours), verifies(&theirs)), (Ok(true), Ok(false)));

    let peer = site("https://app.example", first_store, 3);
    assert!(
        signs(&peer) == signs(&first),
        "a second server of the site opens its issuer key"
    );
    assert_eq!(items(), 4);
}
