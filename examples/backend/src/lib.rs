//! A backend of an application in another process than its `Auth`. [`Backend::check`] checks the assertion cookie of
//! each request with no store read and no network call.
//!
//! The backend holds a workload credential of the workload authority of the `Auth` for the assertion audience, and its
//! registered key in custody. With them, it gets the assertion keys from the key route of the HTTP binding
//! (`POST /sessions/keys`), and keeps them until `Keys::refresh_at`. From five minutes before a UTC midnight, the key set
//! also holds the key of the next day. Thus a rotation refuses no assertion before its end, also when the clock of the
//! backend runs ahead of the clock of the `Auth`. `docs/content/sessions.md` gives the steps.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use http::HeaderMap;
use rsauthnz::cbor::{self, Value};
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::ProofDraft;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, Handle};
use rsauthnz::id::{Audience, Id};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::session::assertion::{Checked, KEYS_CHALLENGE, Keys};
use rsauthnz::time::Reading;
use rsauthnz_http::{Problem, Site};
use rscrypto::ChaCha20Rng;

/// The least time from one fetch of the keys to the next. A set that is due again at once, such as from an `Auth`
/// whose clock is behind, waits this long.
pub const RETRY: Duration = Duration::from_secs(1);

/// The cause of a failed start or key request.
pub type Error = Box<dyn core::error::Error + Send + Sync>;

/// A backend: the site of its cookies, its workload credential and key, the fetch of the host, and the key set.
pub struct Backend<F> {
    site: Site,
    audience: Id<Audience>,
    credential: Vec<u8>,
    custody: Arc<dyn Custody + Send + Sync>,
    handle: Handle,
    trusted: TrustedKey,
    fetch: F,
    state: Mutex<State>,
}

/// The key set, the latest time from which the next fetch can start, and the root of the generators of custody with
/// the count of its key requests.
struct State {
    keys: Option<Keys>,
    retry_at: Duration,
    random: ChaCha20Rng,
    requests: u64,
}

impl<F, R> Backend<F>
where
    F: Fn(Vec<u8>) -> R,
    R: Future<Output = Option<Vec<u8>>>,
{
    /// The backend of `site` with the workload credential `credential` for the assertion audience `audience`. The
    /// ML-DSA-65 + ECDSA P-256 key of `handle` in `custody` is the `cnf` key of the credential. `fetch` posts a body to
    /// the key route over TLS with the HTTP client of the host, with `Content-Type: application/cbor`. It gives the
    /// body of a `200 OK` answer, or `None` for each other answer. Log the failure in `fetch`, because the backend sees
    /// only `None`.
    ///
    /// # Errors
    ///
    /// Gives the cause if `handle` is not a key of ML-DSA-65 + ECDSA P-256.
    pub fn new(
        site: Site,
        audience: Id<Audience>,
        credential: Vec<u8>,
        (custody, handle): (Arc<dyn Custody + Send + Sync>, Handle),
        random: ChaCha20Rng,
        fetch: F,
    ) -> Result<Self, Error> {
        let public = handle.public_key();
        let key = Key {
            kid: None,
            alg: None,
            public: PublicKey::MlDsa65EcdsaP256(public.as_slice().try_into()?),
        };
        let trusted = TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key)?;
        let state = State {
            keys: None,
            retry_at: Duration::ZERO,
            random,
            requests: 0,
        };
        Ok(Self {
            site,
            audience,
            credential,
            custody,
            handle,
            trusted,
            fetch,
            state: Mutex::new(state),
        })
    }

    /// The checked assertion of the request with the header fields `headers` at `now`. Call it before any effect of
    /// the request. When the keys are due, it first fetches them, at most once in each [`RETRY`].
    ///
    /// # Errors
    ///
    /// [`Problem::RefreshAssertion`] for no assertion or an ended one: the browser adapter refreshes it and sends the
    /// request once more. [`Problem::Busy`] before the first key set. A refusal for each other assertion.
    pub async fn check(&self, headers: &HeaderMap, now: Reading) -> Result<Checked, Problem> {
        if let Some(mut random) = self.due(now) {
            // The signature of custody and the fetch hold no lock.
            let keys = match self.request(now, &mut random).await {
                Ok(body) => (self.fetch)(body).await.and_then(|body| Keys::from_bytes(&body).ok()),
                Err(_) => None,
            };
            if let Some(keys) = keys {
                self.lock().keys = Some(keys);
            }
        }
        let state = self.lock();
        let keys = state.keys.as_ref().ok_or(Problem::Busy)?;
        self.site.assertion(headers, keys, now)
    }

    /// The generator of a key request at `now` when the keys are due, and no fetch started in the last [`RETRY`].
    fn due(&self, now: Reading) -> Option<ChaCha20Rng> {
        let latest = now.latest().ok()?;
        let mut state = self.lock();
        let refresh = state.keys.as_ref().is_none_or(|keys| latest >= keys.refresh_at());
        if !refresh || latest < state.retry_at {
            return None;
        }
        state.retry_at = latest.saturating_add(RETRY);
        state.requests = state.requests.wrapping_add(1);
        Some(state.random.child(b"request\0", state.requests))
    }

    /// The CBOR body `[credential, proof]` of a key request at `now`. The proof binds the credential, the assertion
    /// audience, and the challenge of the key route, and its `iat` is `now`.
    async fn request(&self, now: Reading, random: &mut ChaCha20Rng) -> Result<Vec<u8>, Error> {
        let draft = ProofDraft::new(&self.trusted, &self.credential, &self.audience, KEYS_CHALLENGE, now)?;
        let signature = self
            .custody
            .sign(&self.handle, self.handle.algorithm(), &draft.to_be_signed(), random)
            .await?;
        let proof = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()))?;
        let body = Value::Array(vec![Value::Bytes(&self.credential), Value::Bytes(&proof)]);
        Ok(cbor::encode(&body, Limits::default())?)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<F> fmt::Debug for Backend<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key set is secret, and the key and the credential are of no use in a log.
        f.debug_struct("Backend")
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}
