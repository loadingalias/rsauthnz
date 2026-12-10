//! The client metadata documents of the bearer bridge of an [`Auth`] ([`Builder::documents`]): at most
//! [`DOCUMENTS_MAX`] checked documents, each from a fetch of the host. A request that finds the document of its client
//! due fetches it, and at most [`DOCUMENT_FETCHES_MAX`] fetches run at one time.
//!
//! [`Builder::documents`]: super::Builder::documents

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::mem::DropGuard;
use core::pin::Pin;
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rscrypto::SipRandomState;

use crate::bridge::{Document, DocumentError};
use crate::limits::Limits;
use crate::time::Reading;

/// The most documents that an [`Auth`](super::Auth) keeps.
pub const DOCUMENTS_MAX: usize = 1024;

/// The most fetches of documents that run at one time. A request that needs one more refuses with
/// [`Error::Overload`](super::Error::Overload).
pub const DOCUMENT_FETCHES_MAX: usize = 8;

/// The shortest time that a document serves after its fetch, also for a smaller `max-age`.
pub const DOCUMENT_LIFE_MIN: Duration = Duration::from_secs(5 * 60);

/// The longest time that a document serves after its fetch, also for a larger `max-age`. When a fetch of a due
/// document fails, the earlier document serves until this time after its own fetch.
pub const DOCUMENT_LIFE_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// The time that a document serves after its fetch when the host gives no `max-age`.
pub const DOCUMENT_LIFE_DEFAULT: Duration = Duration::from_secs(60 * 60);

/// A client metadata document that the host fetched in full: a `200` answer with no redirect, whose framing, content
/// decoding, and integrity checks passed before the end of the fetch deadline.
#[derive(Clone, PartialEq, Eq)]
pub struct DocumentBody {
    /// The body, at most [`DOCUMENT_BYTES_MAX`](crate::bridge::DOCUMENT_BYTES_MAX) bytes.
    pub bytes: Vec<u8>,
    /// The `max-age` of the `Cache-Control` field of the answer (RFC 9111), or `None`.
    pub max_age: Option<Duration>,
}

impl fmt::Debug for DocumentBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentBody")
            .field("bytes", &self.bytes.len())
            .field("max_age", &self.max_age)
            .finish()
    }
}

/// A fetch of the host: the body of the document at the URL, or `None` for a failure.
pub(super) type Fetch = Box<dyn Fn(&str) -> Pin<Box<dyn Future<Output = Option<DocumentBody>> + Send>> + Send + Sync>;

/// Why no document serves a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lookup {
    /// The document has no fetch place now: another fetch of it runs, or [`DOCUMENT_FETCHES_MAX`] fetches run.
    Busy,
    /// The reading of the clock has no bound.
    Clock,
    /// The fetch failed, or the document refused.
    Refused(DocumentError),
}

/// A checked document, the time of its fetch, and the time until which it serves with no new fetch.
struct Entry {
    document: Arc<Document>,
    fetched: Duration,
    fresh: Duration,
}

/// The documents and the URLs whose fetch runs.
struct State {
    entries: HashMap<Box<str>, Entry, SipRandomState>,
    fetching: HashSet<Box<str>, SipRandomState>,
}

/// The documents of an [`Auth`](super::Auth), and the fetch of the host.
pub(super) struct Documents {
    state: Mutex<State>,
    fetch: Fetch,
    limits: Limits,
}

impl fmt::Debug for Documents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Documents")
            .field("entries", &self.lock().entries.len())
            .finish_non_exhaustive()
    }
}

impl Documents {
    /// The documents from `fetch`, in tables whose hasher has the secret key `hasher`. `limits` bound the signature
    /// checks of each client assertion.
    pub(super) fn new(fetch: Fetch, hasher: SipRandomState, limits: Limits) -> Self {
        Self {
            state: Mutex::new(State {
                entries: HashMap::with_capacity_and_hasher(0, hasher.clone()),
                fetching: HashSet::with_capacity_and_hasher(0, hasher),
            }),
            fetch,
            limits,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The document of the client identifier `url`, at the readings of `clock`. A fresh document serves with no fetch.
    /// Else the request fetches, unless a fetch of `url` runs or [`DOCUMENT_FETCHES_MAX`] fetches run: then a document
    /// that is due but younger than [`DOCUMENT_LIFE_MAX`] serves, or the request refuses with [`Lookup::Busy`]. A
    /// failed fetch keeps such a document and serves it. A document that refuses removes the earlier one, and no
    /// refusal stays. The lock is never held across the fetch, and a dropped request releases its fetch place.
    pub(super) async fn get(&self, url: &str, clock: impl Fn() -> Reading) -> Result<Arc<Document>, Lookup> {
        let latest = clock().latest().map_err(|_| Lookup::Clock)?;
        let earlier = {
            let mut state = self.lock();
            let earlier = match state.entries.get(url) {
                Some(entry) if latest < entry.fresh => return Ok(Arc::clone(&entry.document)),
                Some(entry) if latest < entry.fetched.saturating_add(DOCUMENT_LIFE_MAX) => {
                    Some(Arc::clone(&entry.document))
                }
                Some(_) => {
                    state.entries.remove(url);
                    None
                }
                None => None,
            };
            if state.fetching.contains(url) || state.fetching.len() >= DOCUMENT_FETCHES_MAX {
                return earlier.ok_or(Lookup::Busy);
            }
            state.fetching.insert(url.into());
            earlier
        };
        let place = DropGuard::new(url, |url| {
            self.lock().fetching.remove(url);
        });
        let body = (self.fetch)(url).await;
        let fetched = clock().latest().map_err(|_| Lookup::Clock)?;
        let Some(body) = body else {
            return earlier.ok_or(Lookup::Refused(DocumentError::Fetch));
        };
        let parsed = Document::parse(url, &body.bytes, self.limits);
        let mut state = self.lock();
        state.fetching.remove(DropGuard::dismiss(place));
        let document = match parsed {
            Ok(document) => Arc::new(document),
            Err(error) => {
                state.entries.remove(url);
                return Err(Lookup::Refused(error));
            }
        };
        let life = body
            .max_age
            .unwrap_or(DOCUMENT_LIFE_DEFAULT)
            .clamp(DOCUMENT_LIFE_MIN, DOCUMENT_LIFE_MAX);
        if !state.entries.contains_key(url) && state.entries.len() >= DOCUMENTS_MAX {
            evict(&mut state.entries, fetched);
        }
        let entry = Entry {
            document: Arc::clone(&document),
            fetched,
            fresh: fetched.saturating_add(life),
        };
        state.entries.insert(url.into(), entry);
        Ok(document)
    }
}

/// Removes one document from the full table `entries` at the latest time `latest`: one that serves no more, else the
/// one that is due first.
fn evict(entries: &mut HashMap<Box<str>, Entry, SipRandomState>, latest: Duration) {
    let dead = entries
        .iter()
        .find(|(_, entry)| entry.fetched.saturating_add(DOCUMENT_LIFE_MAX) <= latest);
    let victim = dead.or_else(|| entries.iter().min_by_key(|(_, entry)| entry.fresh));
    if let Some(url) = victim.map(|(url, _)| url.clone()) {
        entries.remove(&url);
    }
}
