//! The subject entry holds the sealed hint. Each entry shares its family's version and deadline.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::time::Duration;

use rscrypto::{ChaCha20Rng, SecretVec};

use super::{Error, Failure, Session, Sessions, end_family};
use crate::cbor::Value;
use crate::id::AuthorityVersion;
use crate::oidc::{self, Target};
use crate::store::{self, Kind, Store};
use crate::transition::{Key, Proposal};

#[derive(Clone, Debug)]
pub(super) struct Provider {
    registration: [u8; 32],
    subject: [u8; 32],
    sid: Option<[u8; 32]>,
}

impl Provider {
    pub(super) fn new(login: &oidc::SignIn) -> Self {
        let evidence = login.evidence();
        let registration = login.registration;
        Self {
            registration,
            subject: oidc::subject_digest(&registration, &evidence.subject),
            sid: evidence
                .sid
                .as_deref()
                .map(|sid| oidc::session_digest(&registration, sid)),
        }
    }

    pub(super) fn form(&self) -> Value<'_> {
        Value::Array(vec![
            Value::Bytes(&self.registration),
            Value::Bytes(&self.subject),
            self.sid.as_ref().map_or(Value::Null, |sid| Value::Bytes(sid)),
        ])
    }

    pub(super) fn parse(value: &Value<'_>) -> Result<Self, Error> {
        let Value::Array(fields) = value else {
            return Err(Error::Record);
        };
        let [Value::Bytes(client), Value::Bytes(sub), sid] = fields.as_slice() else {
            return Err(Error::Record);
        };
        let digest = |bytes: &[u8]| bytes.try_into().map_err(|_| Error::Record);
        Ok(Self {
            registration: digest(client)?,
            subject: digest(sub)?,
            sid: match sid {
                Value::Null => None,
                Value::Bytes(bytes) => Some(digest(bytes)?),
                _ => return Err(Error::Record),
            },
        })
    }

    fn subject_key(&self, family: &Key) -> Key {
        index(&self.subject, family)
    }

    pub(super) fn keys(&self, family: &Key) -> impl Iterator<Item = Key> {
        core::iter::once(self.subject_key(family)).chain(self.sid.map(|sid| index(&sid, family)))
    }
}

fn index(digest: &[u8; 32], family: &Key) -> Key {
    Kind::ProviderSession
        .key(&[digest.as_slice(), &family.as_bytes()[1..]].concat())
        .expect("a provider index key has 65 bytes")
}

impl Session {
    /// The issuer of `issuers` whose client opened this session.
    pub(crate) fn issuer<'a>(&self, issuers: &'a [oidc::Issuer]) -> Option<&'a oidc::Issuer> {
        let provider = self.provider.as_ref()?;
        issuers
            .iter()
            .find(|issuer| issuer.registration() == provider.registration)
    }
}

impl Sessions {
    pub(super) fn index(
        &self,
        provider: &Provider,
        (family, previous, version, end): (&Key, Option<&AuthorityVersion>, &AuthorityVersion, Duration),
        token: Option<&SecretVec>,
        proposal: &mut Proposal,
        random: &mut ChaCha20Rng,
    ) -> Result<(), Error> {
        let mut data = match (self.seal.as_ref(), token) {
            (Some(seal), Some(token)) => seal
                .seal(&provider.subject_key(family), version, token, random)
                .ok_or(Error::Record)?,
            _ => Box::default(),
        };
        (data.len() <= self.limits.bytes).ok_or(Error::Capacity)?;
        for key in provider.keys(family) {
            proposal.write(key, previous, version.clone(), Some(end), core::mem::take(&mut data))?;
        }
        Ok(())
    }

    pub(crate) async fn hint<S: Store>(
        &self,
        store: &mut S,
        session: &Session,
    ) -> Result<Option<SecretVec>, Failure<S::Error>> {
        let provider = session.provider.as_ref().ok_or(Error::Record)?;
        let key = provider.subject_key(&session.key);
        let record = store.read(&key).await.map_err(Failure::Store)?.ok_or(Error::Ended)?;
        (record.version == session.version).ok_or(Error::Replaced)?;
        if record.data.is_empty() {
            return Ok(None);
        }
        let seal = self.seal.as_ref().ok_or(Error::Record)?;
        Ok(seal.open(&key, &record))
    }

    /// Re-read the first page after each commit. Its entries disappear with their families.
    pub(crate) async fn logout_page<S: Store>(
        &self,
        store: &mut S,
        target: &Target,
        proposal: &mut Proposal,
    ) -> Result<bool, Failure<S::Error>> {
        // One family, two entries and one activity per session. Reserve the floor, progress and replay reads.
        let size = (self.limits.dependencies.saturating_sub(3) / 4).min(store::READ_KEYS_MAX);
        let limit = NonZeroUsize::new(size + 1).expect("one extra entry shows whether a page follows");
        (size != 0).ok_or(Error::Capacity)?;
        let (digest, subject) = match target {
            Target::Session(sid, subject) => (sid, *subject),
            Target::Subject(sub) => (sub, Some(*sub)),
        };
        let prefix = store::prefix(Kind::ProviderSession, digest);
        let mut page = store.range(&prefix, None, limit).await.map_err(Failure::Store)?;
        let more = page.len() > size;
        page.truncate(size);
        let families = page
            .iter()
            .map(|(key, _)| {
                let suffix = key.as_bytes().strip_prefix(prefix.as_bytes()).ok_or(Error::Record)?;
                (suffix.len() == 32).ok_or(Error::Record)?;
                Kind::Session.key(suffix).map_err(Error::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let records = store::read_many(store, &families.iter().collect::<Vec<_>>())
            .await
            .map_err(Failure::Store)?;
        let earliest = proposal.audit().time.earliest()?;
        for (((key, entry), family), record) in page.into_iter().zip(families).zip(records) {
            // Expiry can remove the family and either index in separate steps.
            if entry.end.is_some_and(|end| end < earliest) {
                proposal.end(key, entry.version)?;
                continue;
            }
            let record = record.ok_or(Error::Ended)?;
            (record.version == entry.version && record.end == entry.end).ok_or(Error::Replaced)?;
            let session = self.session(family, &record)?;
            let provider = session.provider.as_ref().ok_or(Error::Record)?;
            (*session.locator() == self.locator(&session.epoch)
                && provider.keys(&session.key).any(|expected| expected == key)
                && subject.is_none_or(|sub| sub == provider.subject))
            .ok_or(Error::Record)?;
            end_family(proposal, &session)?;
        }
        Ok(more)
    }
}
