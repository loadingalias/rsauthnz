//! The issuer key of an [`Auth`]: the issuer record of the site, its rotation, and the verifiers that hold each key of
//! the record.
//!
//! - **Record.** The issuer record ([`Kind::Site`]) names each key of the issuer: its custody ID, its public key, the
//!   time from which it signs, and the end of the trust of its artifacts. It holds at most [`retire::KEYS_MAX`] keys.
//!   It is an anchor of the authority, as the retired set is, so a restore never brings back a replaced key.
//! - **Issue.** Each issuance reads the record and signs with the last key whose start is at or before the estimate of
//!   the time. The protected `kid` of each artifact names its key.
//! - **Check.** A check reads no record. A server that meets an unknown `kid` reads the record again, at most once in
//!   each [`RELOAD_INTERVAL`], and checks once more.
//! - **Trust.** A replaced key verifies an agent credential or a token only until the last one that it signed ends. It
//!   verifies a CLI credential longer, because the CLI binding holds its exact bytes. Thus a replaced key that leaks later
//!   signs nothing that verifies.
//! - **Rotation.** A routine rotation makes a new key sign after a lead, and an emergency rotation makes it sign at
//!   once and adds each earlier key to the retired set ([`Rotation`]). One audited commit writes both records.
//! - **Events.** The key signs the security events of a receiver of the composite ([`crate::event`]). For a receiver of
//!   another algorithm, the custody makes one more key, whose custody ID comes from the ID of the issuer key and the
//!   algorithm. Thus each event key starts, rotates, and ends with its issuer key, and no record names it.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::{OnceLock, PoisonError, RwLock};

use rscrypto::ChaCha20Rng;

use super::{Auth, Error, invite_resource, nanos};
use crate::account::{FRESH_MAX, Fresh};
use crate::authz;
use crate::cbor::{self, Value};
use crate::credential;
use crate::crypto::Algorithm;
use crate::custody::{Custody, Handle, KeyId};
use crate::event::Type;
use crate::grant::LIFETIME_MAX;
use crate::id::{Action, Authority, AuthorityVersion, Id};
use crate::jose;
use crate::limits::Limits;
use crate::local::CLI_LIFETIME;
use crate::retire::{self, Retired};
use crate::session::Access;
use crate::store::driver::{Driver, Plan};
use crate::store::journal::Role;
use crate::store::{Journal, Kind, Record, Store};
use crate::time::Reading;
use crate::transition::{Audit, Key, OperationId, Proposal};

/// The name of the record form of the issuer keys of a site, and the domain of the key of its record.
const FORM: &str = "rsauthnz.site.issuer.2";

/// The default lead of a routine rotation ([`Rotation::Routine`]): one day. Each verifier outside the site that
/// refreshes its trust within the lead knows the new key before its first artifact.
pub const LEAD_DEFAULT: Duration = Duration::from_secs(24 * 60 * 60);

/// The shortest time between two reads of the issuer record for an unknown `kid` at one server.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(1);

/// The action of a rotation of the issuer key: `rsauthnz:issuer.rotate`. An application permits it to its operators
/// on [`invite_resource`], the site, in its authorization policy.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn action() -> Id<Action> {
    Id::new("rsauthnz", "issuer.rotate").expect("a valid identifier")
}

/// A rotation of the issuer key of a site ([`Auth::rotate_issuer`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rotation {
    /// The new key signs from `lead` after the commit, such as [`LEAD_DEFAULT`]. The replaced key verifies each artifact
    /// that it signed until that artifact ends.
    Routine {
        /// The time before the new key signs.
        lead: Duration,
    },
    /// The new key signs at once, and the retired set names each earlier key of the record with the time of compromise
    /// `compromise`, as the time since the Unix epoch in whole seconds: one custody holds the keys, so a thief of one can
    /// have each one. Each artifact of them then refuses at its next check, except a CLI credential from before
    /// `compromise`, because the CLI binding holds its exact bytes. An agent gets a new credential, and a client of the
    /// bridge a new token, with no person.
    Emergency {
        /// The time of compromise, at or before now.
        compromise: Duration,
    },
}

/// One issuer key of a site ([`Auth::issuer_keys`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    id: KeyId,
    public: Box<[u8]>,
    /// The time from which it signs, in whole seconds.
    from: Duration,
    /// The time from which no artifact of the key is valid, in whole seconds, or `None` while it signs or can sign.
    until: Option<Duration>,
    /// The key was in a custody that is lost, that stayed behind in a move, or that a thief can have: it verifies only a
    /// CLI credential, whose exact bytes the CLI binding holds.
    pinned: bool,
}

impl Entry {
    /// The public key, to give to a verifier outside the site, such as a `Format::Jwt` resource server or a host that
    /// checks agent grants offline.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// The time from which the key signs, as the time since the Unix epoch.
    #[must_use]
    pub const fn from(&self) -> Duration {
        self.from
    }

    /// The time from which no agent credential and no token of the key is valid, as the time since the Unix epoch, or
    /// `None` for the newest key. Give it to [`credential::Profile::with_key`].
    #[must_use]
    pub const fn until(&self) -> Option<Duration> {
        self.until
    }

    /// The handle of the key in custody.
    fn handle(&self) -> Option<Handle> {
        Handle::new(self.id, Algorithm::default(), &self.public).ok()
    }

    /// The COSE Key Thumbprint of the key.
    fn kid(&self) -> Option<[u8; 32]> {
        Some(*self.handle()?.trusted()?.kid())
    }
}

/// The issuer record of a site: its keys in the order of their start, and its version, or `None` before its first
/// write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Keys {
    entries: Vec<Entry>,
    version: Option<AuthorityVersion>,
}

impl Keys {
    /// The key of the record of the site of the site form `form`.
    pub(super) fn key(form: &[u8]) -> Key {
        Kind::Site.hash_key(&crate::crypto::sha256_parts(&[FORM.as_bytes(), form]))
    }

    /// The record that names `handle` as the only key, which signs from the start of time.
    pub(super) fn first(handle: &Handle) -> Self {
        let entry = Entry {
            id: handle.id(),
            public: handle.public_key().into_boxed_slice(),
            from: Duration::ZERO,
            until: None,
            pinned: false,
        };
        Self {
            entries: vec![entry],
            version: None,
        }
    }

    /// The keys of the record `record`, `["rsauthnz.site.issuer.2", [[id, public, from, until, pinned], ...]]` with
    /// each time in whole seconds, `until` null while the key signs or can sign, and `pinned` true for a key that verifies
    /// only CLI credentials, or an empty record for no record. `None` for another form within `limits`.
    pub(super) fn read(record: Option<&Record>, limits: Limits) -> Option<Self> {
        let Some(record) = record else {
            return Some(Self::default());
        };
        let form = cbor::decode(&record.data, limits).ok()?;
        let Value::Array(items) = &form else { return None };
        let [Value::Text(FORM), Value::Array(listed)] = items.as_slice() else {
            return None;
        };
        (1..=retire::KEYS_MAX).contains(&listed.len()).then_some(())?;
        let entries = listed.iter().map(|item| {
            let Value::Array(fields) = item else { return None };
            let [
                Value::Bytes(id),
                Value::Bytes(public),
                Value::Unsigned(from),
                until,
                Value::Bool(pinned),
            ] = fields.as_slice()
            else {
                return None;
            };
            let entry = Entry {
                id: KeyId::from_bytes((*id).try_into().ok()?),
                public: Box::from(*public),
                from: Duration::from_secs(*from),
                until: match until {
                    Value::Null => None,
                    Value::Unsigned(until) => Some(Duration::from_secs(*until)),
                    _ => return None,
                },
                pinned: *pinned,
            };
            entry.handle().map(|_| entry)
        });
        let entries: Vec<Entry> = entries.collect::<Option<_>>()?;
        entries.is_sorted_by_key(|entry| entry.from).then_some(())?;
        Some(Self {
            entries,
            version: Some(record.version.clone()),
        })
    }

    /// The record form of the keys.
    fn form(&self) -> Box<[u8]> {
        let ids: Vec<[u8; 16]> = self.entries.iter().map(|entry| entry.id.to_bytes()).collect();
        let listed = self.entries.iter().zip(&ids).map(|(entry, id)| {
            Value::Array(vec![
                Value::Bytes(id),
                Value::Bytes(&entry.public),
                Value::Unsigned(entry.from.as_secs()),
                entry
                    .until
                    .map_or(Value::Null, |until| Value::Unsigned(until.as_secs())),
                Value::Bool(entry.pinned),
            ])
        });
        cbor::form([Value::Text(FORM), Value::Array(listed.collect())])
    }

    /// The key that signs at `now`: the last key whose start is at or before the estimate of `now`. A CLI credential
    /// ends one CLI lifetime after the estimate of its issue, so each artifact of a replaced key ends before the end of
    /// its trust.
    fn signer(&self, now: Reading) -> Option<&Entry> {
        let estimate = now.estimate();
        self.entries.iter().rfind(|entry| entry.from <= estimate)
    }

    /// The handle of the key that signs at `now`, and then of the next key. An empty record has none.
    pub(super) fn signing(&self, now: Reading) -> impl Iterator<Item = Handle> {
        let signer = self.signer(now).map(|entry| entry.id);
        let keys = self.entries.iter().skip_while(move |entry| Some(entry.id) != signer);
        keys.filter_map(Entry::handle)
    }

    /// Each key that verifies an agent credential or a token, with the end of that trust: the longest lifetime of one
    /// after the start of the next key, or `None` for the newest key.
    pub(super) fn unpinned(&self) -> impl Iterator<Item = (&Entry, Option<Duration>)> {
        let ends = self
            .entries
            .iter()
            .skip(1)
            .map(|next| Some(next.from.saturating_add(LIFETIME_MAX)));
        let keys = self.entries.iter().zip(ends.chain([None]));
        keys.filter(|(entry, _)| !entry.pinned)
    }

    /// The key that signs at `now`, the key before it, and the next key, each with its end ([`Self::unpinned`]).
    pub(super) fn near(&self, now: Reading) -> impl Iterator<Item = (&Entry, Option<Duration>)> {
        let started = self
            .unpinned()
            .filter(|(entry, _)| entry.from <= now.estimate())
            .count();
        self.unpinned().skip(started.saturating_sub(2))
    }

    /// The custody ID of the key of the next rotation: the ID of the newest key with its last byte one higher, or `None`
    /// for a record with no key. The record holds fewer than 256 keys, so no two keys of the record share an ID.
    pub(super) fn next_id(&self) -> Option<KeyId> {
        let mut bytes = self.entries.last()?.id.to_bytes();
        bytes[15] = bytes[15].wrapping_add(1);
        Some(KeyId::from_bytes(bytes))
    }

    /// The record after `rotation` to the key `new` at `now`, and the custody ID of each key that signs nothing more and is
    /// not near the new one ([`Self::near`]). A key leaves the record at the end of its trust, and an emergency rotation
    /// also drops a next key that did not sign.
    fn rotate<E>(&self, rotation: Rotation, new: &Handle, now: Reading) -> Result<(Self, Vec<KeyId>), Error<E>> {
        let earliest = now.earliest().map_err(|_| Error::Clock)?;
        let latest = now.latest().map_err(|_| Error::Clock)?;
        let mut entries = self.entries.clone();
        entries.retain(|entry| entry.until.is_none_or(|until| until > earliest));
        let signer = self.signer(now).ok_or(Error::Issuer)?;
        let at = entries.iter().position(|entry| entry == signer).ok_or(Error::Issuer)?;
        // The earliest end of a key of the record frees a place.
        let free = |entries: &[Entry]| {
            let ends = entries.iter().filter_map(|entry| entry.until);
            Error::Rotation(ends.min().unwrap_or(Duration::MAX))
        };
        let lifetime = |time: Duration| Some(Duration::from_secs(time.saturating_add(CLI_LIFETIME).as_secs()));
        let from = match rotation {
            Rotation::Routine { lead } => {
                if let Some(next) = entries.get(at + 1) {
                    return Err(Error::Rotation(next.from));
                }
                // One place stays free for an emergency rotation.
                (entries.len() < retire::KEYS_MAX - 1).ok_or_else(|| free(&entries))?;
                let from = latest.saturating_add(lead);
                let from = Duration::from_secs(from.as_secs().saturating_add(u64::from(from.subsec_nanos() > 0)));
                entries[at].until = lifetime(from);
                from
            }
            Rotation::Emergency { compromise } => {
                (compromise <= latest).ok_or(Error::Retire(retire::Error::Compromise))?;
                entries.truncate(at + 1);
                (entries.len() < retire::KEYS_MAX).ok_or_else(|| free(&entries))?;
                entries[at].until = lifetime(latest);
                // One custody holds the keys, so what happened to one happened to each one.
                entries.iter_mut().for_each(|entry| entry.pinned = true);
                // The new key starts with the key that it replaces, so it signs at once at each server.
                entries[at].from
            }
        };
        entries.push(Entry {
            id: new.id(),
            public: new.public_key().into_boxed_slice(),
            from,
            until: None,
            pinned: false,
        });
        let keys = Self {
            entries,
            version: self.version.clone(),
        };
        let near: Vec<KeyId> = keys.near(now).map(|(entry, _)| entry.id).collect();
        let earlier = self.entries.iter().map(|entry| entry.id);
        let gone = earlier.filter(|id| !near.contains(id)).collect();
        Ok((keys, gone))
    }

    /// The record after the loss of the key that signs, or after a move that left it in the custody of the source: that of
    /// an emergency rotation to `new` at `now`. The earlier keys join no retired set, because each server starts again with
    /// this record. The site cannot wait for a free place in a full record, so the key that ends first leaves.
    pub(super) fn moved<E>(mut self, new: &Handle, now: Reading) -> Result<Self, Error<E>> {
        let compromise = now.latest().map_err(|_| Error::Clock)?;
        if self.entries.len() == retire::KEYS_MAX {
            self.entries.remove(0);
        }
        Ok(self.rotate(Rotation::Emergency { compromise }, new, now)?.0)
    }

    /// Adds to `proposal` the write of this record at `key` after its read at the version of the record, and names it as
    /// an anchor of `authority` in `plan`.
    pub(super) fn write<E>(
        &self,
        key: Key,
        authority: &Id<Authority>,
        proposal: &mut Proposal,
        plan: &mut Plan,
        driver: &mut Driver,
    ) -> Result<(), Error<E>> {
        let previous = self.version.as_ref();
        let version = driver.allocate_after(previous)?.version(authority.clone());
        proposal.write(key.clone(), previous, version, None, self.form())?;
        plan.replaced.extend(previous.map(|_| key.clone()));
        plan.anchors.push((key, Role::Authority(authority.clone())));
        Ok(())
    }
}

/// The retired set `retired` after `rotation` of the record `before` to `after`: with no key that is not in the record, and
/// after an emergency rotation with each key of `before`. A next key that left the record is one of them, because a server
/// that did not load the new record still trusts it.
fn retired_after(mut retired: Retired, rotation: Rotation, before: &Keys, after: &Keys) -> Retired {
    let kids = |keys: &Keys| keys.entries.iter().filter_map(Entry::kid).collect::<Vec<_>>();
    let kept = kids(after);
    retired.keys.retain(|(kid, _)| kept.contains(kid));
    if let Rotation::Emergency { compromise } = rotation {
        let compromise = Duration::from_secs(compromise.as_secs());
        for kid in kids(before) {
            match retired.keys.binary_search_by(|(held, _)| held.cmp(&kid)) {
                Ok(at) => retired.keys[at].1 = compromise.min(retired.keys[at].1),
                Err(at) => retired.keys.insert(at, (kid, compromise)),
            }
        }
    }
    retired
}

/// The algorithms of a JWT key that is not the issuer key.
const JWT_ALGORITHMS: [Algorithm; 3] = [Algorithm::MlDsa65, Algorithm::Es256, Algorithm::Ed25519];

/// The custody ID of the JWT key of `algorithm` that rotates with the issuer key `issuer`: the first 16 bytes of the
/// SHA-256 digest of `rsauthnz.custody.jwt-key.1`, one zero byte, the ID of the issuer key, and the JOSE name.
fn jwt_key(issuer: KeyId, algorithm: Algorithm) -> KeyId {
    let name = jose::alg(algorithm).unwrap_or_default();
    let digest = crate::crypto::sha256_parts(&[b"rsauthnz.custody.jwt-key.1\0", &issuer.to_bytes(), name.as_bytes()]);
    KeyId::from_bytes(*digest.first_chunk().expect("a digest has 32 bytes"))
}

/// A key of the JWTs of a site.
#[derive(Debug)]
struct JwtKey {
    handle: Handle,
    /// Whether it signs, or signed before, or will sign.
    signs: bool,
    /// The end of its trust, or `None` for the newest key.
    until: Option<Duration>,
}

/// The verifiers of the keys of one issuer record: the CLI authority, the profiles of the agent credentials and of the
/// HTTP message signatures of agents, and the profile of the bearer tokens of the site.
#[derive(Debug)]
pub(super) struct Loaded {
    pub(super) keys: Keys,
    /// The keys of the JWTs, from the first use after the load.
    jwt: OnceLock<Vec<JwtKey>>,
    /// The handle of the key that signed at the load.
    pub(super) signer: Handle,
    pub(super) cli: crate::local::Authority,
    /// The verifier of the agent credentials for the audience of the site.
    pub(super) agents: credential::Profile,
    pub(super) signatures: Arc<crate::httpsig::Profile>,
    pub(super) bearer: Option<credential::Profile>,
}

/// The parts that each load of the verifiers reuses: the CLI authority, the agents of the site, and the bridge with the
/// resource that is the site.
pub(super) struct Parts<'a> {
    pub(super) cli: &'a crate::local::Authority,
    pub(super) grants: &'a crate::grant::Grants,
    pub(super) bearer: Option<(&'a crate::bridge::Bridge, &'a crate::bridge::Resource)>,
}

impl Loaded {
    /// The handles of the keys that sign: the issuer key, then the JWT key of each algorithm of
    /// [`Auth::jwt_signing`].
    pub(super) fn signers(&self) -> Vec<&Handle> {
        let jwt = self.jwt.get().into_iter().flatten().filter(|key| key.signs);
        core::iter::once(&self.signer)
            .chain(jwt.map(|key| &key.handle))
            .collect()
    }

    /// The verifiers of `keys`, and the key that signs at `now`.
    pub(super) fn new(keys: Keys, parts: &Parts<'_>, now: Reading) -> Result<Self, credential::Error> {
        let trusted = |entry: &Entry| entry.handle()?.trusted();
        let signer = keys.signing(now).next().ok_or(credential::Error::Profile)?;
        let mut cli = parts.cli.clone().with_issuer(signer.clone())?;
        for entry in keys.entries.iter().filter(|entry| entry.id != signer.id()) {
            let key = trusted(entry).ok_or(credential::Error::Profile)?;
            cli = cli.with_key(key, entry.until.unwrap_or(Duration::MAX))?;
        }
        let unpinned = keys.unpinned().map(|(entry, end)| Some((trusted(entry)?, end)));
        let unpinned: Vec<_> = unpinned.collect::<Option<_>>().ok_or(credential::Error::Profile)?;
        // The newest key alone has no end, so each earlier one ends also at a server that loads no later record.
        let (newest, _) = unpinned.last().ok_or(credential::Error::Profile)?;
        let with = |profile: credential::Profile| {
            let mut ending = unpinned.iter().filter_map(|(key, end)| Some((key.clone(), (*end)?)));
            ending.try_fold(profile, |profile, (key, end)| profile.with_key(key, end))
        };
        let agents = with(parts.grants.profile(newest.clone(), &super::audience())?)?;
        let bearer = (parts.bearer)
            .map(|(bridge, site)| with(bridge.profile(newest.clone(), site)?))
            .transpose()?;
        Ok(Self {
            keys,
            jwt: OnceLock::new(),
            signer,
            cli,
            signatures: Arc::new(crate::httpsig::Profile::new(agents.clone())),
            agents,
            bearer,
        })
    }
}

/// The issuer key of an [`Auth`] ([`Builder::issuer`](super::Builder::issuer)): its custody, the key of its record, and
/// the verifiers of the last load of the record.
pub(super) struct Issuer {
    pub(super) custody: Box<dyn Custody + Send + Sync>,
    pub(super) record: Key,
    loaded: RwLock<Arc<Loaded>>,
    /// The time of the last read of the record for an unknown `kid`, in nanoseconds since the Unix epoch.
    read: AtomicU64,
}

impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Issuer").field(&self.loaded().signer).finish()
    }
}

impl Issuer {
    pub(super) fn new(custody: Box<dyn Custody + Send + Sync>, record: Key, loaded: Loaded) -> Self {
        Self {
            custody,
            record,
            loaded: RwLock::new(Arc::new(loaded)),
            read: AtomicU64::new(0),
        }
    }

    /// The verifiers of the last load.
    pub(super) fn loaded(&self) -> Arc<Loaded> {
        Arc::clone(&self.loaded.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Installs `loaded` as the verifiers of the server, and gives them.
    fn install(&self, loaded: Loaded) -> Arc<Loaded> {
        let loaded = Arc::new(loaded);
        *self.loaded.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&loaded);
        loaded
    }

    /// The signature of `message` by the key of `handle`. The caller holds no driver of the pool: a custody that waits
    /// must delay no other commit of the site.
    pub(super) async fn sign<E>(
        &self,
        handle: &Handle,
        message: &[u8],
        random: &mut ChaCha20Rng,
    ) -> Result<Vec<u8>, Error<E>> {
        let signature = self.custody.sign(handle, handle.algorithm(), message, random);
        signature.await.map_err(Error::Custody)
    }
}

/// Whether `error` refuses an artifact whose `kid` names no key of a profile.
pub(super) const fn unknown(error: &credential::Error) -> bool {
    matches!(error, credential::Error::Cose(crate::cose::Error::KeyId))
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The verifiers of the last load, or [`Error::NoIssuer`].
    pub(super) fn verifiers(&self) -> Result<Arc<Loaded>, Error<<S as Store>::Error>> {
        Ok(self.issuer()?.loaded())
    }

    /// The signature of `message` by the issuer key of `signer`, with the generator of a new request. The caller holds
    /// no driver of the pool: a custody that waits must delay no other commit of the site.
    pub(super) async fn sign(&self, signer: &Handle, message: &[u8]) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let mut random = self.random()?;
        self.issuer()?.sign(signer, message, &mut random).await
    }

    /// The verifiers of `keys` at `now`, from the parts of the last load.
    fn load(&self, issuer: &Issuer, keys: Keys, now: Reading) -> Result<Loaded, Error<<S as Store>::Error>> {
        let last = issuer.loaded();
        let parts = Parts {
            cli: &last.cli,
            grants: &self.inner.grants,
            bearer: self.inner.bridge.as_deref().zip(self.inner.site.as_ref()),
        };
        Loaded::new(keys, &parts, now).map_err(Error::Credential)
    }

    /// The verifiers for an issuance at `now`: one read of the issuer record, and a new load when the record or the key
    /// that signs changed. Sign with [`Loaded::signer`].
    pub(super) async fn signing(&self, now: Reading) -> Result<Arc<Loaded>, Error<<S as Store>::Error>> {
        let issuer = self.issuer()?;
        let record = Store::read(&mut self.store(), &issuer.record)
            .await
            .map_err(Error::Store)?;
        let keys = Keys::read(record.as_ref(), self.inner.limits).ok_or(Error::Issuer)?;
        let last = issuer.loaded();
        if last.keys == keys && keys.signing(now).next().as_ref() == Some(&last.signer) {
            return Ok(last);
        }
        Ok(issuer.install(self.load(issuer, keys, now)?))
    }

    /// The load of [`Self::signing`] with the JWT keys of each algorithm of the site. The first use after a load opens
    /// them in the custody.
    pub(super) async fn jwt_signing(&self, now: Reading) -> Result<Arc<Loaded>, Error<<S as Store>::Error>> {
        let loaded = self.signing(now).await?;
        if loaded.jwt.get().is_some() {
            return Ok(loaded);
        }
        let (custody, mut random) = (&self.issuer()?.custody, self.random()?);
        let mut keys = Vec::new();
        for (entry, until) in loaded.keys.near(now) {
            for algorithm in &self.inner.jwt {
                let handle = if JWT_ALGORITHMS.contains(algorithm) {
                    let key = custody.key(jwt_key(entry.id, *algorithm), *algorithm, &mut random);
                    key.await?
                } else {
                    entry.handle().ok_or(Error::Issuer)?
                };
                keys.push(JwtKey {
                    handle,
                    signs: entry.id == loaded.signer.id(),
                    until,
                });
            }
        }
        // Another request that opened them at this time found the same keys.
        let _same = loaded.jwt.set(keys);
        Ok(loaded)
    }

    /// The JWK set of the keys that sign the JWTs of the site, for its `jwks_uri`: the security events of the
    /// [receivers](super::Builder::events), and the access tokens of the resources of
    /// [`Format::Jwt`](crate::bridge::Format::Jwt). For each algorithm, it has the key that signs, the key before it for
    /// one hour, and the next key of a routine rotation. A site that signs no JWT has an empty set.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup, and after a change of the issuer key the
    /// operations of custody that open these keys.
    ///
    /// # Errors
    ///
    /// [`Error::Custody`] if the custody refuses a key, and [`Error::Store`] if the read fails.
    pub async fn key_set(&self) -> Result<String, Error<<S as Store>::Error>> {
        let now = self.now();
        let loaded = match self.inner.jwt.is_empty() {
            true => None,
            false => Some(self.jwt_signing(now).await?),
        };
        let keys = loaded.iter().filter_map(|loaded| loaded.jwt.get()).flatten();
        let keys = keys.filter(|key| key.until.is_none_or(|until| now.estimate() < until));
        let listed: Vec<_> = keys.map(|key| &key.handle).collect();
        jose::key_set(&listed).map_err(|_| Error::Issuer)
    }

    /// The keys that verify the agent credentials and the tokens of the site, in the order of their start: each public key
    /// with its start and the end of its trust. Give a new key to each verifier outside the site within the lead of a
    /// routine rotation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key, [`Error::Issuer`] for a record with no valid form, and [`Error::Store`]
    /// if the read fails.
    pub async fn issuer_keys(&self) -> Result<Vec<Entry>, Error<<S as Store>::Error>> {
        let record = Store::read(&mut self.store(), &self.issuer()?.record)
            .await
            .map_err(Error::Store)?;
        let keys = Keys::read(record.as_ref(), self.inner.limits).ok_or(Error::Issuer)?;
        let keys = keys.unpinned().map(|(entry, until)| Entry { until, ..entry.clone() });
        Ok(keys.collect())
    }

    /// Reads the issuer record again after a check that met an unknown `kid`, at most once in each [`RELOAD_INTERVAL`]
    /// at this server, and loads its verifiers. Then check the artifact once more. A route that verifies the HTTP
    /// message signature of an agent itself ([`Auth::signatures`]) calls it after [`credential::Error::Cose`] with
    /// [`KeyId`](crate::cose::Error::KeyId).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most one keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key, [`Error::Issuer`] for a record with no valid form, and [`Error::Store`]
    /// if the read fails.
    pub async fn reload_issuer(&self) -> Result<bool, Error<<S as Store>::Error>> {
        let issuer = self.issuer()?;
        let now = self.now();
        let (time, last) = (nanos(now.estimate()), issuer.read.load(Ordering::Acquire));
        let interval = nanos(RELOAD_INTERVAL);
        if time < last.saturating_add(interval)
            || issuer
                .read
                .compare_exchange(last, time, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Ok(false);
        }
        let record = Store::read(&mut self.store(), &issuer.record)
            .await
            .map_err(Error::Store)?;
        let keys = Keys::read(record.as_ref(), self.inner.limits).ok_or(Error::Issuer)?;
        if issuer.loaded().keys == keys {
            return Ok(false);
        }
        issuer.install(self.load(issuer, keys, now)?);
        Ok(true)
    }

    /// The rotation `rotation` of the issuer key by the person of `access`, with a fresh user verification: the
    /// authorization policy must permit the person [`action`] on [`invite_resource`], the site. The custody of the
    /// issuer makes the new key. One commit writes the issuer record and, for an emergency rotation, the retired set.
    /// Then the custody deletes each key that signs nothing more, but not the one before the key that signs now. Each server
    /// of the site loads the new record at its next issuance or at its next unknown `kid`, and each check reads the retired
    /// set.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One policy decision, with one read for each step that reads
    /// records, one key of custody, one read of two keys, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key, [`Error::NoPolicy`] with no authorization policy, [`Error::Account`]
    /// with no fresh user verification, and [`Error::Authorization`] if the policy does not permit the person.
    /// [`Error::Rotation`] for a routine rotation while a next key waits, or when the record holds its bound of keys:
    /// it gives the earliest time of a new attempt. [`Error::Retire`] with [`retire::Error::Compromise`] for a time of
    /// compromise in the future. [`Error::Custody`] if the custody refuses the new key. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn rotate_issuer(&self, access: &Access, rotation: Rotation) -> Result<(), Error<<S as Store>::Error>> {
        let (issuer, policy) = (self.issuer()?, &*self.authorization().await?);
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let (evidence, resource) = (access.session().evidence(), invite_resource());
        let checked = authz::check_stored(&mut self.store(), evidence, &action(), &resource, policy, now).await?;
        let limits = self.inner.limits;
        let retired_key = retire::key(&self.inner.rp.authority);
        let [record, retired] = self
            .store()
            .read_keys([&issuer.record, &retired_key])
            .await
            .map_err(Error::Store)?;
        let keys = Keys::read(record.as_ref(), limits).ok_or(Error::Issuer)?;
        let retired = retire::read(retired.as_ref(), limits)?;
        // The custody makes the key before the request takes a driver: a custody that waits delays no other commit.
        let mut making = self.random()?;
        let next = keys.next_id().ok_or(Error::Issuer)?;
        let new = issuer.custody.key(next, Algorithm::default(), &mut making).await?;
        let (rotated, gone) = keys.rotate(rotation, &new, now)?;
        let mut slot = self.take(None, now).await?;
        let (_, driver, random) = slot.parts();
        let audit = Audit {
            actor: checked.evidence().subject().clone(),
            action: action(),
            time: now,
        };
        let id = new.id().to_bytes();
        let request = Value::Array(vec![Value::Bytes(&id)]);
        let mut proposal = Proposal::start(OperationId::random(random), audit, &request, limits)?;
        checked.gate(&mut proposal)?;
        fresh.gate(&mut proposal)?;
        let mut plan = Plan::default();
        let authority = &self.inner.rp.authority;
        rotated.write(issuer.record.clone(), authority, &mut proposal, &mut plan, driver)?;
        let kind = match rotation {
            Rotation::Routine { .. } => "routine",
            Rotation::Emergency { .. } => "emergency",
        };
        proposal.event(Type::IssuerRotated, &[("authority", authority), ("rotation", &kind)]);
        let after = retired_after(retired.clone(), rotation, &keys, &rotated);
        if after != retired {
            proposal.read(retired.dependency(retired_key.clone()))?;
            after.write(retired_key, authority, &mut proposal, &mut plan, driver)?;
        }
        slot.commit(proposal, plan, now).await?;
        drop(slot);
        for id in gone {
            // The rotation committed, so its result stands. The record decides which key signs, so a key that the
            // custody keeps after a refused delete signs nothing more.
            let jwt = JWT_ALGORITHMS.map(|algorithm| jwt_key(id, algorithm));
            for id in [id].into_iter().chain(jwt) {
                let _kept = issuer.custody.delete(id).await;
            }
        }
        self.signing(now).await.map(|_| ())
    }
}
