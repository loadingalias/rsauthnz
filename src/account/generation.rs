//! Durable account revisions. A new key for each revision lets restore complete a second recovery from an older snapshot.

use alloc::{boxed::Box, vec};
use core::num::NonZeroUsize;

use super::erasure;
use crate::cbor::Value;
use crate::crypto;
use crate::id::{AuthorityVersion, Human, Id};
use crate::passkey::{CREDENTIAL_FORM, Error, Failure, RelyingParty, UserHandle};
use crate::recovery::Methods;
use crate::store::driver::{Driver, Plan, Stamp};
use crate::store::journal::Role;
use crate::store::{self, Kind, Record, Store};
use crate::transition::{self, Dependency, Key, Proposal};

/// The newest revision sorts first within the scope.
pub(crate) fn key(scope: &[u8; 32], number: u64) -> Key {
    Kind::AccountState
        .key(&[scope.as_slice(), &(!number).to_be_bytes()].concat())
        .expect("a revision key has 41 bytes")
}

fn number(key: &Key) -> Option<u64> {
    let suffix = key.as_bytes().get(33..)?;
    Some(!u64::from_be_bytes(suffix.try_into().ok()?))
}

async fn latest<S: Store>(store: &mut S, scope: &[u8; 32]) -> Result<Option<(Key, Record)>, S::Error> {
    let prefix = store::prefix(Kind::AccountState, scope);
    Ok(store.range(&prefix, None, NonZeroUsize::MIN).await?.pop())
}

/// A change from one revision to its successor. A permanent marker preserves the first absence across later writes.
#[derive(Debug)]
pub(crate) struct Revision {
    previous: Key,
    version: Option<AuthorityVersion>,
    next: Key,
    number: u64,
}

impl Revision {
    fn after(scope: &[u8; 32], number: u64, version: Option<AuthorityVersion>) -> Option<Self> {
        let next = number.checked_add(1)?;
        Some(Self {
            previous: key(scope, number),
            version,
            next: key(scope, next),
            number: next,
        })
    }

    /// Read the revision before reading the members that it protects.
    pub(crate) async fn read<S: Store>(store: &mut S, scope: &[u8; 32]) -> Result<Option<Self>, S::Error> {
        let revision = match latest(store, scope).await? {
            None => Self::after(scope, 0, None),
            Some((key, record)) => number(&key)
                .filter(|number| *number != 0)
                .and_then(|number| Self::after(scope, number, Some(record.version))),
        };
        Ok(revision)
    }

    pub(crate) fn guard(&self) -> Dependency {
        Dependency::at(self.previous.clone(), self.version.as_ref())
    }

    /// Adds the end of the revision that [`Self::read`] read and the write of its successor with `role` to `proposal`.
    pub(crate) fn write(
        self,
        account: &Id<Human>,
        role: fn(Id<Human>) -> Role,
        version: AuthorityVersion,
        data: Box<[u8]>,
        proposal: &mut Proposal,
        plan: &mut Plan,
    ) -> Result<(), transition::Error> {
        if let Some(ended) = self.version {
            proposal.end(self.previous, ended)?;
        } else {
            proposal.write(self.previous.clone(), None, version.clone(), None, Box::default())?;
            plan.anchors.push((self.previous, Role::AccountState(account.clone())));
        }
        proposal.write(self.next.clone(), None, version, None, data)?;
        plan.anchors.push((self.next, role(account.clone())));
        Ok(())
    }
}

/// The scope names one passkey site and user handle. The method generation changes only on full recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Epoch {
    pub(crate) scope: [u8; 32],
    pub(crate) number: u64,
    version: Option<AuthorityVersion>,
    /// The stamp of the recovery that ended the other sign-in methods, or [`NO_METHODS`] before the first one.
    methods: Stamp,
}

/// The methods of an epoch before its first recovery that ends the other sign-in methods.
const NO_METHODS: Stamp = Stamp { clock: 0, identity: 0 };

impl Epoch {
    pub(crate) fn key(&self) -> Key {
        key(&self.scope, self.number)
    }

    pub(crate) fn dependency(&self) -> Dependency {
        Dependency::at(self.key(), self.version.as_ref())
    }

    /// Whether the sign-in methods of this revision are those of `other`.
    pub(crate) fn shares_methods(&self, other: &Self) -> bool {
        self.methods == other.methods
    }

    pub(crate) fn holds(&self, record: Option<&Record>) -> bool {
        self.version.as_ref() == record.map(|record| &record.version)
    }

    pub(crate) fn form(&self) -> Value<'_> {
        Value::Array(vec![
            Value::Bytes(&self.scope),
            Value::Unsigned(self.number),
            self.version.as_ref().map_or(Value::Null, AuthorityVersion::to_cbor),
            self.methods.to_cbor(),
        ])
    }

    pub(crate) fn parse(value: &Value<'_>) -> Option<Self> {
        let Value::Array(fields) = value else { return None };
        let [Value::Bytes(scope), Value::Unsigned(number), version, methods] = fields.as_slice() else {
            return None;
        };
        let methods = Stamp::from_cbor(methods)?;
        let version = match version {
            Value::Null if *number == 0 && methods == NO_METHODS => None,
            version if *number != 0 => Some(AuthorityVersion::from_cbor(version).ok()?),
            _ => return None,
        };
        Some(Self {
            scope: (*scope).try_into().ok()?,
            number: *number,
            version,
            methods,
        })
    }

    /// The digest of the method generation: the scope until the first recovery that ends the other sign-in methods.
    fn methods_digest(&self) -> [u8; 32] {
        if self.methods == NO_METHODS {
            self.scope
        } else {
            crypto::sha256_parts(&[b"rsauthnz.passkey.methods.1", &self.scope, &self.methods.to_bytes()])
        }
    }

    pub(crate) fn passkey_prefix(&self) -> Key {
        store::prefix(Kind::Credential, &self.methods_digest())
    }

    pub(crate) fn credential(&self, id: &[u8]) -> Key {
        Key::new(&[self.passkey_prefix().as_bytes(), &crypto::sha256(id)].concat())
            .expect("a credential key has 65 bytes")
    }

    /// The prefix of the provider links of the method generation.
    pub(crate) fn link_prefix(&self) -> Key {
        store::prefix(Kind::AccountLink, &self.methods_digest())
    }

    /// The sealed grants of the same method generation as the provider links.
    pub(crate) fn token_prefix(&self) -> Key {
        store::prefix(Kind::ProviderTokens, &self.methods_digest())
    }

    /// The key of the provider link of the pair with the digest `pair` in the method generation.
    pub(crate) fn link(&self, pair: &[u8; 32]) -> Key {
        Key::new(&[self.link_prefix().as_bytes(), pair].concat()).expect("a link key has 65 bytes")
    }

    pub(crate) async fn enrollments<S: Store>(&self, store: &mut S) -> Result<Revision, Failure<S::Error>> {
        let scope = crypto::sha256_parts(&[b"rsauthnz.passkey.enrollments.1", &self.scope]);
        Ok(Revision::read(store, &scope)
            .await
            .map_err(Failure::Store)?
            .ok_or(Error::Record)?)
    }

    /// Adds the successor of this revision of the account of `owner` to `proposal`: a recovery.
    pub(crate) fn advance(
        &self,
        rp: &RelyingParty,
        owner: (&Id<Human>, &UserHandle),
        policy: Methods,
        proposal: &mut Proposal,
        plan: &mut Plan,
        driver: &mut Driver,
    ) -> Result<Self, Error> {
        let serial = driver.allocate_after(self.version.as_ref())?;
        let version = rp.version(serial);
        let methods = match policy {
            Methods::Keep => self.methods,
            Methods::End => serial,
        };
        let state = (*methods.to_bytes()).into();
        let number = self.succeed(rp, owner, (Role::AccountState, state), &version, proposal, plan)?;
        Ok(Self {
            scope: self.scope,
            number,
            version: Some(version),
            methods,
        })
    }

    /// Adds the last revision of the account of `owner` to `proposal`: an erasure. It has no data and no successor.
    pub(super) fn end(
        &self,
        rp: &RelyingParty,
        owner: (&Id<Human>, &UserHandle),
        proposal: &mut Proposal,
        plan: &mut Plan,
        driver: &mut Driver,
    ) -> Result<(), Error> {
        let version = rp.version(driver.allocate_after(self.version.as_ref())?);
        self.succeed(rp, owner, (Role::Erased, Box::default()), &version, proposal, plan)?;
        Ok(())
    }

    /// Adds the successor `state` of this revision, its role and its data, and the pending deletion of the records that
    /// this revision holds. It gives the number of the successor.
    fn succeed(
        &self,
        rp: &RelyingParty,
        owner: (&Id<Human>, &UserHandle),
        (role, data): State,
        version: &AuthorityVersion,
        proposal: &mut Proposal,
        plan: &mut Plan,
    ) -> Result<u64, Error> {
        let revision = Revision::after(&self.scope, self.number, self.version.clone()).ok_or(Error::Full)?;
        let number = revision.number;
        erasure::pend(rp, owner, self, version.clone(), proposal, plan)?;
        revision.write(owner.0, role, version.clone(), data, proposal, plan)?;
        Ok(number)
    }
}

/// The role of the record of a revision, and its data.
type State = (fn(Id<Human>) -> Role, Box<[u8]>);

/// The newest revision of an account.
pub(crate) enum Current {
    Live(Epoch),
    /// The last revision of an erased account: its key and its version.
    Erased(Key, AuthorityVersion),
}

impl RelyingParty {
    pub(crate) fn scope(&self, handle: &UserHandle) -> [u8; 32] {
        self.digest(CREDENTIAL_FORM, &handle.to_bytes())
    }

    /// The current revision of the account with the user handle `handle`. An erased account refuses with
    /// [`Error::Removed`], so the provider of each of its passkeys forgets the passkey.
    pub(crate) async fn epoch<S: Store>(&self, store: &mut S, handle: &UserHandle) -> Result<Epoch, Failure<S::Error>> {
        match self.current(store, self.scope(handle)).await? {
            Current::Live(epoch) => Ok(epoch),
            Current::Erased(..) => Err(Error::Removed.into()),
        }
    }

    /// The newest revision of the account with the scope `scope`.
    pub(crate) async fn current<S: Store>(&self, store: &mut S, scope: [u8; 32]) -> Result<Current, Failure<S::Error>> {
        let Some((key, record)) = latest(store, &scope).await.map_err(Failure::Store)? else {
            return Ok(Current::Live(Epoch {
                scope,
                number: 0,
                version: None,
                methods: NO_METHODS,
            }));
        };
        let number = number(&key).filter(|number| *number != 0).ok_or(Error::Record)?;
        if record.data.is_empty() {
            return Ok(Current::Erased(key, record.version));
        }
        let methods = Stamp::from_bytes(&record.data).ok_or(Error::Record)?;
        Ok(Current::Live(Epoch {
            scope,
            number,
            version: Some(record.version),
            methods,
        }))
    }
}
