//! The directory of accounts: one name record and one account record for each account.
//!
//! A name ([`Name`]) finds an account, such as at a recovery. Its record ([`Kind::Name`]) holds the account, at a key
//! with a tag of the name under [`Keys::names`](crate::passkey::Keys::names). The account record ([`Kind::Account`])
//! holds the user handle, the name, and the display name, at a key of the account ([`Account`]).
//!
//! The commit that makes an account claims its name: the finish of a sign-up and the activation of an invitation. It
//! reads the absence of both records, so two servers never give one name to two accounts. Both records are anchors, so
//! a restore keeps each name that an acknowledged commit left. The account is the owner of the turn of its account
//! record, and the name is the owner of the turn of its name record: one change of an account runs at a time, and one
//! change of a name. A rename consumes the earlier name record and pays for the new one, and its fact ends the earlier
//! name, so no restore revives it.
//!
//! Under the turns of a change and before its journal entry, the commit driver reads each record that the change
//! creates, so a name that another account took first makes the change conflict with no entry. Thus a crash never leaves
//! a claim or a rename in doubt toward a name of another account, and a restore completes each one that a crash left in
//! doubt. The model `models/account-directory` checks these rules.
//!
//! A change of the display name alone writes no journal entry, so a restore can give an earlier display name.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rscrypto::ChaCha20Rng;

use super::{Fresh, Rekeyed, key_hash};
use crate::cbor::{self, Value};
use crate::id::{AuthorityVersion, Human, Id};
use crate::passkey::{self, Error, Failure, RelyingParty, User, UserHandle};
use crate::session::Access;
use crate::store::driver::{Driver, Plan};
use crate::store::journal::{Anchor, Role};
use crate::store::{self, Kind, Record, Store};
use crate::time::Reading;
use crate::transition::{Key, OperationId, Proposal};

/// The most bytes of an account name. An email address has at most 254 bytes (RFC 5321, section 4.5.3.1.3).
pub const ACCOUNT_NAME_BYTES_MAX: usize = 254;

const NAME_FORM: &str = "rsauthnz.account.name.1";
const ACCOUNT_FORM: &str = "rsauthnz.account.1";
const RENAME: &str = "account.rename";
const DISPLAY: &str = "account.display-name";

/// The name of an account: 1 to [`ACCOUNT_NAME_BYTES_MAX`] bytes of ASCII letters, digits, `.`, `-`, `_`, `+`, and
/// `@`. Each uppercase letter becomes lowercase, so `Alice@Example.com` and `alice@example.com` are one name. An ASCII
/// email address is a name. A name in another script goes into the display name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(String);

impl Name {
    /// The name of `text`, with each uppercase letter in lowercase.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Name`] if `text` is empty, is longer than [`ACCOUNT_NAME_BYTES_MAX`], or has another byte.
    pub fn new(text: &str) -> Result<Self, Error> {
        let valid = |byte: u8| byte.is_ascii_alphanumeric() || b".-_+@".contains(&byte);
        (!text.is_empty() && text.len() <= ACCOUNT_NAME_BYTES_MAX && text.bytes().all(valid)).ok_or(Error::Name)?;
        Ok(Self(text.to_ascii_lowercase()))
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An account of the directory, as its account record holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    account: Id<Human>,
    handle: UserHandle,
    name: Name,
    display_name: String,
    version: AuthorityVersion,
}

impl Account {
    /// The account.
    #[must_use]
    pub const fn account(&self) -> &Id<Human> {
        &self.account
    }

    /// The user handle, which each passkey of the account has.
    #[must_use]
    pub const fn handle(&self) -> UserHandle {
        self.handle
    }

    /// The name, which finds the account.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }

    /// The display name, such as a full name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The user of a ceremony of the account.
    #[must_use]
    pub fn user(&self) -> User<'_> {
        User {
            account: &self.account,
            handle: self.handle,
            name: &self.name,
            display_name: &self.display_name,
        }
    }
}

impl RelyingParty {
    /// The key of the name record of `name`: the tag of the CBOR form `["rsauthnz.account.name.1", authority, relying
    /// party ID, name]`.
    fn name_key(&self, name: &Name) -> Key {
        Kind::Name.hash_key(&self.tag(NAME_FORM, name.0.as_bytes()))
    }

    /// The key of the account record of `account`.
    pub(super) fn account_key(&self, account: &Id<Human>) -> Key {
        Kind::Account.hash_key(&self.digest(ACCOUNT_FORM, &cbor::encoded(&account.to_cbor())))
    }

    /// The account whose name is `name`, or `None`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed reads.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if a record has no valid form, and [`Failure::Store`] if a read fails.
    pub async fn find<S: Store>(&self, store: &mut S, name: &Name) -> Result<Option<Account>, Failure<S::Error>> {
        let Some(record) = passkey::read(store, &self.name_key(name)).await? else {
            return Ok(None);
        };
        let account = self.name_form(&record.data)?;
        let listed = self.account(store, &account).await?;
        Ok(listed.filter(|listed| listed.name == *name))
    }

    /// The account record of `account`, or `None` for an account that is not in the directory.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if the record has no valid form, and [`Failure::Store`] if the read fails.
    pub async fn account<S: Store>(
        &self,
        store: &mut S,
        account: &Id<Human>,
    ) -> Result<Option<Account>, Failure<S::Error>> {
        let Some(record) = passkey::read(store, &self.account_key(account)).await? else {
            return Ok(None);
        };
        Ok(Some(self.account_form(account, record)?))
    }

    /// The account record of `account`, and its name record with the key.
    pub(super) async fn listed<S: Store>(
        &self,
        store: &mut S,
        account: &Id<Human>,
    ) -> Result<(Account, (Key, Record)), Failure<S::Error>> {
        let listed = self.account(store, account).await?.ok_or(Error::Account)?;
        let key = self.name_key(&listed.name);
        let name = passkey::read(store, &key).await?.ok_or(Error::Record)?;
        Ok((listed, (key, name)))
    }

    /// Adds the ends of `listed` and of its name record `name` to `proposal`: the account leaves the directory.
    pub(super) fn unlist(
        &self,
        listed: &Account,
        name: (Key, Record),
        proposal: &mut Proposal,
        plan: &mut Plan,
    ) -> Result<(), Error> {
        end_name(name, proposal, plan)?;
        proposal.end(self.account_key(&listed.account), listed.version.clone())?;
        Ok(())
    }

    /// Refuses `name` when another account holds it, and gives the dead version of its key, in one read. A claim
    /// observes the dead version before its stamp ([`Driver::observe`]), so its commit never refuses its version.
    pub(crate) async fn free<S: Store>(
        &self,
        store: &mut S,
        name: &Name,
    ) -> Result<Option<AuthorityVersion>, Failure<S::Error>> {
        let key = self.name_key(name);
        let [held, dead] = store
            .read_keys([&key, &store::ended_key(&key)])
            .await
            .map_err(Failure::Store)?;
        held.is_none().ok_or(Error::Taken)?;
        Ok(dead.map(|record| record.version))
    }

    /// The name records of `page` under the key of the names of this relying party. The account record gives each name. A
    /// record with no account of this relying party stays as it is.
    pub(crate) async fn rekey_names<S: Store>(
        &self,
        store: &mut S,
        page: Vec<(Key, Record)>,
    ) -> Result<Rekeyed, Failure<S::Error>> {
        let accounts = page.iter().map(|(_, record)| self.name_form(&record.data));
        let accounts = accounts.collect::<Result<Vec<_>, _>>()?;
        let keys: Vec<Key> = accounts.iter().map(|account| self.account_key(account)).collect();
        let listed = store::read_all(store, &keys).await.map_err(Failure::Store)?;
        let mut rekeyed = Rekeyed::default();
        for (((key, record), account), listed) in page.into_iter().zip(&accounts).zip(listed) {
            let Some(listed) = listed else { continue };
            let name = self.name_key(&self.account_form(account, listed)?.name);
            if name != key {
                let role = Role::Name(key_hash(&name));
                rekeyed.writes.insert(name, (role, record.data));
                rekeyed.ends.push((key, record.version));
            }
        }
        Ok(rekeyed)
    }

    /// Adds the claim of the name of `user` by its account to `proposal`, at `version`: the absence of the name record
    /// and of the account record, and both writes, as anchors of the name and of the account.
    pub(crate) fn claim(
        &self,
        user: &User<'_>,
        version: &AuthorityVersion,
        proposal: &mut Proposal,
        plan: &mut Plan,
    ) -> Result<(), Error> {
        let (name, account) = (self.name_key(user.name), self.account_key(user.account));
        let role = Role::Name(key_hash(&name));
        for (key, data, role) in [
            (name, Self::name_data(user), role),
            (
                account,
                account_data(user.name, user.display_name, user.handle),
                Role::Account(user.account.clone()),
            ),
        ] {
            proposal.write(key.clone(), None, version.clone(), None, data)?;
            plan.anchors.push((key, role));
        }
        Ok(())
    }

    /// Proposes the name `name` for the account of `fresh`, a fresh user verification, because a name finds the account
    /// at a recovery. The commit consumes the earlier name record, and writes the new name record and the account record.
    /// Thus a restore completes a rename that a crash left in doubt. The commit reads the absence of the new name, so
    /// another account that takes it first makes the commit conflict.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Four keyed reads in three store calls.
    ///
    /// # Errors
    ///
    /// [`Error::Taken`] if an account holds `name`, also the account of `fresh` itself. [`Error::Name`] if
    /// `display_name` is empty, longer than [`NAME_BYTES_MAX`](crate::passkey::NAME_BYTES_MAX), or fails the
    /// [text check](crate::text::check). [`Error::Account`]
    /// if the account of `fresh` has no account record, and [`Error::Record`] if a record has no valid form.
    /// [`Error::Driver`] if the driver does not serve, and [`Error::Transition`] for the proposal. [`Failure::Store`]
    /// if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the verification, the names, time, entropy, and the commit driver have distinct roles"
    )]
    pub async fn rename_account<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        name: &Name,
        display_name: &str,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        passkey::name_valid(display_name)?;
        if let Some(dead) = self.free(store, name).await? {
            driver.observe(&dead);
        }
        let account = fresh.account();
        let (listed, held) = self.listed(store, account).await?;
        let user = User {
            account,
            handle: listed.handle,
            name,
            display_name,
        };
        Ok(self.renamed(fresh, &listed, held, &user, now, random, driver)?)
    }

    /// The proposal of a rename of `listed`, whose name record with its key is `held`, to the names of `user`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the verification, the two records, the names, time, entropy, and the commit driver have distinct roles"
    )]
    fn renamed(
        &self,
        fresh: &Fresh,
        listed: &Account,
        held: (Key, Record),
        user: &User<'_>,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Error> {
        let (key, account_key) = (self.name_key(user.name), self.account_key(user.account));
        let request = Value::Bytes(key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), user.account, RENAME, &request, now)?;
        fresh.gate(&mut proposal)?;
        let mut plan = Plan::default();
        // The new version is above the version of the account record, which a display name can raise.
        let version = self.version(driver.allocate_after(Some(&listed.version))?);
        end_name(held, &mut proposal, &mut plan)?;
        proposal.write(key.clone(), None, version.clone(), None, Self::name_data(user))?;
        proposal.write(
            account_key.clone(),
            Some(&listed.version),
            version,
            None,
            account_data(user.name, user.display_name, user.handle),
        )?;
        plan.replaced.push(account_key.clone());
        let role = Role::Name(key_hash(&key));
        plan.anchors.push((key, role));
        plan.anchors.push((account_key, Role::Account(user.account.clone())));
        Ok((proposal, plan))
    }

    /// Proposes the display name `display_name` for `listed`, the account of `access`. It needs no fresh user
    /// verification, because the display name finds no account. The commit reads the session and the account record
    /// at their versions. It writes no journal entry, so a restore can give an earlier display name.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Name`] if `display_name` is empty, longer than [`NAME_BYTES_MAX`](crate::passkey::NAME_BYTES_MAX), or
    /// fails the [text check](crate::text::check), and [`Error::Credential`] if `listed` is of another account. [`Error::Driver`] if the driver does not serve,
    /// and [`Error::Transition`] for the proposal.
    pub fn set_display_name(
        &self,
        access: &Access,
        listed: &Account,
        display_name: &str,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Error> {
        passkey::name_valid(display_name)?;
        let account = access.session().account();
        (listed.account == *account).ok_or(Error::Credential)?;
        let key = self.account_key(account);
        let tag = self.tag(DISPLAY, display_name.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), account, DISPLAY, &Value::Bytes(&tag), now)?;
        access.gate(&mut proposal)?;
        let version = self.version(driver.allocate_after(Some(&listed.version))?);
        proposal.write(
            key,
            Some(&listed.version),
            version,
            None,
            account_data(&listed.name, display_name, listed.handle),
        )?;
        Ok((proposal, Plan::default()))
    }

    /// The data of a name record: `["rsauthnz.account.name.1", account]`.
    fn name_data(user: &User<'_>) -> Box<[u8]> {
        cbor::form([Value::Text(NAME_FORM), user.account.to_cbor()])
    }

    fn name_form(&self, data: &[u8]) -> Result<Id<Human>, Error> {
        let form = cbor::decode(data, self.limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = &form else {
            return Err(Error::Record);
        };
        let [Value::Text(NAME_FORM), account] = items.as_slice() else {
            return Err(Error::Record);
        };
        Id::from_cbor(account).map_err(|_| Error::Record)
    }

    fn account_form(&self, account: &Id<Human>, record: Record) -> Result<Account, Error> {
        let form = cbor::decode(&record.data, self.limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = &form else {
            return Err(Error::Record);
        };
        let [
            Value::Text(ACCOUNT_FORM),
            Value::Text(name),
            Value::Text(display_name),
            Value::Bytes(handle),
        ] = items.as_slice()
        else {
            return Err(Error::Record);
        };
        let handle = <[u8; 32]>::try_from(*handle).map_err(|_| Error::Record)?;
        Ok(Account {
            account: account.clone(),
            handle: UserHandle::from_bytes(handle),
            name: Name::new(name).map_err(|_| Error::Record)?,
            display_name: (*display_name).into(),
            version: record.version,
        })
    }
}

/// Adds the end of the name record `name` to `proposal`. The change then takes the turn of that name too.
fn end_name((key, name): (Key, Record), proposal: &mut Proposal, plan: &mut Plan) -> Result<(), Error> {
    proposal.end(key.clone(), name.version.clone())?;
    plan.held.push(Anchor {
        role: Role::Name(key_hash(&key)),
        key,
        version: name.version,
        end: name.end,
        data: name.data,
    });
    Ok(())
}

/// The data of an account record: `["rsauthnz.account.1", name, display name, user handle]`.
fn account_data(name: &Name, display_name: &str, handle: UserHandle) -> Box<[u8]> {
    cbor::form([
        Value::Text(ACCOUNT_FORM),
        Value::Text(name.as_str()),
        Value::Text(display_name),
        Value::Bytes(&handle.to_bytes()),
    ])
}
