//! The erasure of an account, and the deletion of the records that an ended account revision holds.
//!
//! 1. [`Records::erase`] ends the account in one commit: its name, its account record, the anchor of its agents, and
//!    its revision. The last revision is permanent, so no passkey, provider link, session, CLI, or agent of the account
//!    serves after the commit. The commit consumes the name, so a restore completes an erasure that a crash left in
//!    doubt, and no restore brings the account back.
//! 2. [`Records::purge`] deletes the records of the account, at most [`ENDS_MAX`] in each commit. The restore journal
//!    keeps each end, so a restore from a snapshot before the erasure deletes the same records again.
//!
//! The first commit also writes a pending deletion: the account, its user handle, and the revision that the commit
//! ended. The last commit of the deletion ends it, so each server can continue the deletion of another one. A recovery
//! writes a pending deletion too, so the records that it ended go the same way.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroUsize;

use rscrypto::ChaCha20Rng;

use super::generation::{Current, Epoch};
use super::{Fresh, activity, key_hash};
use crate::cbor::{self, Value};
use crate::event::Type;
use crate::grant::Grants;
use crate::id::{Authority, AuthorityVersion, Human, Id};
use crate::limits::Limits;
use crate::local::enroll;
use crate::passkey::{self, Error, Failure, RelyingParty, UserHandle};
use crate::session::Sessions;
use crate::store::driver::{Driver, Plan};
use crate::store::journal::{Anchor, Role};
use crate::store::{self, Kind, Record, Store};
use crate::time::Reading;
use crate::transition::{Dependency, Key, OperationId, Proposal};

/// The most records that one commit of a deletion ends.
pub const ENDS_MAX: usize = 32;

/// The pending deletions that a pass selects from.
const PENDING: NonZeroUsize = NonZeroUsize::new(16).expect("the bound is not zero");

/// The record form of a pending deletion, and the domain of the prefix of each one of a site.
const FORM: &str = "rsauthnz.account.pending.1";

/// The audit actions.
const ERASE: &str = "account.erase";
const PURGE: &str = "account.purge";

/// The parts of a site that hold the records of its accounts. Each part has the settings that the site serves with.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    /// The names, the passkeys, the provider links, and the recovery codes.
    pub rp: &'a RelyingParty,
    /// The sessions.
    pub sessions: &'a Sessions,
    /// The authority of the CLIs of the accounts ([`local::Authority`](crate::local::Authority)). A site with no CLI
    /// can give any identifier.
    pub clis: Id<Authority>,
    /// The agents and their grants.
    pub grants: &'a Grants,
}

impl Records<'_> {
    /// Proposes the erasure of the account of `fresh`, a fresh user verification. The commit ends the authority of the
    /// account at once, and another person can take its name. Then commit each proposal of [`Self::purge`] for the user
    /// handle of the account, until there is none. Never give the identifier of an erased account to another account.
    ///
    /// After a lost response, look up the operation of the proposal. The commit cannot be undone.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). Four keyed reads in three store calls, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] if the account of `fresh` has no account record, and [`Error::Record`] if a record has no
    /// valid form. [`Error::Driver`] if the driver does not serve, and [`Error::Transition`] for the proposal.
    /// [`Failure::Store`] if a read fails.
    pub async fn erase<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let (rp, account) = (self.rp, fresh.account());
        let (listed, name) = rp.listed(store, account).await?;
        let handle = listed.handle();
        (fresh.epoch.scope == rp.scope(&handle)).ok_or(Error::Record)?;
        let agents = self.grants.agents.anchor_key(account);
        let anchor = passkey::read(store, &agents).await?;
        let operation = OperationId::random(random);
        let mut proposal = rp.proposal(operation, account, ERASE, &account.to_cbor(), now)?;
        fresh.gate(&mut proposal)?;
        let mut plan = Plan::default();
        rp.unlist(&listed, name, &mut proposal, &mut plan)?;
        fresh
            .epoch
            .end(rp, (account, &handle), &mut proposal, &mut plan, driver)?;
        let mut events = vec![Type::AccountPurged, Type::SessionRevoked];
        if let Some(record) = anchor {
            proposal.end(agents, record.version)?;
            events.push(Type::AgentsStopped);
        } else {
            // The first enrollment of an agent writes the anchor, so it conflicts with the erasure.
            proposal.read(Dependency::Absent(agents))?;
        }
        for event in events {
            proposal.event(event, &[("user", account)]);
        }
        Ok((proposal, plan))
    }

    /// Proposes the next commit of a pending deletion at `now`: of the account with the user handle `of`, or of any
    /// account of the site. `None` when nothing waits. Commit the proposals one after the other, for example one in each
    /// second on each server. A conflict or a failure loses nothing: the next call continues.
    ///
    /// The commit ends at most [`ENDS_MAX`] records that the current revision of the account does not accept:
    ///
    /// - the sessions and the CLIs of the ended revision,
    /// - the passkeys, the provider links, and the provider grants of the ended revision, when the current revision has
    ///   other sign-in methods, and
    /// - after an erasure, the recovery code, the agents, the grants, and the activity of the account.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). At most 14 bounded reads and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if the pending deletion has no valid form, and [`Error::Transition`] for the proposal.
    /// [`Failure::Store`] if a read fails.
    pub async fn purge<S: Store>(
        &self,
        store: &mut S,
        of: Option<&UserHandle>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Option<(Proposal, Plan)>, Failure<S::Error>> {
        let rp = self.rp;
        let prefix = of.map_or_else(|| pending(rp), |handle| under(&pending(rp), &rp.scope(handle)));
        let mut page = store.range(&prefix, None, PENDING).await.map_err(Failure::Store)?;
        if page.is_empty() {
            return Ok(None);
        }
        // The selection is random, so a deletion that fails each time delays no other one for long.
        let [draw, ..] = random.next_u64().to_le_bytes();
        let (key, record) = page.swap_remove(usize::from(draw) % page.len());
        let (account, handle, ended) = pending_form(&record, rp.limits)?;
        let current = rp.current(store, ended.scope).await?;
        let erased = matches!(current, Current::Erased(..));
        // The check of the last sign-in method reads what the account keeps.
        let (methods, held) = match current {
            Current::Live(epoch) => (
                !epoch.shares_methods(&ended),
                rp.methods(store, &epoch, &account).await?,
            ),
            Current::Erased(key, version) => {
                let last = Anchor {
                    key,
                    role: Role::Erased(account.clone()),
                    version,
                    end: None,
                    data: Box::default(),
                };
                (true, vec![last])
            }
        };
        let request = Value::Bytes(key.as_bytes());
        let mut sweep = Sweep {
            proposal: rp.proposal(OperationId::random(random), &account, PURGE, &request, now)?,
            // The pending deletion and the anchor of the agents take two dependencies.
            room: ENDS_MAX.min(rp.limits.dependencies.saturating_sub(2)),
            complete: true,
        };
        if erased {
            let code = rp.recovery_key(&handle);
            if let Some(record) = passkey::read(store, &code).await? {
                sweep.end(code, record.version)?;
            }
            // An application that gives the identifier to another account does not lose the agents of that account.
            let agents = self.grants.agents.anchor_key(&account);
            sweep.proposal.read(Dependency::Absent(agents))?;
            let grants = self.grants.owned(&account);
            let identity = |key: &_, record: &_| self.grants.identity_key(key, record).map(|key| (key, None));
            sweep.range(store, &grants, identity).await?;
            let activity = activity::prefix(&account.to_string());
            sweep.range(store, &activity, |_, _| []).await?;
        }
        let indexes = |key: &_, record: &_| {
            let indexes = self.sessions.indexes(key, record);
            indexes.into_iter().map(|key| (key, None)).collect::<Vec<_>>()
        };
        sweep.range(store, &self.sessions.families(&ended), indexes).await?;
        let binding = |device: &Key, _: &_| {
            [(
                enroll::binding_key(&self.clis, &account, &device.as_bytes()[33..]),
                None,
            )]
        };
        let devices = enroll::devices_prefix(&self.clis, &account, &ended);
        sweep.range(store, &devices, binding).await?;
        if methods {
            sweep.range(store, &ended.passkey_prefix(), |_, _| []).await?;
            sweep.range(store, &ended.token_prefix(), |_, _| []).await?;
            // Another account can link the pair after a recovery ended this link. Its record has a later version.
            let pair = |link: &Key, record: &Record| {
                let key = Kind::ProviderLink.hash_key(&key_hash(link));
                [(key, Some(record.version.clone()))]
            };
            sweep.range(store, &ended.link_prefix(), pair).await?;
        }
        if sweep.complete {
            sweep.end(key, record.version)?;
        } else {
            sweep.proposal.read(Dependency::Version(key, record.version))?;
        }
        let plan = Plan {
            held,
            ..Plan::default()
        };
        Ok(Some((sweep.proposal, plan)))
    }
}

/// The ends of one commit of a deletion.
struct Sweep {
    proposal: Proposal,
    /// The records that the commit can still end.
    room: usize,
    /// Whether the commit ends the last record of each range.
    complete: bool,
}

impl Sweep {
    /// Adds the end of the first records of the range `prefix`, and of the records that `follow` names for each one: at
    /// most two. A record that `follow` names with a version ends only at that version.
    async fn range<S: Store, F: IntoIterator<Item = (Key, Option<AuthorityVersion>)>>(
        &mut self,
        store: &mut S,
        prefix: &Key,
        follow: impl Fn(&Key, &Record) -> F,
    ) -> Result<(), Failure<S::Error>> {
        let rows = (self.room / 3).min(store::READ_KEYS_MAX / 2);
        let Some(limit) = NonZeroUsize::new(rows) else {
            self.complete = false;
            return Ok(());
        };
        let page = store.range(prefix, None, limit).await.map_err(Failure::Store)?;
        self.complete &= page.len() < rows;
        let followers: Vec<_> = page.iter().flat_map(|(key, record)| follow(key, record)).collect();
        let keys: Vec<&Key> = followers.iter().map(|(key, _)| key).collect();
        let records = store::read_many(store, &keys).await.map_err(Failure::Store)?;
        for (key, record) in page {
            self.end(key, record.version)?;
        }
        for ((key, version), record) in followers.into_iter().zip(records) {
            if let Some(record) = record
                && version.is_none_or(|version| version == record.version)
            {
                self.end(key, record.version)?;
            }
        }
        Ok(())
    }

    fn end(&mut self, key: Key, version: AuthorityVersion) -> Result<(), Error> {
        self.proposal.end(key, version)?;
        self.room = self.room.saturating_sub(1);
        Ok(())
    }
}

/// Adds the pending deletion of what `ended` holds to `proposal`, which ends this revision of the account of `owner`.
pub(super) fn pend(
    rp: &RelyingParty,
    (account, handle): (&Id<Human>, &UserHandle),
    ended: &Epoch,
    version: AuthorityVersion,
    proposal: &mut Proposal,
    plan: &mut Plan,
) -> Result<(), Error> {
    let data = cbor::form([
        Value::Text(FORM),
        account.to_cbor(),
        Value::Bytes(&handle.to_bytes()),
        ended.form(),
    ]);
    // After its kind, the key of a revision has the scope of the account and the number of the revision.
    let key = under(&pending(rp), &ended.key().as_bytes()[1..]);
    proposal.write(key.clone(), None, version, None, data)?;
    plan.anchors.push((key, Role::AccountState(account.clone())));
    Ok(())
}

/// The prefix of the pending deletions of the site of `rp`. No account has its scope.
fn pending(rp: &RelyingParty) -> Key {
    store::prefix(Kind::AccountState, &rp.digest(FORM, &[]))
}

/// The key `prefix` and then `suffix`, a part of the key of an account revision.
fn under(prefix: &Key, suffix: &[u8]) -> Key {
    Key::new(&[prefix.as_bytes(), suffix].concat()).expect("a key of at most 73 bytes is valid")
}

/// The account, the user handle, and the ended revision of the record form `["rsauthnz.account.pending.1", account, user
/// handle, revision]`.
fn pending_form(record: &Record, limits: Limits) -> Result<(Id<Human>, UserHandle, Epoch), Error> {
    let form = cbor::decode(&record.data, limits).map_err(|_| Error::Record)?;
    let Value::Array(items) = &form else {
        return Err(Error::Record);
    };
    let [Value::Text(FORM), account, Value::Bytes(handle), ended] = items.as_slice() else {
        return Err(Error::Record);
    };
    let handle = <[u8; 32]>::try_from(*handle).map_err(|_| Error::Record)?;
    Ok((
        Id::from_cbor(account).map_err(|_| Error::Record)?,
        UserHandle::from_bytes(handle),
        Epoch::parse(ended).ok_or(Error::Record)?,
    ))
}
