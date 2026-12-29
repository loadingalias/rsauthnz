//! Provider links: the identities of external identity providers that sign in to an account.
//!
//! A provider identity is the pair of an issuer and its subject ([`oidc::Federated`]). An email address, a name, or a
//! group of the provider never links, recovers, or authorizes: no operation here takes one. Each link has two records,
//! as a name of the directory has:
//!
//! - The pair record ([`Kind::ProviderLink`]) holds the account and the scope of its user handle, at a key with a tag of
//!   the pair under [`Keys::names`](crate::passkey::Keys::names), because a subject can be an email address. The pair is
//!   the owner of its turn, and each link reads the absence of the record in its commit, so one pair names one account,
//!   also when two servers link it at one time.
//! - The account link ([`Kind::AccountLink`]) holds the issuer and the subject under the method generation of the
//!   account, as its passkeys are. It is a sign-in method: the last-anchor check counts it, and a recovery that ends
//!   the other sign-in methods ([`Methods::End`](crate::recovery::Methods::End)) ends it too.
//!
//! A pair record whose account link a recovery or an erasure ended names no account. The deletion after that change ends
//! it ([`Records::purge`](super::Records::purge)), or the next link or sign-up of the pair replaces it. The transitions:
//!
//! 1. [`RelyingParty::provider_sign_in`] signs in to the account that links the pair. For a sign-up of a pair with no
//!    link, it makes the account, claims its name, and links the pair. Each one opens a session.
//! 2. [`RelyingParty::link`] links the pair to the account of a fresh user verification.
//! 3. [`RelyingParty::unlink`] ends a link of [`RelyingParty::links`] after a fresh user verification. The account
//!    keeps another sign-in method, a passkey or a link. A recovery value is no sign-in method.
//!
//! Each commit consumes its login transaction, so a callback after it refuses. A link and a sign-up create anchors with
//! their consumption, so a restore completes one that a crash left in doubt.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::num::NonZeroUsize;

use rscrypto::ChaCha20Rng;

use super::generation::{Current, Epoch};
use super::{Fresh, Rekeyed, key_hash};
use crate::cbor::{self, Value};
use crate::id::{AuthorityVersion, Human, Id};
use crate::oidc::{self, Purpose};
use crate::passkey::{self, Error, Failure, RelyingParty, User, UserHandle};
use crate::session::{Access, Opening, Sessions};
use crate::store::driver::{Driver, Plan};
use crate::store::journal::{Anchor, Role};
use crate::store::{self, Kind, Record, Store};
use crate::time::Reading;
use crate::transition::{self, Dependency, Key, OperationId, Proposal};

/// The most provider links of one account.
pub const LINKS_MAX: usize = 16;

/// The records of one range read of the provider links of an account.
const LINKS: NonZeroUsize = NonZeroUsize::new(LINKS_MAX).expect("the bound is not zero");

/// The record form of a pair, and the domain of the tag in its key.
const PAIR_FORM: &str = "rsauthnz.oidc.pair.1";

/// The record form of an account link.
const LINK_FORM: &str = "rsauthnz.oidc.link.1";

/// The audit actions.
const SIGN_IN: &str = "oidc.sign-in";
const SIGN_UP: &str = "oidc.sign-up";
const LINK: &str = "oidc.link";
const UNLINK: &str = "oidc.unlink";

/// A provider link of an account, as the store holds it ([`RelyingParty::links`]).
#[derive(Clone, Debug)]
pub struct Link {
    account: Id<Human>,
    issuer: Box<str>,
    subject: Box<str>,
    key: Key,
    record: Record,
}

impl Link {
    /// The account of the link.
    #[must_use]
    pub const fn account(&self) -> &Id<Human> {
        &self.account
    }

    /// The issuer of the provider identity.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The subject of the provider identity at its issuer.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub(crate) fn token_key(&self) -> Key {
        token_key(&self.key, &self.record.version)
    }

    /// The key of the pair record of the link.
    fn pair_key(&self) -> Key {
        Kind::ProviderLink.hash_key(&key_hash(&self.key))
    }

    /// A link from an older method generation must fail even when the store still holds its anchor.
    pub(crate) fn gate(&self, access: &Access, proposal: &mut Proposal) -> Result<(), Error> {
        let session = access.session();
        (session.account() == &self.account && self.key.as_bytes().starts_with(session.epoch.link_prefix().as_bytes()))
            .ok_or(Error::Unlinked)?;
        access.gate(proposal)?;
        proposal.read(Dependency::Version(self.key.clone(), self.record.version.clone()))?;
        Ok(())
    }

    /// The link as a held anchor of its account.
    fn anchor(&self) -> Anchor {
        Anchor {
            key: self.key.clone(),
            role: Role::SignIn(self.account.clone()),
            version: self.record.version.clone(),
            end: self.record.end,
            data: self.record.data.clone(),
        }
    }
}

/// A new link of the same pair never inherits a grant, even after a restore.
fn token_key(link: &Key, version: &AuthorityVersion) -> Key {
    let form = cbor::form([Value::Bytes(link.as_bytes()), version.to_cbor()]);
    // Each account link starts with its kind and the 32-byte method generation.
    Kind::ProviderTokens
        .key(&[&link.as_bytes()[1..33], &crate::crypto::sha256(&form)].concat())
        .expect("a key of 65 bytes is valid")
}

/// The pair record of a provider identity: its key, and what it names.
struct Pair {
    key: Key,
    state: State,
}

/// What a pair record names.
#[expect(
    clippy::large_enum_variant,
    reason = "each operation takes the state apart at once; a box adds an allocation to each provider sign-in"
)]
enum State {
    /// No record.
    Free,
    /// The current method generation of the account links the pair.
    Linked {
        record: Record,
        account: Id<Human>,
        epoch: Epoch,
        link: Key,
        link_record: Record,
    },
    /// The pair record, whose account link a recovery or an erasure ended.
    Stale(Record),
}

impl RelyingParty {
    /// Proposes the sign-in of `sign_in`, a verified provider sign-in whose intent is a sign-in or a sign-up, with a new
    /// session of `sessions`. Give the outcome to [`Opening::release`].
    ///
    /// When an account links the provider identity, the commit signs in to that account: it reads the pair record, the
    /// account link, and the method generation of the account at their versions. A sign-up of a linked identity signs
    /// in too. When no account links it, a sign-up commit claims the name of its user, makes the account, and links the
    /// identity, and a sign-in refuses. Each commit consumes the login transaction, so a second commit conflicts, and
    /// `replaces`, the current session of the browser, ends with it.
    ///
    /// After a lost response, keep the opening, and look up the operation of the proposal when the driver serves again.
    /// A restore completes a sign-up that a crash left in doubt, with no session.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most three keyed reads, one account revision lookup and
    /// for a sign-up one name lookup. An API sign-in adds one paired read and one seal.
    ///
    /// # Errors
    ///
    /// - [`Error::Purpose`] for a transaction of a link: commit it with [`Self::link`].
    /// - [`Error::Unlinked`] for a sign-in of an identity that no account links: offer a sign-up or a link. An email
    ///   address of the provider that matches an account name links nothing.
    /// - [`Error::Linked`] for an API sign-in to another account than the one of `replaces`.
    /// - [`Error::Taken`] if another account holds the name of a sign-up, also an account that claimed it after the start.
    /// - [`Error::Record`] if a record has no valid form, [`Error::Driver`] if the driver does not serve,
    ///   [`Error::Session`] for the new session, and [`Error::Transition`] for the proposal. [`Failure::Store`] if a
    ///   read fails.
    pub async fn provider_sign_in<S: Store>(
        &self,
        store: &mut S,
        sign_in: &oidc::SignIn,
        sessions: &Sessions,
        replaces: Option<&Access>,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Opening), Failure<S::Error>> {
        let evidence = sign_in.evidence();
        let pair = self.pair(store, &evidence.issuer, &evidence.subject).await?;
        let federated = sign_in.evidence();
        let identity = pair.key.clone();
        let request = Value::Bytes(identity.as_bytes());
        let operation = OperationId::random(random);
        let (mut proposal, plan, account, epoch) = match (pair.state, sign_in.purpose()) {
            (_, Purpose::Link(_)) => return Err(Error::Purpose.into()),
            (
                State::Linked {
                    record,
                    account,
                    epoch,
                    link,
                    link_record,
                },
                _,
            ) => {
                // A connection never moves the browser to another account.
                let kept =
                    sign_in.tokens.is_none() || replaces.is_none_or(|access| *access.session().account() == account);
                kept.ok_or(Error::Linked)?;
                let mut proposal = self.proposal(operation, &account, SIGN_IN, &request, federated.time)?;
                proposal.read(epoch.dependency())?;
                proposal.read(Dependency::Version(pair.key, record.version))?;
                let mut plan = Plan::default();
                if let Some(tokens) = &sign_in.tokens {
                    let key = token_key(&link, &link_record.version);
                    let [prior, dead] = store
                        .read_keys([&key, &store::ended_key(&key)])
                        .await
                        .map_err(Failure::Store)?;
                    if let Some(dead) = dead {
                        driver.observe(&dead.version);
                    }
                    (_, plan) = self.token_write(
                        key,
                        prior.as_ref().map(|record| &record.version),
                        tokens,
                        driver,
                        random,
                        &mut proposal,
                    )?;
                }
                proposal.read(Dependency::Version(link, link_record.version))?;
                (proposal, plan, account, epoch)
            }
            (_, Purpose::SignIn | Purpose::Api { .. }) => return Err(Error::Unlinked.into()),
            (
                state,
                Purpose::SignUp {
                    account,
                    handle,
                    name,
                    display_name,
                },
            ) => {
                if let Some(dead) = self.free(store, name).await? {
                    driver.observe(&dead);
                }
                let epoch = self.epoch(store, handle).await?;
                let mut proposal = self.proposal(operation, account, SIGN_UP, &request, federated.time)?;
                proposal.read(epoch.dependency())?;
                let pair = Pair { state, ..pair };
                let mut plan = Plan::default();
                let version = self.link_pair(pair, account, &epoch, federated, &mut proposal, &mut plan, driver)?;
                let user = User {
                    account,
                    handle: *handle,
                    name,
                    display_name,
                };
                self.claim(&user, &version, &mut proposal, &mut plan)?;
                (proposal, plan, account.clone(), epoch)
            }
        };
        sign_in.consume(&mut proposal)?;
        let opening = sessions.open(
            &mut proposal,
            sign_in.evidence_of(&account),
            sign_in.client(),
            Some(sign_in),
            &epoch,
            replaces,
            random,
            driver,
        )?;
        Ok((proposal, plan, opening))
    }

    /// Write the sealed grant `tokens` at `key`, in place of the version `previous`.
    pub(crate) fn token_write(
        &self,
        key: Key,
        previous: Option<&AuthorityVersion>,
        tokens: &oidc::Tokens,
        driver: &mut Driver,
        random: &mut ChaCha20Rng,
        proposal: &mut Proposal,
    ) -> Result<(AuthorityVersion, Plan), Error> {
        let version = self.version(driver.allocate_after(previous)?);
        let seal = self.seal.as_ref().ok_or(Error::Record)?;
        let data = seal.seal(&key, &version, &tokens.0, random).ok_or(Error::Record)?;
        proposal.write(key.clone(), previous, version.clone(), None, data)?;
        let plan = Plan {
            // A restore must never bring back a spent refresh token.
            replaced: previous.map(|_| key).into_iter().collect(),
            ..Plan::default()
        };
        Ok((version, plan))
    }

    /// Proposes the link of the provider identity of `sign_in`, a verified provider sign-in whose intent is a link, to
    /// the account of `fresh`, a fresh user verification of the account that started the link. The commit reads the
    /// absence of a pair record, or a pair record whose link ended, so two links of one identity commit once. It consumes
    /// the login transaction and writes the pair record and the account link, as anchors. Thus a restore completes a link
    /// that a crash left in doubt. After a lost response, look up the operation of the proposal.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most two keyed reads, one account revision lookup, and
    /// one range read of at most [`LINKS_MAX`] links.
    ///
    /// # Errors
    ///
    /// [`Error::Purpose`] for a transaction of a sign-in or a sign-up. [`Error::Fresh`] if the account of `fresh` did not
    /// start the link. [`Error::Linked`] if an account links the identity, also the account of `fresh`. [`Error::Full`] if
    /// the account has [`LINKS_MAX`] links. [`Error::Record`] if a record has no valid form, [`Error::Driver`] if the
    /// driver does not serve, and [`Error::Transition`] for the proposal. [`Failure::Store`] if a read fails.
    pub async fn link<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        sign_in: &oidc::SignIn,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let Purpose::Link(account) = sign_in.purpose() else {
            return Err(Error::Purpose.into());
        };
        (account == fresh.account()).ok_or(Error::Fresh)?;
        let evidence = sign_in.evidence();
        let pair = self.pair(store, &evidence.issuer, &evidence.subject).await?;
        let links = self.linked(store, &fresh.epoch).await?;
        (links.len() < LINKS_MAX).ok_or(Error::Full)?;
        let federated = sign_in.evidence();
        let request = Value::Bytes(pair.key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), account, LINK, &request, federated.time)?;
        fresh.gate(&mut proposal)?;
        let mut plan = Plan::default();
        self.link_pair(pair, account, &fresh.epoch, federated, &mut proposal, &mut plan, driver)?;
        sign_in.consume(&mut proposal)?;
        Ok((proposal, plan))
    }

    /// Lists the provider links of the account with the user handle `handle`, in key order.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One account revision lookup and one range read of at most
    /// [`LINKS_MAX`] links.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if a record has no valid form. [`Failure::Store`] if a read fails.
    pub async fn links<S: Store>(&self, store: &mut S, handle: &UserHandle) -> Result<Vec<Link>, Failure<S::Error>> {
        let epoch = self.epoch(store, handle).await?;
        self.linked(store, &epoch).await
    }

    /// The account that the identity `subject` of the issuer `issuer` signs in to, and the reads that keep its link
    /// in a commit: the pair record, the account revision, and the account link, each at its version. So an unlink or a
    /// recovery before the commit makes it conflict. `None` if no link names an account.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most three keyed reads.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record with no valid form, and [`Failure::Store`] if a read fails.
    pub(crate) async fn provider_account<S: Store>(
        &self,
        store: &mut S,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<(Id<Human>, [Dependency; 3])>, Failure<S::Error>> {
        let pair = self.pair(store, issuer, subject).await?;
        Ok(match pair.state {
            State::Linked {
                record,
                account,
                epoch,
                link,
                link_record,
            } => Some((
                account,
                [
                    Dependency::Version(pair.key, record.version),
                    epoch.dependency(),
                    Dependency::Version(link, link_record.version),
                ],
            )),
            State::Free | State::Stale(_) => None,
        })
    }

    /// Proposes the end of `link`, a listed link of the account of `fresh` ([`Self::links`]), after a fresh user
    /// verification. The commit ends the account link and the pair record, and it reads another sign-in method of the
    /// account at its version, a passkey or a link, so the account keeps one, also when two removals run at once. Its
    /// plan holds each sign-in method of the account, so the commit driver refuses the end of the last one that the
    /// restore journal records. A recovery value is no sign-in method. Add the reads of the decision of the application
    /// to the proposal before the submission.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed reads and one range read of at most
    /// [`CREDENTIALS_MAX`](crate::passkey::CREDENTIALS_MAX) passkeys and one of at most [`LINKS_MAX`] links.
    ///
    /// # Errors
    ///
    /// [`Error::Credential`] if the store holds `link` for no account or for another account than the one of `fresh`, and
    /// [`Error::Transition`] with [`transition::Error::LastAnchor`] if it is the last sign-in method of the account.
    /// [`Error::Record`] if a record has no valid form, [`Error::Driver`] if the driver does not serve, and
    /// [`Error::Transition`] for the proposal. [`Failure::Store`] if a read fails.
    pub async fn unlink<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        link: &Link,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        (link.account == *fresh.account()).ok_or(Error::Credential)?;
        let held = self.methods(store, &fresh.epoch, fresh.account()).await?;
        let target = held
            .iter()
            .find(|anchor| anchor.key == link.key && anchor.version == link.record.version)
            .ok_or(Error::Credential)?;
        let survivor = held
            .iter()
            .find(|anchor| anchor.key != link.key)
            .ok_or(Error::Transition(transition::Error::LastAnchor))?;
        let pair_key = link.pair_key();
        let pair = passkey::read(store, &pair_key).await?.ok_or(Error::Record)?;
        (self.pair_form(&pair.data)?.0 == link.account).ok_or(Error::Record)?;
        let request = Value::Bytes(link.key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), fresh.account(), UNLINK, &request, now)?;
        fresh.gate(&mut proposal)?;
        proposal.read(Dependency::Version(survivor.key.clone(), survivor.version.clone()))?;
        proposal.end(target.key.clone(), target.version.clone())?;
        let tokens = token_key(&target.key, &target.version);
        if let Some(record) = passkey::read(store, &tokens).await? {
            proposal.end(tokens, record.version)?;
        } else {
            proposal.read(Dependency::Absent(tokens))?;
        }
        proposal.end(pair_key.clone(), pair.version.clone())?;
        proposal.credential(("user", &link.account), "provider-link", "revoke");
        let mut plan = Plan {
            held,
            ..Plan::default()
        };
        plan.held.push(Anchor {
            role: Role::Provider(key_hash(&pair_key)),
            key: pair_key,
            version: pair.version,
            end: pair.end,
            data: pair.data,
        });
        Ok((proposal, plan))
    }

    /// The sign-in methods of `account` in the method generation `epoch`, as held anchors: each passkey and each provider
    /// link, from one range read of each.
    pub(crate) async fn methods<S: Store>(
        &self,
        store: &mut S,
        epoch: &Epoch,
        account: &Id<Human>,
    ) -> Result<Vec<Anchor>, Failure<S::Error>> {
        let passkeys = self.stored(store, epoch).await?;
        let links = self.linked(store, epoch).await?;
        let passkeys = passkeys
            .into_iter()
            .filter(|stored| stored.passkey.account == *account)
            .map(|stored| Anchor {
                key: stored.passkey.key,
                role: Role::SignIn(account.clone()),
                version: stored.record.version,
                end: stored.record.end,
                data: stored.record.data,
            });
        let links = links.iter().filter(|link| link.account == *account).map(Link::anchor);
        Ok(passkeys.chain(links).collect())
    }

    /// End the grants of a full recovery. The epoch change also blocks a concurrent first grant.
    pub(crate) async fn end_provider_tokens<S: Store>(
        store: &mut S,
        epoch: &Epoch,
        proposal: &mut Proposal,
    ) -> Result<(), Failure<S::Error>> {
        let grants = store
            .range(&epoch.token_prefix(), None, LINKS)
            .await
            .map_err(Failure::Store)?;
        for (key, record) in grants {
            proposal.end(key, record.version)?;
        }
        Ok(())
    }

    /// The provider links of the method generation `epoch`, from one range read.
    async fn linked<S: Store>(&self, store: &mut S, epoch: &Epoch) -> Result<Vec<Link>, Failure<S::Error>> {
        let records = store
            .range(&epoch.link_prefix(), None, LINKS)
            .await
            .map_err(Failure::Store)?;
        let mut links = Vec::with_capacity(records.len());
        for (key, record) in records {
            links.push(self.link_form(key, record)?);
        }
        Ok(links)
    }

    /// The links of `page` and their pair records under the key of the names of this relying party. A provider grant ends
    /// with its earlier link, because the earlier secret seals it. A link with no account of this relying party stays as it
    /// is, and so does an ended link whose pair a later link has: the deletion after the recovery ends it.
    pub(crate) async fn rekey_links<S: Store>(
        &self,
        store: &mut S,
        page: Vec<(Key, Record)>,
    ) -> Result<Rekeyed, Failure<S::Error>> {
        let links = page.into_iter().map(|(key, record)| self.link_form(key, record));
        let links = links.collect::<Result<Vec<_>, _>>()?;
        let keys = links
            .iter()
            .flat_map(|link| [self.account_key(&link.account), link.pair_key(), link.token_key()]);
        let held = store::read_all(store, &keys.collect::<Vec<_>>()).await;
        let held = held.map_err(Failure::Store)?;
        let mut rekeyed = Rekeyed::default();
        for (link, [account, pair, tokens]) in links.into_iter().zip(held.as_chunks().0) {
            let (key, earlier) = (self.identity_key(&link.issuer, &link.subject), link.pair_key());
            let own = |pair: &&Record| account.is_some() && pair.version == link.record.version && key != earlier;
            let Some(pair) = pair.as_ref().filter(own) else {
                continue;
            };
            let hash = key_hash(&key);
            let methods = &link.key.as_bytes()[..33];
            let new = Key::new(&[methods, &hash].concat()).expect("a link key has 65 bytes");
            let role = Role::SignIn(link.account.clone());
            rekeyed.writes.insert(key, (Role::Provider(hash), pair.data.clone()));
            rekeyed.writes.insert(new, (role, link.record.data.clone()));
            let tokens = tokens.iter().map(|tokens| (link.token_key(), tokens.version.clone()));
            rekeyed.ends.extend(tokens);
            rekeyed.ends.push((earlier, pair.version.clone()));
            rekeyed.ends.push((link.key, link.record.version));
        }
        Ok(rekeyed)
    }

    /// The key of the pair record of the provider identity `subject` of `issuer`.
    fn identity_key(&self, issuer: &str, subject: &str) -> Key {
        let pair = cbor::form([Value::Text(issuer), Value::Text(subject)]);
        Kind::ProviderLink.hash_key(&self.tag(PAIR_FORM, &pair))
    }

    /// The pair record of the provider identity `subject` of `issuer`, and what it names.
    async fn pair<S: Store>(&self, store: &mut S, issuer: &str, subject: &str) -> Result<Pair, Failure<S::Error>> {
        let key = self.identity_key(issuer, subject);
        let Some(record) = passkey::read(store, &key).await? else {
            let state = State::Free;
            return Ok(Pair { key, state });
        };
        let (account, scope) = self.pair_form(&record.data)?;
        let Current::Live(epoch) = self.current(store, scope).await? else {
            let state = State::Stale(record);
            return Ok(Pair { key, state });
        };
        let link = epoch.link(&key_hash(&key));
        let state = match passkey::read(store, &link).await? {
            Some(link_record) => State::Linked {
                record,
                account,
                epoch,
                link,
                link_record,
            },
            None => State::Stale(record),
        };
        Ok(Pair { key, state })
    }

    /// Adds the link of `pair` to `account` in its method generation `epoch` to `proposal`, and gives the version of its
    /// writes. The commit reads the absence of the pair record, or replaces a record whose link ended, and it reads the
    /// absence of the account link. It writes both records, as anchors.
    #[expect(
        clippy::too_many_arguments,
        reason = "the pair, the account, its generation, the identity, the proposal, the plan, and the driver have distinct roles"
    )]
    fn link_pair(
        &self,
        pair: Pair,
        account: &Id<Human>,
        epoch: &Epoch,
        federated: &oidc::Federated,
        proposal: &mut Proposal,
        plan: &mut Plan,
        driver: &mut Driver,
    ) -> Result<AuthorityVersion, Error> {
        let previous = match pair.state {
            State::Free => None,
            State::Stale(record) => {
                plan.replaced.push(pair.key.clone());
                Some(record.version)
            }
            State::Linked { .. } => return Err(Error::Linked),
        };
        let version = self.version(driver.allocate_after(previous.as_ref())?);
        let hash = key_hash(&pair.key);
        let link = epoch.link(&hash);
        let pair_data = cbor::form([Value::Text(PAIR_FORM), account.to_cbor(), Value::Bytes(&epoch.scope)]);
        let link_data = cbor::form([
            Value::Text(LINK_FORM),
            account.to_cbor(),
            Value::Text(&federated.issuer),
            Value::Text(&federated.subject),
        ]);
        for (key, previous, data, role) in [
            (pair.key, previous.as_ref(), pair_data, Role::Provider(hash)),
            (link, None, link_data, Role::SignIn(account.clone())),
        ] {
            proposal.write(key.clone(), previous, version.clone(), None, data)?;
            plan.anchors.push((key, role));
        }
        proposal.credential(("user", account), "provider-link", "create");
        Ok(version)
    }

    /// The account and the scope of its user handle of the pair record form `["rsauthnz.oidc.pair.1", account, scope]`.
    fn pair_form(&self, data: &[u8]) -> Result<(Id<Human>, [u8; 32]), Error> {
        let form = cbor::decode(data, self.limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = &form else {
            return Err(Error::Record);
        };
        let [Value::Text(PAIR_FORM), account, Value::Bytes(scope)] = items.as_slice() else {
            return Err(Error::Record);
        };
        let scope = <[u8; 32]>::try_from(*scope).map_err(|_| Error::Record)?;
        Ok((Id::from_cbor(account).map_err(|_| Error::Record)?, scope))
    }

    /// The link of the account link record form `["rsauthnz.oidc.link.1", account, issuer, subject]`.
    fn link_form(&self, key: Key, record: Record) -> Result<Link, Error> {
        (key.as_bytes().len() == 65).ok_or(Error::Record)?;
        let form = cbor::decode(&record.data, self.limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = &form else {
            return Err(Error::Record);
        };
        let [
            Value::Text(LINK_FORM),
            account,
            Value::Text(issuer),
            Value::Text(subject),
        ] = items.as_slice()
        else {
            return Err(Error::Record);
        };
        Ok(Link {
            account: Id::from_cbor(account).map_err(|_| Error::Record)?,
            issuer: (*issuer).into(),
            subject: (*subject).into(),
            key,
            record,
        })
    }
}
