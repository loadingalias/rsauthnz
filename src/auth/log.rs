//! The log of receipts of an [`Auth`]: the append of the audit log to its tree, the checkpoints of the issuer key, and
//! the receipts of an auditor.

use alloc::vec::Vec;
use core::time::Duration;

use super::events::PAGE;
use super::{Auth, Error, holds, site_id};
use crate::cbor::Value;
use crate::cose::{self, PublicKey};
use crate::event::Type;
use crate::id::Principal;
use crate::receipt::{Error as Refused, Head, Signed, Tile, Tiles};
use crate::store::driver::Plan;
use crate::store::{self, Journal, Store};
use crate::transition::{Audit, Dependency, OperationId, Proposal, Recovery};

/// The action of the audit of an append.
const APPEND: &str = "log.append";

/// The receipts of a site ([`Builder::receipts`](super::Builder::receipts)).
#[derive(Debug)]
pub(super) struct Receipts {
    /// The least time between two checkpoints.
    pub(super) interval: Duration,
    /// The digest of the secret of each auditor.
    pub(super) auditors: Vec<[u8; 32]>,
}

impl<S: Store + Journal + Clone> Auth<S> {
    fn receipts(&self) -> Result<&Receipts, Error<<S as Store>::Error>> {
        self.inner.receipts.as_ref().ok_or(Error::Receipt(Refused::Off))
    }

    /// The least time between two checkpoints ([`Builder::receipts`](super::Builder::receipts)), or `None` for a site
    /// that makes no receipts.
    #[must_use]
    pub fn checkpoint_interval(&self) -> Option<Duration> {
        self.inner.receipts.as_ref().map(|receipts| receipts.interval)
    }

    /// Whether `secret` is the secret of an auditor of the site ([`Builder::receipts`](super::Builder::receipts)), or
    /// `None` for a site that makes no receipts.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
    #[must_use]
    pub fn auditor(&self, secret: &[u8]) -> Option<bool> {
        let receipts = self.inner.receipts.as_ref();
        receipts.map(|receipts| holds(&receipts.auditors, secret))
    }

    /// One pass of the log of receipts ([`crate::receipt`]): it appends the next audit records, and signs a checkpoint
    /// when the last one is as old as [`Self::checkpoint_interval`]. It gives whether the audit log has more records
    /// now. The host runs one loop: it calls again at once after `true`, and waits for the interval after `false` and
    /// after an error. More than one host can run the loop. When two of them append at one time, one commits, and the
    /// other continues from there in its next pass.
    ///
    /// A pass with nothing to sign and no full page of records writes nothing. A site with no other commit appends one
    /// time in each half of its audit retention, so its log does not lose its place.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One read of two keys, one bounded read of the audit
    /// log, at most one signature of custody, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Receipt`] with [`receipt::Error::Off`](Refused::Off) for a site that makes no receipts, and with
    /// [`receipt::Error::Record`](Refused::Record) for a head with no valid form. [`Error::Custody`] if the custody
    /// refuses the signature. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn append_log(&self) -> Result<bool, Error<<S as Store>::Error>> {
        let interval = self.receipts()?.interval;
        let (now, limits, mut store) = (self.now(), self.inner.limits, self.store());
        let (key, floor_key) = (Head::key(), store::floor_key());
        let read = store.read_keys([&key, &floor_key]);
        let [held, floor] = read.await.map_err(Error::Store)?;
        let mut head = Head::read(held.as_ref())?;
        let read = store::settled(&mut store, head.cursor.as_ref(), PAGE);
        let store::Settled { gap, records } = read.await.map_err(Error::Store)?;
        let more = records.len() == PAGE.get();
        // The audit record of a restore gives the log its new name. A read that is not full has it, so a restored log
        // signs nothing under its old name: that name never has two roots for one size.
        let waits = head.signed.as_ref().is_some_and(|last| {
            let age = last.checkpoint.time.abs_diff(now.estimate());
            age < interval
        });
        if !more && waits {
            return Ok(false);
        }
        let (mut complete, mut lost) = (Tiles::new(), gap);
        let mut new = head.uncovered() || self.due(&records, now);
        for (key, record) in &records {
            if let Some((_, action, events)) = store::audit_events(record, limits) {
                lost |= events.iter().any(|event| event.is(Type::Lost));
                new |= action.value() != APPEND;
            } else {
                new = true;
            }
            head.append(key, record, lost, &mut complete);
            lost = false;
        }
        if !more {
            let Some(checkpoint) = head.checkpoint(now.estimate()).filter(|_| new) else {
                return Ok(false);
            };
            // The signature comes before the driver: a custody that waits delays no other commit.
            let signer = &self.signing(now).await?.signer;
            let header = checkpoint.header(self.inner.rp.origin(), &signer.trusted().ok_or(Error::Issuer)?);
            let signature = self
                .sign(signer, &cose::to_be_signed(&header, &checkpoint.root))
                .await?;
            head.signed = Some(Signed {
                checkpoint,
                header,
                signature: signature.into(),
            });
        }
        let audit = Audit::of(Principal::Workload(site_id()), APPEND, now);
        let mut slot = self.take(None, now).await?;
        let (_, driver, random) = slot.parts();
        let id = OperationId::random(random);
        let mut proposal = Proposal::new(id, audit, &Value::Bytes(key.as_bytes()), limits)?;
        // A restore after the read wrote the floor with its audit record, so this append does not commit.
        proposal.read(Dependency::of(floor_key, floor.as_ref()))?;
        for (place, tile) in complete {
            let version = driver.allocate_after(None)?.version(site_id());
            proposal.write(Tile::key(place), None, version, Some(head.end()), tile.form())?;
        }
        let previous = held.as_ref().map(|held| &held.version);
        let version = driver.allocate_after(previous)?.version(site_id());
        proposal.write(key, previous, version, None, head.form())?;
        match slot.commit(proposal, Plan::default(), now).await {
            // A peer appended first, or the outcome is unknown: the next pass reads the head again.
            Ok(_) | Err(Error::Outcome(Recovery::Restart | Recovery::Lookup)) => Ok(more),
            Err(error) => Err(error),
        }
    }

    /// The receipt of the commit with the name `commit` ([`receipt::commit`](crate::receipt::commit)), such as the `txn`
    /// of a security event: the audit record, its inclusion proof, and the last checkpoint. With `first`, it also has the
    /// proof of [`Auth::checkpoint`]. An auditor checks both with
    /// [`Verifier::receipt`](crate::receipt::Verifier::receipt).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One bounded range read, one read of the head, one keyed read
    /// for each doubling of the log, and one read of at most 16 keys for each proof.
    ///
    /// # Errors
    ///
    /// [`Error::Receipt`] with [`receipt::Error::Unknown`](Refused::Unknown) for no such record,
    /// [`receipt::Error::Early`](Refused::Early) for a record that waits for the next checkpoint,
    /// [`receipt::Error::Record`](Refused::Record) for a record of the store that changed, and
    /// [`receipt::Error::Off`](Refused::Off) for a site that makes no receipts. [`Error::Store`] if a read fails.
    pub async fn receipt(&self, commit: &str, first: Option<u64>) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        Ok(self.head().await?.receipt(&mut self.store(), commit, first).await?)
    }

    /// The last checkpoint of the log. With `first`, the number of records of an earlier checkpoint, it has the proof
    /// that the log extends that one, unless the retention of the audit log ended it. An auditor checks it with
    /// [`Verifier::checkpoint`](crate::receipt::Verifier::checkpoint), which refuses a checkpoint that needs a proof and
    /// has none.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read, and with `first` one read of at most 16
    /// keys.
    ///
    /// # Errors
    ///
    /// [`Error::Receipt`] with [`receipt::Error::Early`](Refused::Early) before the first checkpoint, with
    /// [`receipt::Error::Record`](Refused::Record) for a record with no valid form, and with
    /// [`receipt::Error::Off`](Refused::Off) for a site that makes no receipts. [`Error::Store`] if a read fails.
    pub async fn checkpoint(&self, first: Option<u64>) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        Ok(self.head().await?.extending(&mut self.store(), first).await?)
    }

    /// The keys that sign the checkpoints, as a `COSE_KeySet` for [`Verifier::new`](crate::receipt::Verifier::new): the
    /// issuer key that signs, the key before it, and the next key of a routine rotation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup, and one check of a point for each key.
    ///
    /// # Errors
    ///
    /// [`Error::Receipt`] with [`receipt::Error::Off`](Refused::Off) for a site that makes no receipts,
    /// [`Error::Issuer`] for a record with no valid form, and [`Error::Store`] if the read fails.
    pub async fn receipt_keys(&self) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        self.receipts()?;
        let now = self.now();
        let loaded = self.signing(now).await?;
        let near = loaded.keys.near(now);
        let keys = near.map(|(entry, _)| entry.public_key().try_into().map(PublicKey::MlDsa65EcdsaP256));
        let keys: Vec<PublicKey<'_>> = keys.collect::<Result<_, _>>().map_err(|_| Error::Issuer)?;
        Ok(cose::key_set(&keys))
    }

    async fn head(&self) -> Result<Head, Error<<S as Store>::Error>> {
        self.receipts()?;
        let record = Store::read(&mut self.store(), &Head::key()).await;
        Ok(Head::read(record.map_err(Error::Store)?.as_ref())?)
    }
}
