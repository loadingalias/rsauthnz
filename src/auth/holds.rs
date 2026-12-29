//! The holds of a budget for an operation whose effect commits in a store of the application ([`crate::grant::hold`]).

use alloc::vec;
use core::time::Duration;

use super::{Auth, Error, PROPOSALS_MAX, site_id};
use crate::approval::Operation;
use crate::authz::Granted;
use crate::cbor::Value;
use crate::grant;
use crate::grant::hold::{self, Ack, Hold, Refusal, Settle, Settlement};
use crate::id::{Agent, Id, Principal};
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Journal, Store};
use crate::transition::{self, OperationId, Recovery};

impl<S: Store + Journal + Clone> Auth<S> {
    /// Takes the hold of the typed operation `operation` of `scope` under the identity `id`, until `deadline` after now,
    /// for an effect that commits in a store of the application. The route builds the operation from its own inputs. As
    /// [`Auth::execute`] does, one commit charges the cost of the operation to the budget of each permission, consumes the
    /// approval that it needs, and keeps the audit record, or the call asks the owner and refuses with
    /// [`Error::Waiting`]. An operation with no cost and no budget can hold too.
    ///
    /// Then commit the effect in the store of the application, in a transaction that checks [`Hold::deadline`] by its own
    /// clock with its bound, and keep the facts of the hold in its receipt. Then settle the hold with [`Auth::capture`] or
    /// [`Auth::void`], also after a crash: the hold stays open until then, and each revocation that covers it waits.
    ///
    /// Commit the effect only for a hold whose settlement is [`Settlement::Open`]. A repeated call for the same operation
    /// gives the hold of the first one with its current settlement, also when that hold took the last units or the
    /// approval. After a void the settlement is [`Settlement::Voided`], also when the void came before the hold. A lost
    /// reply is an unknown outcome: call it again, or look the hold up with [`Auth::hold_outcome`], and never hold again
    /// under another identity.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The work of [`Auth::execute`]. A repeated call adds one read.
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::execute`]. [`Error::Grant`] for each refusal of [`Granted::hold`]. [`Error::Transition`] with
    /// [`transition::Error::Voided`] after a void with no hold when the budget has no room.
    pub async fn hold(
        &self,
        scope: &mut Granted,
        id: &OperationId,
        operation: &Operation,
        deadline: Duration,
    ) -> Result<Hold, Error<<S as Store>::Error>> {
        // An executed operation and a hold never share an identity.
        let request = Value::Array(vec![Value::Text("hold"), Value::Bytes(operation.form())]);
        let mut taken = None;
        let propose = |scope: &Granted, id, request: Value<'_>, now| {
            let (proposal, hold) = scope.hold(id, request, deadline, now)?;
            taken = Some(hold);
            Ok::<_, grant::Error>(proposal)
        };
        let committed = self.perform(scope, id, operation, request, propose).await;
        match (committed, taken) {
            (Ok(receipt), Some(hold)) if receipt.is_first() => Ok(hold),
            // The void came before the hold, which thus counts nothing.
            (Err(Error::Transition(transition::Error::Voided)), Some(hold)) => {
                let settlement = Settlement::Voided;
                Ok(Hold { settlement, ..hold })
            }
            // An earlier call of the identity committed first, so the store gives the hold.
            (Ok(_), _) => Ok(self.hold_outcome(id).await?.ok_or(grant::Error::NoHold)?),
            (Err(refused), _) => Err(refused),
        }
    }

    /// Captures the hold of `operation` after the application committed its effect: the hold becomes a charge. Only the
    /// application captures, and the audit names its site and the operation. A capture after the deadline of the hold
    /// settles it too, such as after a crash of the application. A repeated capture gives the same hold.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One read and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] with [`grant::Error::NoHold`] when the store holds no hold of the operation, and with
    /// [`grant::Error::Settled`] after a void. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn capture(&self, operation: &OperationId) -> Result<Hold, Error<<S as Store>::Error>> {
        let captured = self.settle(operation, Settle::Capture).await?;
        Ok(captured.ok_or(grant::Error::NoHold)?)
    }

    /// Voids the hold of `operation` after the application committed `refusal`, so the operation can never commit: the
    /// void returns the amount to the budget. Only the application voids, and the audit names its site and the operation.
    /// A void after the deadline of the hold settles it too. A repeated void gives the same hold.
    ///
    /// Void each operation that the application refuses, also one whose hold it does not know, such as after a lost
    /// reply. When the store holds no hold of the operation, the void closes the operation identity and gives `None`: a
    /// late hold of the operation then counts nothing ([`hold::settle`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). Two reads and one commit, again for each charge of the window
    /// that commits first.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] with [`grant::Error::Settled`] after a capture, and with [`grant::Error::NoHold`] when an
    /// operation that is not a hold has the identity. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn void(
        &self,
        operation: &OperationId,
        refusal: Refusal,
    ) -> Result<Option<Hold>, Error<<S as Store>::Error>> {
        self.settle(operation, Settle::Void(refusal)).await
    }

    /// The hold of `operation`, with its settlement, or `None` when the store holds none: no hold was taken, its record
    /// ended after its settlement, or a restore lost it.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for a record with no valid form, and [`Error::Store`] if the read fails.
    pub async fn hold_outcome(&self, operation: &OperationId) -> Result<Option<Hold>, Error<<S as Store>::Error>> {
        Ok(hold::read(&mut self.store(), operation, self.limits()).await?)
    }

    /// The acknowledgement of the end or the change of the grant of `agent` by its owner, the account of `access`, or of
    /// the stop of each agent of the owner with `None`: [`Ack::Done`] when the application settled each hold that the
    /// change covers, or [`Ack::Pending`] with the open ones. A revocation and a stop give it at once, and this lookup
    /// gives it again, such as after a grant change.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of the grant, and the reads of [`Ack`].
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for a record with no valid form, and [`Error::Store`] if a read fails.
    pub async fn pending(&self, access: &Access, agent: Option<&Id<Agent>>) -> Result<Ack, Error<<S as Store>::Error>> {
        let owner = access.session().account();
        Ok(self
            .inner
            .grants
            .ack(&mut self.store(), owner, agent, self.now())
            .await?)
    }

    /// The acknowledgement of the current version of the authorization policy: each open hold of the site that checked
    /// an earlier version ([`Ack`]). After a policy change, show it to the administrator who made it.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`Ack`].
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, [`Error::Grant`] for a record with no valid form, and
    /// [`Error::Store`] if a read fails.
    pub async fn policy_pending(&self) -> Result<Ack, Error<<S as Store>::Error>> {
        let policy = self.authorization().await?.version().clone();
        let covers = |held: &hold::Held| held.hold.policy != policy;
        Ok(hold::ack(&mut self.store(), &hold::prefix(&[]), covers, self.now(), self.limits()).await?)
    }

    async fn settle(
        &self,
        operation: &OperationId,
        settle: Settle,
    ) -> Result<Option<Hold>, Error<<S as Store>::Error>> {
        let mut slot = self.slot().await?;
        for _ in 0..PROPOSALS_MAX {
            let (now, actor) = (self.now(), Principal::Workload(site_id()));
            let (store, _, random) = slot.parts();
            let settled = hold::settle(store, operation, settle.clone(), actor, now, random, self.limits());
            let (hold, proposal) = settled.await?;
            let Some(proposal) = proposal else {
                return Ok(hold);
            };
            match slot.commit(proposal, Plan::default(), now).await {
                // Another settlement or a charge of the window committed first, so the next pass reads them again.
                Err(Error::Outcome(Recovery::Restart)) => {}
                committed => return committed.map(|_| hold),
            }
        }
        Err(Error::Outcome(Recovery::Restart))
    }
}
