//! The holds of a budget for an operation whose effect commits in a store of the application ([`crate::grant::hold`]).

use core::time::Duration;

use super::{Auth, Error, site_id};
use crate::authz::Granted;
use crate::cbor::Value;
use crate::grant;
use crate::grant::hold::{self, Ack, Hold, Refusal, Settle, Settlement};
use crate::id::{Agent, Id, Principal};
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Journal, Store};
use crate::transition::{self, OperationId};

impl<S: Store + Journal + Clone> Auth<S> {
    /// Takes the hold of the budget of the operation `operation` of `scope`, with the request `request` of the
    /// application, until `deadline` after now ([`Granted::hold`]). Charge the cost first ([`Auth::charge`]), and
    /// consume an approval that the cost needs, as for an operation that commits here. Then commit the effect in the
    /// store of the application only before [`Hold::deadline`], by its own clock with its bound, and keep the facts of
    /// the hold in its receipt: the record of the hold ends with the window of the budget. Then settle the hold with
    /// [`Auth::capture`] or [`Auth::void`].
    ///
    /// Commit the effect only for a hold whose settlement is [`Settlement::Open`]. A repeated call gives the hold of the
    /// first one with its current settlement, and after a void the settlement is [`Settlement::Voided`], also when the
    /// void came before the hold. A lost reply is an unknown outcome: look the hold up with [`Auth::hold_outcome`], and
    /// never hold again under another identity.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One commit and one read.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for each refusal of [`Granted::hold`], such as [`grant::Error::HoldDeadline`]. The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit), such as a conflict with a concurrent operation of the
    /// window, and [`transition::Error::Reuse`] when another request has the identity. [`Error::Store`] if the read
    /// fails.
    pub async fn hold(
        &self,
        scope: &Granted,
        operation: OperationId,
        request: Value<'_>,
        deadline: Duration,
    ) -> Result<Hold, Error<<S as Store>::Error>> {
        let now = self.now();
        let (proposal, hold) = scope.hold(operation, request, deadline, now)?;
        let committed = self.take(None, now).await?.commit(proposal, Plan::default(), now).await;
        match committed {
            // An earlier call of the identity can have committed first, so the store gives the hold.
            Ok(_) => Ok(self.hold_outcome(&hold.operation).await?.ok_or(grant::Error::NoHold)?),
            // The void came before the hold, which thus counts nothing.
            Err(Error::Transition(transition::Error::Voided)) => Ok(Hold {
                settlement: Settlement::Voided,
                ..hold
            }),
            Err(error) => Err(error),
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
    /// [`grant::Error::Settled`] after a void. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit),
    /// such as a conflict with a concurrent void.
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
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). Two reads and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] with [`grant::Error::Settled`] after a capture, and with [`grant::Error::NoHold`] when an
    /// operation that is not a hold has the identity. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit), such as a conflict with the hold or a charge of the window at the same time.
    pub async fn void(
        &self,
        operation: &OperationId,
        refusal: Refusal,
    ) -> Result<Option<Hold>, Error<<S as Store>::Error>> {
        self.settle(operation, Settle::Void(refusal)).await
    }

    /// The hold of `operation`, with its settlement, or `None` when the store holds none: no hold was taken, or the
    /// window of its budget ended.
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
    /// the stop of each agent of the owner with `None` ([`Ack`]): [`Ack::Done`], or each open hold that the change
    /// covers and the time until which a covered effect can still commit. A revocation and a stop give it at once, and
    /// this lookup gives it again, such as after a grant change.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of the grant, one range read of at most
    /// [`PENDING_MAX`](crate::grant::PENDING_MAX) entries, and the read of the replay floor.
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
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One range read of at most
    /// [`PENDING_MAX`](crate::grant::PENDING_MAX) entries, and the read of the replay floor.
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
        let now = self.now();
        let actor = Principal::Workload(site_id());
        let (hold, proposal) = hold::settle(&mut self.store(), operation, settle, actor, now, self.limits()).await?;
        if let Some(proposal) = proposal {
            let mut slot = self.take(None, now).await?;
            slot.commit(proposal, Plan::default(), now).await?;
        }
        Ok(hold)
    }
}
