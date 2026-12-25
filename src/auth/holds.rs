//! The holds of a budget for an operation whose effect commits in a store of the application ([`crate::grant::hold`]).

use alloc::vec;
use core::time::Duration;

use super::{Auth, Error, site_id};
use crate::approval::{InstanceId, Operation};
use crate::authz::Granted;
use crate::cbor::Value;
use crate::grant;
use crate::grant::hold::{self, Ack, Hold, Refusal, Settle, Settlement};
use crate::id::{Agent, Id, Principal, Unit};
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Journal, Store};
use crate::transition::{self, OperationId, Outcome};

impl<S: Store + Journal + Clone> Auth<S> {
    /// Takes the hold of the cost `cost` in the smallest step of `unit` for the operation `operation` of `scope`, with
    /// the request `request` of the application, until `deadline` after now. It charges the budget of the permission
    /// ([`Granted::charge`]) and commits the hold ([`Granted::hold`]). Then commit the effect in the store of the
    /// application, in a transaction that checks [`Hold::deadline`] by its own clock with its bound, and keep the facts
    /// of the hold in its receipt. Then settle the hold with [`Auth::capture`] or [`Auth::void`], also after a crash: the
    /// hold stays open until then, and each revocation that covers it waits.
    ///
    /// `approval` is the instance that the agent names, with the typed operation that the application builds from its own
    /// inputs. The hold consumes the approval ([`Auth::approval_consume`]) when the operation needs one, and it refuses
    /// without one. The request of the hold then includes the typed operation, so its identity serves no other one.
    ///
    /// Commit the effect only for a hold whose settlement is [`Settlement::Open`]. A repeated call for the same request
    /// gives the hold of the first one with its current settlement, also when that hold took the last units or the
    /// approval. After a void the settlement is [`Settlement::Voided`], also when the void came before the hold. A lost
    /// reply is an unknown outcome: call it again, or look the hold up with [`Auth::hold_outcome`], and never hold again
    /// under another identity.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The read of [`Granted::charge`], one commit, and one read. An
    /// approval adds the read of [`Auth::approval_consume`].
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for each refusal of [`Granted::charge`] and [`Granted::hold`], such as [`grant::Error::Spent`].
    /// [`Error::Approval`] for each refusal of [`Auth::approval_consume`], such as the approval of another operation.
    /// [`Error::Transition`] with [`transition::Error::Reuse`] when another request has the identity, and with
    /// [`transition::Error::Voided`] after a void with no hold when the budget has no room. The errors of [`Auth::slot`]
    /// and [`Slot::commit`](super::Slot::commit), such as a conflict with a concurrent operation of the window.
    /// [`Error::Store`] if a read fails.
    #[expect(clippy::too_many_arguments, reason = "each argument is one fact of the hold")]
    pub async fn hold(
        &self,
        scope: &mut Granted,
        operation: OperationId,
        request: Value<'_>,
        unit: &Id<Unit>,
        cost: u64,
        deadline: Duration,
        approval: Option<(&InstanceId, &Operation)>,
    ) -> Result<Hold, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut checked = self.charge(scope, unit, cost).await;
        let mut request = request;
        if let Some((instance, approved)) = approval {
            request = Value::Array(vec![request, Value::Bytes(approved.form())]);
            if checked.is_ok() && scope.needs_approval() {
                checked = self.approval_consume(scope, instance, approved).await;
            }
        }
        match checked.and_then(|()| Ok(scope.hold(operation.clone(), request.clone(), deadline, now)?)) {
            Ok((proposal, hold)) => {
                let committed = self.take(None, now).await?.commit(proposal, Plan::default(), now).await;
                // The void came before the hold, which thus counts nothing.
                if matches!(committed, Err(Error::Transition(transition::Error::Voided))) {
                    let settlement = Settlement::Voided;
                    return Ok(Hold { settlement, ..hold });
                }
                committed?;
            }
            // The first hold of a repeated call can have taken the last units or the approval. It committed before the
            // read that refused, so a lookup after the refusal finds it, also when the two calls ran at the same time.
            Err(refused @ (Error::Grant(_) | Error::Approval(_))) => {
                let first = self.store().outcome(&operation).await.map_err(Error::Store)?;
                let repeated = scope.proposal(operation.clone(), scope.action().clone(), request, now)?;
                if let Outcome::Refused(error) = first.ok_or(refused)?.answer(repeated.operation()) {
                    return Err(Error::Transition(error));
                }
            }
            Err(error) => return Err(error),
        }
        // An earlier call of the identity can have committed first, so the store gives the hold.
        Ok(self.hold_outcome(&operation).await?.ok_or(grant::Error::NoHold)?)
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
