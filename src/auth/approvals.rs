//! The operation approvals of an [`Auth`] ([`crate::approval`]): the request of an agent for the approval of one
//! operation, the review and the passkey approval of its owner, the status of an instance, and the consumption of the
//! approval with the operation.

use super::{Auth, Error};
use crate::approval::{self, Approvals, Approved, Instance, InstanceId, LIFETIME_MAX, Status};
use crate::authz::Granted;
use crate::passkey::Assertion;
use crate::session::Access;
use crate::store::{Journal, Store};

impl<S: Store + Journal + Clone> Auth<S> {
    /// The approvals of the grants of the `Auth`.
    fn approvals(&self) -> Approvals {
        Approvals::new(self.inner.grants.clone())
    }

    /// A pending instance of the approval of the operation of `scope`, the checked request of an agent for an operation
    /// that needs an approval, with the canonical description `description` and the cost `cost` that the agent states
    /// for a permission with a budget. It ends after [`LIFETIME_MAX`], or at the end of the scope. It gives the instance
    /// after its commit: send its owner to the approval page with `instance.id.text()`.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks and reads of [`Approvals::request`] and one
    /// commit.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::request`], such as [`approval::Error::NotRequired`] for an
    /// operation that needs no approval, and [`approval::Error::Pending`] for an agent that holds
    /// [`PENDING_MAX`](approval::PENDING_MAX) instances. [`Error::Store`] if a read fails. The errors of [`Auth::slot`]
    /// and [`Slot::commit`](super::Slot::commit).
    pub async fn approval_request(
        &self,
        scope: &Granted,
        description: &[u8],
        cost: Option<u64>,
    ) -> Result<Instance, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let approvals = self.approvals();
        let request = approvals.request(store, scope, description, cost, LIFETIME_MAX, now, random);
        let (proposal, plan, instance) = request.await?;
        slot.commit(proposal, plan, now).await?;
        Ok(instance)
    }

    /// The pending instance `id` for the review of its owner, the account of `access`. Show the description in full,
    /// and ask for a passkey assertion with user verification over `instance.challenge()`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] with [`approval::Error::Owner`] for a session of another account, and each refusal of
    /// [`Approvals::instance`]. [`Error::Store`] if the read fails.
    pub async fn approval_review(
        &self,
        access: &Access,
        id: &InstanceId,
    ) -> Result<Instance, Error<<S as Store>::Error>> {
        let instance = self.approvals().instance(&mut self.store(), id, self.now()).await?;
        let owner = instance.request.owner == *access.session().account();
        owner.ok_or(Error::Approval(approval::Error::Owner))?;
        Ok(instance)
    }

    /// The approval of the pending instance `id` by its owner, the account of `access`, with the passkey assertion
    /// `assertion` over its challenge, with user verification. It gives the receipt after its commit.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks of [`Approvals::approve`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy. [`Error::Overload`] also when the passkey of `assertion` holds
    /// [`Admission::share_max`](super::Admission::share_max) places, as in [`Auth::sign_in`]. [`Error::Approval`] for
    /// each refusal of [`Approvals::approve`], and with [`approval::Error::Owner`] for a session of another account
    /// than the owner. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn approval_approve(
        &self,
        access: &Access,
        id: &InstanceId,
        assertion: &Assertion,
    ) -> Result<Approved, Error<<S as Store>::Error>> {
        let policy = self.authorization()?;
        let now = self.now();
        // The verification takes a place of its passkey, so a flood of one passkey leaves places for each other one.
        let mut slot = self.take(Some(assertion.id()), now).await?;
        let (store, driver, _) = slot.parts();
        let approvals = self.approvals();
        let approve = approvals.approve(store, &self.inner.rp, id, assertion, policy, now, driver);
        let (proposal, plan, approved) = approve.await?;
        let owner = approved.instance.request.owner == *access.session().account();
        owner.ok_or(Error::Approval(approval::Error::Owner))?;
        slot.commit(proposal, plan, now).await?;
        Ok(approved)
    }

    /// The status of the instance `id`, for the agent that waits for the approval of its owner
    /// ([`Approvals::status`]).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`Approvals::status`].
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::status`], such as [`approval::Error::Instance`] for an
    /// instance that ended. [`Error::Store`] if a read fails.
    pub async fn approval_status(&self, id: &InstanceId) -> Result<Status, Error<<S as Store>::Error>> {
        Ok(self.approvals().status(&mut self.store(), id, self.now()).await?)
    }

    /// Consumes the approval of the instance `id` with the operation of `scope`, whose canonical description is
    /// `description` ([`Approvals::consume`]). For a permission with a budget, charge the cost first
    /// ([`Auth::charge`]). Then propose the operation with [`Granted::propose`], add its changes, and commit it on a
    /// slot ([`Auth::slot`]): the approval and the operation commit together or not at all.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of [`Approvals::consume`].
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::consume`], such as [`approval::Error::Operation`] for an
    /// operation that is not the approved one. [`Error::Store`] if the read fails.
    pub async fn approval_consume(
        &self,
        scope: &mut Granted,
        id: &InstanceId,
        description: &[u8],
    ) -> Result<(), Error<<S as Store>::Error>> {
        let (approvals, mut store) = (self.approvals(), self.store());
        Ok(approvals
            .consume(&mut store, scope, id, description, self.now())
            .await?)
    }
}
