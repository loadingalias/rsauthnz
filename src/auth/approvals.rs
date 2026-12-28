//! The operation approvals of an [`Auth`] ([`crate::approval`]): the request of an agent for the approval of one
//! operation, the review, the passkey approval, and the denial of its owner, the status of an instance, and the
//! consumption of the approval with the operation. The grant requests of agents share the slots and the denial.

use alloc::vec::Vec;

use super::{Auth, Error};
use crate::account::{FRESH_MAX, Fresh};
use crate::approval::{
    self, Approvals, Approved, Ask, Asked, Instance, InstanceId, LIFETIME_MAX, Operation, Set, Status, Type,
};
use crate::authz::Granted;
use crate::cbor::Value;
use crate::grant::{self, Draft, Grant, Permission};
use crate::id::{Id, OperationType};
use crate::passkey::Assertion;
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Journal, Store};
use crate::transition::{self, OperationId, Receipt};

impl<S: Store + Journal + Clone> Auth<S> {
    /// The approvals of the grants of the `Auth`.
    pub(super) fn approvals(&self) -> Approvals {
        Approvals::new(self.inner.grants.clone())
    }

    /// The declared type `id` at `version` ([`Builder::operation`](super::Builder::operation)). A request of an agent
    /// names it, and the route that executes an operation builds the operation with it ([`Operation::new`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). A search of the declared types.
    ///
    /// # Errors
    ///
    /// [`approval::Error::Type`] if no declared type has the identifier and the version.
    pub fn operation_type(&self, id: &Id<OperationType>, version: u64) -> Result<&Type, approval::Error> {
        let mut declared = self.inner.operations.iter();
        let found = declared.find(|declared| declared.id() == id && declared.version() == version);
        found.ok_or(approval::Error::Type)
    }

    /// The operation of the canonical form `form` ([`Operation::form`]) of a declared type, such as the one that a backend
    /// in another process executes.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The search of [`Self::operation_type`], and one decoding.
    ///
    /// # Errors
    ///
    /// [`approval::Error::Type`] for bytes that are not the form of an operation of a type that the site declares with the
    /// same version and the same descriptor.
    pub fn operation(&self, form: &[u8]) -> Result<Operation, approval::Error> {
        let declared = |id, version| self.operation_type(&id, version).ok().cloned();
        Operation::parse(form, declared).ok_or(approval::Error::Type)
    }

    /// The address of the approval page ([`Builder::approval_page`](super::Builder::approval_page)). The owner opens it
    /// with `?instance=` and the text of the identity of an instance, and `&instance=` for each other one of a set, or
    /// with `?request=` and the text of the identity of a grant request.
    #[must_use]
    pub fn approval_page(&self) -> &str {
        &self.inner.page
    }

    /// A pending instance of the approval of the typed operation `operation` of `scope`, the checked request of an agent
    /// for an operation that needs an approval. For a permission with a budget, the cost is the value of the cost field
    /// of the operation. It ends after [`LIFETIME_MAX`], or at the end of the scope. It gives the instance after its
    /// commit: send its owner to [`Self::approval_page`].
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks and reads of [`Approvals::request`] and one
    /// commit.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::request`], such as [`approval::Error::NotRequired`] for an
    /// operation that needs no approval, [`approval::Error::Pending`] for an agent that holds
    /// [`PENDING_MAX`](approval::PENDING_MAX) instances, [`approval::Error::OwnerPending`] for an owner that holds
    /// [`OWNER_PENDING_MAX`](approval::OWNER_PENDING_MAX), and [`approval::Error::CoolDown`] after a denial. [`Error::Store`]
    /// if a read fails. The errors of [`Auth::slot`]
    /// and [`Slot::commit`](super::Slot::commit).
    pub async fn approval_request(
        &self,
        scope: &Granted,
        operation: &Operation,
    ) -> Result<Instance, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let approvals = self.approvals();
        let request = approvals.request(store, scope, operation, LIFETIME_MAX, now, random);
        let (proposal, plan, instance) = request.await?;
        slot.commit(proposal, plan, now).await?;
        Ok(instance)
    }

    /// What waits for the decision of the account of `access`: the pending instances and the pending grant requests of its
    /// agents, each in the order of its end ([`Approvals::list`]).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The two reads of [`Approvals::list`].
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for a record with no valid form, and [`Error::Store`] if a read fails.
    pub async fn approval_list(
        &self,
        access: &Access,
    ) -> Result<(Vec<Instance>, Vec<Asked>), Error<<S as Store>::Error>> {
        let owner = access.session().account();
        Ok(self.approvals().list(&mut self.store(), owner, self.now()).await?)
    }

    /// The pending instances `ids` of one agent for the review of their owner, the account of `access`, and their set
    /// ([`Approvals::review`]). Show the card of each operation: the title of its type, and each field with its label
    /// and its value. Then ask for a passkey assertion with user verification over `set.challenge()`, and give
    /// `set.text()` to the approval.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read of each instance.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] with [`approval::Error::Owner`] for a session of another account, and each refusal of
    /// [`Approvals::review`], such as [`approval::Error::Set`] for more than [`PENDING_MAX`](approval::PENDING_MAX)
    /// instances. [`Error::Store`] if a read fails.
    pub async fn approval_review(
        &self,
        access: &Access,
        ids: &[InstanceId],
    ) -> Result<(Vec<Instance>, Set), Error<<S as Store>::Error>> {
        let (instances, set) = self.approvals().review(&mut self.store(), ids, self.now()).await?;
        let account = access.session().account();
        let owner = instances.iter().all(|instance| instance.request.owner == *account);
        owner.ok_or(Error::Approval(approval::Error::Owner))?;
        Ok((instances, set))
    }

    /// The approval of the set `set` of pending instances of one agent by its owner, the account of `access`, with the
    /// passkey assertion `assertion` over its challenge, with user verification. It gives the receipt of each approved
    /// instance after its commit. An instance of the set that ended gets none.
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
        set: &Set,
        assertion: &Assertion,
    ) -> Result<Vec<Approved>, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let now = self.now();
        // The verification takes a place of its passkey, so a flood of one passkey leaves places for each other one.
        let mut slot = self.take(Some(assertion.id()), now).await?;
        let (store, driver, _) = slot.parts();
        let approvals = self.approvals();
        let approve = approvals.approve(store, &self.inner.rp, set, assertion, policy, now, driver);
        let (mut proposal, plan, approved) = approve.await?;
        proposal.client = Some(access.session().client());
        let account = access.session().account();
        let owner = approved
            .iter()
            .all(|receipt| receipt.instance.request.owner == *account);
        owner.ok_or(Error::Approval(approval::Error::Owner))?;
        slot.commit(proposal, plan, now).await?;
        Ok(approved)
    }

    /// The denial of the pending instances or grant requests `ids` of one agent by their owner, the account of
    /// `access`. It ends each one that is still pending and frees its slots, and each new request of the agent refuses
    /// until the end of [`COOL_DOWN`](approval::COOL_DOWN). The next status read of the agent gives
    /// [`approval::Error::Denied`].
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of [`Approvals::deny`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::deny`], such as [`approval::Error::Owner`] for a session of
    /// another account than the owner, and [`approval::Error::Instance`] for an instance that an approval ended. The
    /// errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn approval_deny(&self, access: &Access, ids: &[InstanceId]) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, _) = slot.parts();
        let owner = access.session().account();
        let (mut proposal, plan) = self.approvals().deny(store, owner, ids, now).await?;
        proposal.client = Some(access.session().client());
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The grant request `ask` of an agent with no credential ([`Approvals::ask`]), after its commit. Send its owner to
    /// [`Self::approval_page`]. The agent reads the outcome with [`Auth::grant_request_status`].
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks and reads of [`Approvals::ask`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::ask`], such as [`approval::Error::Reason`] for a reason that
    /// fails the text check, [`approval::Error::Pending`] for an agent that holds each slot, and
    /// [`approval::Error::CoolDown`] after a denial. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn grant_request(&self, ask: &Ask<'_>) -> Result<Asked, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let (proposal, plan, asked) = self.approvals().ask(store, *ask, now, random).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(asked)
    }

    /// The pending grant request `id` for the review of its owner, the account of `access`, and the permissions of the
    /// request that the owner holds now. An approval grants only those. Show the others as the part that the owner
    /// cannot grant.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed reads, and one policy decision for each permission.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy. [`Error::Approval`] with [`approval::Error::Owner`] for a session
    /// of another account, and each refusal of [`Approvals::asked`]. [`Error::Grant`] for a decision over its bounds.
    /// [`Error::Store`] if a read fails.
    pub async fn grant_request_review(
        &self,
        access: &Access,
        id: &InstanceId,
    ) -> Result<(Asked, Vec<Permission>), Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let (now, mut store) = (self.now(), self.store());
        let asked = self.approvals().asked(&mut store, id, now).await?;
        let owner = asked.owner == *access.session().account();
        owner.ok_or(Error::Approval(approval::Error::Owner))?;
        let held = self
            .inner
            .grants
            .permitted(&mut store, &asked.owner, &asked.draft(), policy, now)
            .await;
        let held = match held {
            Ok((held, _)) => held,
            Err(grant::Failure::Refused(grant::Error::Authority)) => Vec::new(),
            Err(failure) => return Err(failure.into()),
        };
        Ok((asked, held))
    }

    /// The approval of the grant request `id` by its owner, the account of `access`, with a fresh user verification:
    /// the grant `draft`, or the request with no `draft`. It gives the grant after its commit
    /// ([`Approvals::grant_asked`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of [`Approvals::grant_asked`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, and [`Error::Account`] with no fresh user verification.
    /// [`Error::Approval`] for each refusal of [`Approvals::grant_asked`], such as [`approval::Error::Wider`] for a grant
    /// that names more than the request. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn grant_request_approve(
        &self,
        access: &Access,
        id: &InstanceId,
        draft: Option<&Draft<'_>>,
    ) -> Result<Grant, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let approvals = self.approvals();
        let approve = approvals.grant_asked(store, &fresh, id, draft, policy, now, random, driver);
        let (proposal, plan, grant) = approve.await?;
        slot.commit(proposal, plan, now).await?;
        Ok(grant)
    }

    /// The status of the grant request `id`, for the agent that waits ([`Approvals::ask_status`]):
    /// [`Status::Approved`] after the approval of its owner. Then ask for a credential.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::ask_status`], such as [`approval::Error::Denied`].
    /// [`Error::Store`] if the read fails.
    pub async fn grant_request_status(&self, id: &InstanceId) -> Result<Status, Error<<S as Store>::Error>> {
        Ok(self.approvals().ask_status(&mut self.store(), id, self.now()).await?)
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

    /// Executes the typed operation `operation` of `scope` once, under the identity `id`. The route builds the operation
    /// from its own inputs, and `approval` is the instance that the agent names. One commit charges the cost of the
    /// operation to the budget of the permission, consumes the approval, and keeps the audit record. It gives `None` for
    /// an operation that needs the approval of the owner and names no instance: ask the owner
    /// ([`Auth::approval_request`]).
    ///
    /// The same operation under the same identity gives the receipt of the first commit, also when that commit took the
    /// last units of the budget or the approval. So after a lost answer the agent sends the same operation again, and
    /// the owner approves it once.
    ///
    /// Run the effect after the commit. Give `id` to the service of the effect as its idempotency key, and run it for
    /// each receipt: then a crash or a lost answer never loses it or repeats it. With no such service, run it only when
    /// [`Receipt::is_first`] is `true`: then it runs at most one time. For an effect in a store of the application, use
    /// [`Auth::hold`].
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of [`Auth::charge`] and [`Auth::approval_consume`],
    /// and one commit. A refusal adds one read.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for each refusal of [`Auth::charge`], such as [`grant::Error::Spent`]. [`Error::Approval`] for each
    /// refusal of [`Auth::approval_consume`], such as the approval of another operation. [`Error::Transition`] with
    /// [`transition::Error::Reuse`] when another operation has the identity, and with [`transition::Error::Cost`] for a
    /// permission with a budget and a type with no cost field. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit), such as a conflict with a concurrent operation of the window.
    /// [`Error::Store`] if a read fails.
    pub async fn execute(
        &self,
        scope: &mut Granted,
        id: &OperationId,
        operation: &Operation,
        approval: Option<&InstanceId>,
    ) -> Result<Option<Receipt>, Error<<S as Store>::Error>> {
        let request = Value::Bytes(operation.form());
        let mut checked = match operation.cost() {
            Some((unit, cost)) => self.charge(scope, unit, cost).await,
            None => Ok(()),
        };
        if let Some(instance) = approval
            && checked.is_ok()
            && scope.needs_approval()
        {
            checked = self.approval_consume(scope, instance, operation).await;
        }
        // The first call can have taken the last units or the approval, so a refusal looks for its receipt.
        if checked.is_err() || scope.ready() == Err(transition::Error::Approval) {
            return match self.first_receipt(scope, id, request).await? {
                None => checked.map(|()| None),
                receipt => Ok(receipt),
            };
        }
        let now = self.now();
        let proposal = scope.propose(id.clone(), request, now)?;
        let mut slot = self.take(None, now).await?;
        slot.commit(proposal, Plan::default(), now).await.map(Some)
    }

    /// The receipt of the first commit of the operation `id` of `scope` with the request `request`, or `None` when none
    /// committed. It refuses when the store keeps another request under the identity.
    pub(super) async fn first_receipt(
        &self,
        scope: &Granted,
        id: &OperationId,
        request: Value<'_>,
    ) -> Result<Option<Receipt>, Error<<S as Store>::Error>> {
        let Some(first) = self.store().outcome(id).await.map_err(Error::Store)? else {
            return Ok(None);
        };
        let repeated = scope.proposal(id.clone(), scope.action().clone(), request, self.now())?;
        Ok(Some(first.answer(repeated.operation())?))
    }

    /// Consumes the approval of the instance `id` with the operation of `scope`, whose typed operation `operation` the
    /// route builds from its own inputs ([`Approvals::consume`]). For an operation with no other change,
    /// [`Auth::execute`] does each of these steps. For a permission with a budget, charge the cost of the operation first
    /// ([`Operation::cost`], [`Auth::charge`]). Then propose the operation with [`Granted::propose`], add its changes, and
    /// commit it on a slot ([`Auth::slot`]): the approval and the operation commit together or not at all.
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
        operation: &Operation,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let (approvals, mut store) = (self.approvals(), self.store());
        Ok(approvals.consume(&mut store, scope, id, operation, self.now()).await?)
    }
}
