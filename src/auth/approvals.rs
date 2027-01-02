//! The operation approvals of an [`Auth`] ([`crate::approval`]): the operation of an agent, which asks for its approval
//! and consumes it, the review, the passkey approval, and the denial of its owner, and the status of an instance. The
//! grant requests of agents share the slots and the denial.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;

use super::{Auth, Error, PROPOSALS_MAX, Slot};
use crate::account::{FRESH_MAX, Fresh};
use crate::approval::{
    self, Approvals, Approved, Ask, Asked, Instance, InstanceId, Operation, Set, Status, Type, Waiting,
};
use crate::authz::Granted;
use crate::cbor::Value;
use crate::grant::{self, Draft, Grant, Permission};
use crate::id::{Id, OperationType};
use crate::passkey::Assertion;
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Journal, Store};
use crate::time::Reading;
use crate::transition::{OperationId, Proposal, Receipt, Recovery};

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
    /// [`Error::NoPolicy`] with no authorization policy. [`Error::Overload`] also when the passkey of `assertion` has no
    /// place left, as in [`Auth::sign_in`]. [`Error::Approval`] for each refusal of [`Approvals::approve`], and with
    /// [`approval::Error::Owner`] for a session of another account than the owner. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn approval_approve(
        &self,
        access: &Access,
        set: &Set,
        assertion: &Assertion,
    ) -> Result<Vec<Approved>, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let now = self.now();
        let mut slot = self.take(Some(assertion.id()), now).await?;
        let (store, driver, random) = slot.parts();
        let approvals = self.approvals();
        let approve = approvals.approve(store, &self.inner.rp, set, assertion, policy, now, random, driver);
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
    /// `access`, with the reason `reason` for the agent or with none. It ends each one that is still pending and frees its
    /// slots, and each new request of the agent refuses until the end of [`COOL_DOWN`](approval::COOL_DOWN). The next status
    /// read of the agent gives [`Status::Denied`] with the reason.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of [`Approvals::deny`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::deny`], such as [`approval::Error::Owner`] for a session of
    /// another account than the owner, [`approval::Error::Instance`] for an instance that an approval ended, and
    /// [`approval::Error::Reason`] for a reason that fails the text check. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn approval_deny(
        &self,
        access: &Access,
        ids: &[InstanceId],
        reason: Option<&str>,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let owner = access.session().account();
        let approvals = self.approvals();
        let deny = approvals.deny(store, owner, ids, reason, now, random);
        let (mut proposal, plan) = deny.await?;
        proposal.client = Some(access.session().client());
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The grant request `ask` of an agent with no credential ([`Approvals::ask`]), after its commit. Send its owner to
    /// [`Self::approval_page`]. The agent reads the outcome with [`Auth::approval_status`]. After an approval, it asks for a
    /// credential.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks and reads of [`Approvals::ask`] and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::ask`], such as [`approval::Error::Reason`] for a reason that
    /// fails the text check, [`approval::Error::Pending`] for an agent that holds its share of the slots, and
    /// [`approval::Error::CoolDown`] after a denial. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn grant_request(&self, ask: &Ask<'_>) -> Result<Asked, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, ..) = slot.parts();
        let (proposal, plan, asked) = self.approvals().ask(store, *ask, now).await?;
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

    /// The status of the instance or the grant request `id`, for the agent that waits for its owner
    /// ([`Approvals::status`]).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of [`Approvals::status`].
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] for each refusal of [`Approvals::status`], such as [`approval::Error::Instance`] for a request
    /// that ended. [`Error::Store`] if the read fails.
    pub async fn approval_status(&self, id: &InstanceId) -> Result<Status, Error<<S as Store>::Error>> {
        Ok(self.approvals().status(&mut self.store(), id, self.now()).await?)
    }

    /// Executes the typed operation `operation` of `scope` once, under the identity `id`. The route builds the operation
    /// from its own inputs. One commit charges the cost of the operation to the budget of each permission, consumes the
    /// approval that the operation needs, and keeps the audit record.
    ///
    /// When the operation needs an approval and has none, the call asks the owner and refuses with [`Error::Waiting`].
    /// Answer the agent with it. In the time [`APPROVAL_LIFETIME`](approval::APPROVAL_LIFETIME) after the approval, the agent
    /// sends the same request again.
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
    /// Operations at the same time each pay while the budget has room. The operations of one owner grant on this server take
    /// turns. When an operation of another server changed the budget first, the call reads the budget again and proposes
    /// again. That conflict committed nothing. A lost reply is an unknown outcome, and the call repeats nothing.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The read of [`Granted::charge`], and one commit. An approval adds
    /// the read of [`Approvals::consume`]. Each conflict with another operation adds the same reads and one commit. A refusal
    /// adds one read, and a request to the owner adds the reads and the commit of [`Approvals::request`], again after each
    /// conflict.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for each refusal of [`Granted::charge`], such as [`grant::Error::Spent`]. [`Error::Waiting`] for an
    /// operation that has no approval yet. [`Error::Approval`] for each other refusal of [`Approvals::consume`] and
    /// [`Approvals::request`], such as [`approval::Error::Denied`]. [`Error::Transition`] with
    /// [`Error::Reuse`](crate::transition::Error::Reuse) when another operation has the identity, and with
    /// [`Error::Cost`](crate::transition::Error::Cost) for a permission with a budget and a type with no cost field. The
    /// errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit), such as a conflict with a change of the grant.
    /// [`Error::Store`] if a read fails.
    pub async fn execute(
        &self,
        scope: &mut Granted,
        id: &OperationId,
        operation: &Operation,
    ) -> Result<Receipt, Error<<S as Store>::Error>> {
        let request = Value::Bytes(operation.form());
        self.perform(scope, id, operation, request, Granted::propose).await
    }

    /// Commits the operation `id` of `scope` once, with the proposal that `propose` makes of the request `request`, the
    /// charge of the cost of `operation`, and the approval that it needs. It gives the receipt of the first commit, or it
    /// asks the owner to approve `operation` ([`Self::ask`]).
    pub(super) async fn perform<E>(
        &self,
        scope: &mut Granted,
        id: &OperationId,
        operation: &Operation,
        request: Value<'_>,
        mut propose: impl FnMut(&Granted, OperationId, Value<'_>, Reading) -> Result<Proposal, E>,
    ) -> Result<Receipt, Error<<S as Store>::Error>>
    where
        Error<<S as Store>::Error>: From<E>,
    {
        let share = Some(scope.root().as_bytes());
        let mut slot = self.queue(share, scope.turn(), self.now()).await?;
        let mut refused: Option<(Granted, _)> = None;
        for _ in 0..PROPOSALS_MAX {
            let now = self.now();
            let checked = async {
                let (store, ..) = slot.parts();
                scope.clear();
                if let Some((unit, cost)) = operation.cost() {
                    scope.charge(store, unit, cost, now).await?;
                }
                if scope.needs_approval() {
                    self.approvals().consume(store, scope, operation, now).await?;
                }
                Ok(propose(scope, id.clone(), request.clone(), now)?)
            };
            let proposal = match checked.await {
                Ok(proposal) => proposal,
                Err(error) => {
                    // The first commit of the operation can have taken the last units or the approval.
                    if let Some(first) = slot.parts().0.outcome(id).await.map_err(Error::Store)? {
                        let repeated = scope.proposal(id.clone(), None, request, now)?;
                        return Ok(first.answer(repeated.operation())?);
                    }
                    return Err(self.ask(&mut slot, scope, operation, error).await);
                }
            };
            // The budget and the approval did not change, so the conflict is on another record of the check.
            if let Some((before, error)) = refused.take()
                && before == *scope
            {
                return Err(error);
            }
            match slot.commit(proposal, Plan::default(), now).await {
                Err(error) if error.restarts() => refused = Some((scope.clone(), error)),
                committed => return committed,
            }
        }
        Err(Error::Outcome(Recovery::Restart))
    }

    /// [`Error::Waiting`] after a request in `slot` to the owner of `scope` for the approval of `operation`, when `refused`
    /// says that no approval of it is usable. It gives each other error of the request, or `refused`.
    pub(super) async fn ask(
        &self,
        slot: &mut Slot<'_, S>,
        scope: &Granted,
        operation: &Operation,
        refused: Error<<S as Store>::Error>,
    ) -> Error<<S as Store>::Error> {
        use approval::Error::{Approval, Denied, Expired};
        if !matches!(refused, Error::Approval(Approval | Expired | Denied(_))) {
            return refused;
        }
        let approvals = self.approvals();
        // Each conflict with another request of the owner took one slot.
        for _ in 0..approval::OWNER_PENDING_MAX {
            let asked = async {
                let now = self.now();
                let (store, _, random) = slot.parts();
                let (proposed, instance) = approvals.request(store, scope, operation, now, random).await?;
                if let Some((proposal, plan)) = proposed {
                    slot.commit(proposal, plan, now).await?;
                }
                Ok(Waiting {
                    instance: instance.id,
                    expires: instance.expires,
                    page: format!("{}?instance={}", self.approval_page(), instance.id.text()),
                })
            };
            let asked: Result<Waiting, Error<_>> = asked.await;
            match asked {
                Ok(waiting) => return Error::Waiting(Box::new(waiting)),
                // Nothing committed.
                Err(error) if error.restarts() => {}
                Err(error) => return error,
            }
        }
        Error::Outcome(Recovery::Restart)
    }
}
