//! The agents of an [`Auth`]: their enrollment, the grants of their owners, their credentials, the bearer bridge for
//! OAuth clients, and the check of the request of an agent. Each request of the application that needs its authority
//! asks the authorization policy ([`Builder::authorization`](super::Builder::authorization)), and the issuer key
//! ([`Builder::issuer`](super::Builder::issuer)) signs each credential and token.

use alloc::string::String;
use alloc::sync::Arc;
use core::time::Duration;
use std::sync::PoisonError;

use super::documents::Lookup;
use super::{Auth, Error, issuer, manage};
use crate::account::{FRESH_MAX, Fresh};
use crate::agent::{
    self, Child, ChildEnd, DeviceCode, Enrollment, Finish, FirstGrant, Identity, Loopback, Pairing, Platform,
    RedirectCode, Request, Rotation, Standing, Started, Status, UserCode,
};
use crate::authz::{self, Granted};
use crate::bridge::{self, Authorization, Bridge, Token};
use crate::credential::Released;
use crate::evidence::Evidence;
use crate::grant::{self, Ack, Decided, Draft, Grant, Page, Permission};
use crate::httpsig;
use crate::id::{Action, Agent, Id, Resource, Unit};
use crate::jose::dpop;
use crate::limits::SignatureBudget;
use crate::session::Access;
use crate::session_binding::{Challenge, Connection, Session};
use crate::store::{self, Journal, Store};
use crate::time::Reading;
use crate::transition::{Key, OperationId, Outcome, Recover as _, Recovery};
use rscrypto::SecretString;

impl<S: Store + Journal + Clone> Auth<S> {
    /// A new enrollment request of an agent, from `enrollment`: its key, its name, the loopback address of a local
    /// agent, and the workload of a hosted agent. It gives the request, with the user code that the agent puts into the
    /// address of the approval page, and the device code that only the agent keeps. A request with no loopback address
    /// and no workload is the agent-shown code, which needs [`Builder::remote_agents`](super::Builder::remote_agents): a
    /// code that an agent shows lets an attacker start a request that a victim approves. Each other remote agent pairs
    /// ([`Auth::agent_offer`]).
    ///
    /// A hosted agent gives a token of a platform ([`Builder::platform`](super::Builder::platform)), or a workload
    /// credential of the workload authority ([`Builder::workloads`](super::Builder::workloads)). The request keeps the
    /// verified workload, and the review of the request gives it. The workload names no owner: only the approval does.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). For a hosted agent, the signature checks of its token or
    /// its credential and proof, and a fetch of the key set or the snapshot when it is due. One commit.
    ///
    /// # Errors
    ///
    /// [`Error::Workload`] for a workload that the `Auth` does not trust. [`Error::Agent`] with
    /// [`agent::Error::Trust`] for a key set or a snapshot that is missing or stale, also
    /// after a failed fetch, and with each other refusal of the token or the credential. [`Error::Agent`] for a request
    /// with no loopback address and no workload when the agent-shown code is off, and for a name that is not valid. The
    /// errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_enroll(
        &self,
        enrollment: &Enrollment,
        grant: Option<&FirstGrant>,
    ) -> Result<(Started, DeviceCode), Error<<S as Store>::Error>> {
        let workload = match &enrollment.bootstrap {
            Some(bootstrap) => Some(self.workload(bootstrap, &enrollment.key).await?),
            None => None,
        };
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (_, _, random) = slot.parts();
        let agents = &self.inner.grants.agents;
        let loopback = enrollment.loopback.as_ref();
        let (proposal, plan, started) = agents.enroll(
            &enrollment.key,
            &enrollment.name,
            loopback,
            workload.as_ref(),
            grant,
            now,
            random,
        )?;
        let device = manage::artifact(&mut slot, (proposal, plan), now, |bytes| {
            Some(DeviceCode::from_bytes(bytes.try_into().ok()?))
        });
        Ok((started, device.await?))
    }

    /// The enrollment request of the user code `code`, for the review of the account of `access`: the name and the key
    /// fingerprint of the agent, and the time and the route of the request. Its commit counts the check of the code.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for a code that is not an open request. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn agent_request(&self, access: &Access, code: &UserCode) -> Result<Request, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let (proposal, plan, checked) = self
            .inner
            .grants
            .agents
            .request(store, access, code, now, random)
            .await?;
        let receipt = slot.commit(proposal, plan, now).await?;
        checked
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Restart))
    }

    /// The approval of the enrollment request `code` by the account of `access`, with a fresh user verification. The
    /// owner of the agent comes only from this approval. It gives the address of the loopback listener of the agent
    /// with the redirect code, where the page sends the browser.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with no fresh user verification. [`Error::Agent`] for a code that is not an open request.
    /// The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_approve(
        &self,
        access: &Access,
        code: &UserCode,
        grant: Option<&Draft<'_>>,
    ) -> Result<Option<String>, Error<<S as Store>::Error>> {
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let decided = self.decide(store, &fresh, grant, now).await?;
        let approve = self
            .inner
            .grants
            .agents
            .approve(store, &fresh, code, decided.as_ref(), now, random);
        let (proposal, plan, checked) = approve.await?;
        let outcome = Outcome::Accepted(slot.commit(proposal, plan, now).await?);
        let loopback: Option<Loopback> = checked.release(&outcome).ok_or(Error::Outcome(Recovery::Restart))?;
        let (Some(loopback), Outcome::Accepted(receipt)) = (loopback, &outcome) else {
            return Ok(None);
        };
        let code = receipt.artifact().and_then(|code| code.try_into().ok());
        let code = code.ok_or(Error::Outcome(Recovery::Lookup))?;
        Ok(Some(loopback.redirect(&RedirectCode::from_bytes(code))))
    }

    /// The end of the enrollment request `code` by the account of `access`, who declines it. It needs no fresh user
    /// verification, so a decline has the same weight as an approval. Then the request refuses each approval and each
    /// finish. Its commit counts the check of the code.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for a code that is not an open request. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn agent_decline(&self, access: &Access, code: &UserCode) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let decline = self.inner.grants.agents.decline(store, access, code, now, random);
        let (proposal, plan, checked) = decline.await?;
        let receipt = slot.commit(proposal, plan, now).await?;
        checked
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Restart))
    }

    /// A new pairing code of the account of `access`, with a fresh user verification. The person copies it into the
    /// agent, which pairs with it for [`PAIRING_LIFETIME`](crate::agent::PAIRING_LIFETIME) ([`Auth::agent_pair`]). Only
    /// the accepted commit gives the text of the code: show it to the person once, and tell them to give it only to
    /// their own agent.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One keyed hash and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with no fresh user verification. [`Error::Outcome`] with [`Recovery::Restart`] when a lost
    /// reply leaves a receipt with no code: make a new offer. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn agent_offer(
        &self,
        access: &Access,
        grant: Option<&Draft<'_>>,
    ) -> Result<SecretString, Error<<S as Store>::Error>> {
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let decided = self.decide(store, &fresh, grant, now).await?;
        let proposal = self.inner.grants.agents.offer(&fresh, decided.as_ref(), now, random)?;
        manage::artifact(&mut slot, proposal, now, manage::secret_text).await
    }

    /// The first grant `grant` that the owner of `fresh` chooses, as the policy permits it now ([`grant::Grants::decide`]), or
    /// `None` with no grant.
    async fn decide(
        &self,
        store: &mut S,
        fresh: &Fresh,
        grant: Option<&Draft<'_>>,
        now: crate::time::Reading,
    ) -> Result<Option<Decided>, Error<<S as Store>::Error>> {
        let Some(grant) = grant else {
            return Ok(None);
        };
        let policy = &*self.authorization().await?;
        Ok(Some(
            self.inner
                .grants
                .decide(store, fresh.account(), grant, policy, now)
                .await?,
        ))
    }

    /// The pairing of the agent of `pairing` with the open offer of its code: one commit consumes the offer and writes
    /// the agent identity, owned by the account of the offer. It gives the identity after the commit. The agent has no
    /// access until its owner grants it. After a lost reply, the agent asks [`Auth::agent_paired`] with the same body.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the offer and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for a code of no open offer, also a code that an agent used, and for a name that is not valid.
    /// The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_pair(&self, pairing: &Pairing) -> Result<Identity, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, _) = slot.parts();
        let (proposal, plan, identity) = self.inner.grants.agents.pair(store, pairing, now, driver).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(identity)
    }

    /// The standing approval `standing` of a workload by the account of `access`, with a fresh user verification
    /// ([`Agents::workload`](crate::agent::Agents::workload)): one commit writes an agent with no key of its own and its
    /// grant. It gives the grant after its commit, with the identifier of the agent. Put the identifier into the
    /// workload, such as a CI workflow: each of its runs then gets a credential for its own key with no other prompt
    /// ([`Auth::agent_credential`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One policy decision for each permission, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Workload`] if no platform of the site has the issuer, or its tokens name no key
    /// ([`Binding::Bearer`](crate::agent::Binding::Bearer)). [`Error::NoPolicy`] with no authorization policy, and
    /// [`Error::Account`] with no fresh user verification. [`Error::Agent`] for each refusal of
    /// [`Agents::workload`](crate::agent::Agents::workload). The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn agent_workload(
        &self,
        access: &Access,
        standing: &Standing<'_>,
    ) -> Result<Grant, Error<<S as Store>::Error>> {
        self.serves(standing.issuer).ok_or(Error::Workload)?;
        let policy = &*self.authorization().await?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let agents = &self.inner.grants.agents;
        let approve = agents.workload(store, &fresh, standing, policy, now, random, driver);
        let (proposal, plan, grant) = approve.await?;
        slot.commit(proposal, plan, now).await?;
        Ok(grant)
    }

    /// The enrollment of the child of `child` by its parent ([`Agents::child`](crate::agent::Agents::child)): one commit
    /// writes the identity of the child, its entry, its grant within the grant of the parent, and its slot. It gives the
    /// grant of the child after the commit: the child then asks for a credential with its own key. After a lost reply,
    /// send the same enrollment with the same nonce: it is the same operation.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks and reads of
    /// [`Agents::child`](crate::agent::Agents::child), and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for each refusal of [`Agents::child`](crate::agent::Agents::child), such as
    /// [`agent::Error::Wider`] for a grant beyond the grant of the parent or its allowance,
    /// and [`agent::Error::Children`] for a parent at the most children of its
    /// allowance. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_child(&self, child: &Child<'_>) -> Result<Grant, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, _) = slot.parts();
        let (proposal, plan, _, grant) = self.inner.grants.agents.child(store, child, now, driver).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(grant)
    }

    /// The end of the child of `end` by its parent ([`Agents::end_child`](crate::agent::Agents::end_child)), after its
    /// commit. Each child of the child ends with it, and so do the requests of these children for their owner.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of
    /// [`Agents::end_child`](crate::agent::Agents::end_child), and [`Slot::commit`](super::Slot::commit).
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for each refusal of [`Agents::end_child`](crate::agent::Agents::end_child). The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_end_child(&self, end: &ChildEnd<'_>) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, _) = slot.parts();
        let (proposal, plan) = self.inner.grants.agents.end_child(store, end, now).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The identity that a pairing with the code and the key of `pairing` bound, after a lost reply of
    /// [`Auth::agent_pair`]. It commits nothing.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] with [`agent::Error::NotEnrolled`] if no pairing with the
    /// code and the key committed. [`Error::Store`] if the read fails.
    pub async fn agent_paired(&self, pairing: &Pairing) -> Result<Identity, Error<<S as Store>::Error>> {
        Ok(self.inner.grants.agents.paired(&mut self.store(), pairing).await?)
    }

    /// The finish of the enrollment request of `finish`: `false` while it waits for its approval, and `true` after the
    /// commit that consumes it and writes the agent identity.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request, and one commit after the approval.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for a code that is not an open request, another device code, or a loopback request with no
    /// redirect code. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_finish(&self, finish: &Finish) -> Result<bool, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let operation = OperationId::random(random);
        let agents = &self.inner.grants.agents;
        let status = agents
            .finish(
                store,
                &finish.code,
                &finish.device,
                finish.redirect.as_ref(),
                now,
                operation,
                driver,
            )
            .await?;
        let Status::Approved(proposal, plan) = status else {
            return Ok(false);
        };
        slot.commit(proposal, plan, now).await?;
        Ok(true)
    }

    /// The rotation of the key of an agent with `rotation`, which the current key and the new key both sign.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks of the two signatures and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for an agent that is not enrolled, a signature that does not verify, or a key that a rotation
    /// replaced. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_rotate(&self, rotation: &Rotation) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let operation = OperationId::random(random);
        let (proposal, plan) = self.inner.grants.agents.rotate(store, rotation, now, operation).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The Ed25519 key `key` for Web Bot Auth of the agent that signed the request of `evidence`
    /// ([`Agents::web_key`](crate::agent::Agents::web_key)). It replaces an earlier one. The same key again commits
    /// nothing.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the identity and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for each refusal of the key. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn agent_web_key(&self, evidence: &Evidence, key: [u8; 32]) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let operation = OperationId::random(random);
        let agents = &self.inner.grants.agents;
        let (proposal, plan) = match agents.web_key(store, evidence, key, now, operation).await {
            Err(store::Failure::Refused(agent::Error::Rotated)) => return Ok(()),
            proposed => proposed?,
        };
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The JWK set of the agent `agent` for Web Bot Auth ([`Agents::web_keys`](crate::agent::Agents::web_keys)). An agent
    /// that ended has an empty set.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of the identity.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for a record with no valid form, and [`Error::Store`] if a read fails.
    pub async fn agent_web_keys(&self, agent: &Id<Agent>) -> Result<String, Error<<S as Store>::Error>> {
        let agents = &self.inner.grants.agents;
        Ok(agents.web_keys(&mut self.store(), agent, self.now()).await?)
    }

    /// The end of the agent `agent` by its owner, the account of `access`. Its key refuses at once, and each of its
    /// grants with it. Then each request of the agent and of its children for the owner ends. It gives the
    /// acknowledgement of the end ([`Auth::pending`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The read of the identity,
    /// [`Slot::commit`](super::Slot::commit), and the reads of [`Auth::pending`].
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] for an agent that the account does not own. The errors of [`Auth::slot`],
    /// [`Slot::commit`](super::Slot::commit), and [`Auth::pending`].
    pub async fn revoke_agent(&self, access: &Access, agent: &Id<Agent>) -> Result<Ack, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let (proposal, plan) = self
            .inner
            .grants
            .agents
            .revoke(store, access, agent, now, random)
            .await?;
        slot.commit(proposal, plan, now).await?;
        drop(slot);
        self.pending(access, Some(agent)).await
    }

    /// The one stop of the owner, the account of `access`: each agent of the owner and each of its grants end in one
    /// commit ([`Agents::stop`](crate::agent::Agents::stop)). The owner enrolls and grants again after it. It gives the
    /// acknowledgement of the stop ([`Auth::pending`] with `None`).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One keyed read and [`Slot::commit`](super::Slot::commit), for
    /// any number of agents, and the reads of [`Auth::pending`].
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] with [`agent::Error::NotEnrolled`] if the owner has no agent
    /// to stop. The errors of [`Auth::slot`], [`Slot::commit`](super::Slot::commit), and [`Auth::pending`].
    pub async fn stop_agents(&self, access: &Access) -> Result<Ack, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let (proposal, plan) = self.inner.grants.agents.stop(store, access, now, random).await?;
        slot.commit(proposal, plan, now).await?;
        drop(slot);
        self.pending(access, None).await
    }

    /// The grant of `draft` to the agent `agent` by its owner, the account of `access`, with a fresh user verification,
    /// or a change of its grant. The grant keeps only the permissions that the authorization policy permits the owner
    /// now. It gives the grant after its commit. A change ends each approval request of the earlier grant, and of each
    /// child of the agent.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of [`Grants::issue`](grant::Grants::issue), one
    /// policy decision for each permission, and [`Slot::commit`](super::Slot::commit).
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, and [`Error::Account`] with no fresh user verification.
    /// [`Error::Grant`] for each refusal of the draft, such as a deadline that passed, an agent of another owner, or
    /// permissions that the owner does not hold. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn grant(
        &self,
        access: &Access,
        agent: &Id<Agent>,
        draft: &Draft<'_>,
    ) -> Result<Grant, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let issue = self
            .inner
            .grants
            .issue(store, &fresh, agent, draft, policy, now, random, driver);
        let (proposal, plan, grant) = issue.await?;
        slot.commit(proposal, plan, now).await?;
        Ok(grant)
    }

    /// The page after `after`, or the first page, of the agents of the owner, the account of `access`, each with its
    /// identity, and its grant that did not end and its last use, or no grant: the active-access page. Mark each agent
    /// with no grant, such as a new one.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`Grants::list`](grant::Grants::list).
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for a record with no valid form, and [`Error::Store`] if the read fails.
    pub async fn agents(&self, access: &Access, after: Option<&Key>) -> Result<Page, Error<<S as Store>::Error>> {
        Ok(self
            .inner
            .grants
            .list(&mut self.store(), access, after, self.now())
            .await?)
    }

    /// The end of the grant of the agent `agent` by its owner, the account of `access`. The next check of the agent
    /// refuses. Then each approval request of the agent and of its children ends. It gives the acknowledgement of the end
    /// ([`Auth::pending`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The read of the grant, [`Slot::commit`](super::Slot::commit),
    /// and the reads of [`Auth::pending`].
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for an agent with no grant of the owner. The errors of [`Auth::slot`],
    /// [`Slot::commit`](super::Slot::commit), and [`Auth::pending`].
    pub async fn revoke_grant(&self, access: &Access, agent: &Id<Agent>) -> Result<Ack, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let (proposal, plan) = self.inner.grants.revoke(store, access, agent, now, random).await?;
        slot.commit(proposal, plan, now).await?;
        drop(slot);
        self.pending(access, Some(agent)).await
    }

    /// The credential of the agent of `body` under its grant, after its commit. The agent proves its current key, so
    /// it needs no earlier credential. A run of a workload that the owner approved ([`Auth::agent_workload`]) proves its
    /// own key, with a token of a platform ([`Builder::platform`](super::Builder::platform)) for that key. The issuer key
    /// signs the credential, which ends at the earlier of its lifetime and the grant deadline.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks of
    /// [`Grants::credential`](grant::Grants::credential), one signature of custody, and one commit. For a run, the
    /// signature check of its token, and a fetch of the key set of the platform when it is due.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key, and [`Error::NoPolicy`] with no authorization policy. [`Error::Workload`]
    /// for a token of no platform of the site, and [`Error::Agent`] for each other refusal of the token. [`Error::Grant`]
    /// for each refusal of the request. [`Error::Custody`] if the custody refuses the signature. [`Error::Outcome`]
    /// when the commit gives no credential. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_credential(&self, body: &grant::Body) -> Result<Released, Error<<S as Store>::Error>> {
        self.issuer()?;
        let policy = &*self.authorization().await?;
        // The fetch of a key set comes before the driver: a fetch holds no place of the pool.
        let run = match body.token.as_ref().map(SecretString::as_str) {
            Some(token) => {
                let attest = |platform: &Platform, now| platform.attest(token, &body.key, now);
                Some(self.platform(token, attest).await?)
            }
            None => None,
        };
        let now = self.now();
        let loaded = self.signing(now).await?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, _) = slot.parts();
        let request = body.request(run.as_ref());
        let pending = self
            .inner
            .grants
            .credential(store, request, &loaded.signer, policy, now, driver);
        let pending = pending.await?;
        // The signature holds no driver of the pool: a custody that waits delays no other commit of the site.
        drop(slot);
        let signature = self.sign(&loaded.signer, &pending.to_be_signed()).await?;
        let mut budget = SignatureBudget::new(&self.inner.limits);
        let (proposal, plan, awaiting) = pending.finish(&signature, &mut budget)?;
        let mut slot = self.take(None, now).await?;
        let receipt = slot.commit(proposal, plan, now).await?;
        awaiting
            .release(Outcome::Accepted(receipt))
            .map_err(|release| Error::Outcome(release.recovery()))
    }

    /// Charges `cost` in the smallest step of `unit` to the budget of the permission of `scope`, with the store of the
    /// `Auth` ([`Granted::charge`]): the cost of the operation that the route executes. Then propose the operation with
    /// [`Granted::propose`], and commit it on a slot ([`Auth::slot`]). For an effect outside the store, commit the
    /// charge before the effect. For an effect in a store of the application, call only [`Auth::hold`], which charges.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of [`Granted::charge`].
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] for each refusal of [`Granted::charge`], such as [`grant::Error::Spent`] for a cost over the
    /// rest of the window. [`Error::Store`] if the read fails.
    pub async fn charge(
        &self,
        scope: &mut Granted,
        unit: &Id<Unit>,
        cost: u64,
    ) -> Result<(), Error<<S as Store>::Error>> {
        Ok(scope.charge(&mut self.store(), unit, cost, self.now()).await?)
    }

    /// The evidence of the agent of a request with the HTTP message signature `checked`, for [`Auth::agent`]. The replay
    /// insert of the signature comes first, so the signature serves once.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One replay insert.
    ///
    /// # Errors
    ///
    /// [`Error::Overload`] if the share of the agent key or the replay store is full of live records
    /// ([`httpsig::Error::Full`]). [`Error::Signature`] for each other refusal of the insert, or [`Error::Outcome`] with
    /// [`Recovery::Refuse`] if its outcome is unknown.
    pub async fn signed_agent(&self, checked: httpsig::Checked) -> Result<Evidence, Error<<S as Store>::Error>> {
        checked.accept(&mut self.store()).await.map_err(|error| match error {
            httpsig::AcceptError::Refused(httpsig::Error::Full) => Error::Overload,
            httpsig::AcceptError::Refused(error) => Error::Signature(error),
            httpsig::AcceptError::Unknown(_) => Error::Outcome(Recovery::Refuse),
        })
    }

    /// A short secret for `permissions` of the agent that signed the request of `evidence`, with its end, for a client
    /// that cannot sign ([`Grants::secret`](grant::Grants::secret)).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The check of [`Auth::agent`] for each permission, and one
    /// commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy. [`Error::Grant`] for each refusal of the secret.
    /// [`Error::Outcome`] with [`Recovery::Restart`] when a lost reply leaves a receipt with no secret: ask for a new
    /// one. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn agent_secret(
        &self,
        evidence: &Evidence,
        permissions: &[(Id<Resource>, Id<Action>)],
    ) -> Result<(SecretString, Duration), Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let grants = &self.inner.grants;
        let issue = grants.secret(store, evidence, permissions, policy, now, random, driver);
        let (proposal, plan, end) = issue.await?;
        let secret = manage::artifact(&mut slot, (proposal, plan), now, manage::secret_text).await?;
        Ok((secret, end))
    }

    /// The evidence of the agent of a request with the short secret `secret` of [`Auth::agent_secret`], for
    /// [`Auth::agent`]. [`short_secret`](grant::short_secret) reads the secret of a request.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::Grant`] with [`grant::Error::Secret`] for a text that is no current secret, and [`Error::Store`] if the
    /// lookup fails.
    pub async fn secret_agent(&self, secret: &str) -> Result<Evidence, Error<<S as Store>::Error>> {
        Ok(self
            .inner
            .grants
            .presented(&mut self.store(), secret, self.now())
            .await?)
    }

    /// The evidence of the client agent of the bearer bridge with the access token `token`, for [`Auth::agent`]. The
    /// token names the audience of the site.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check at the first use of the token, and after
    /// an unknown `kid` at most one keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::NoBridge`] if no resource of the bridge has the audience of the site with the native format.
    /// [`Error::Bridge`] for a token that does not verify, and [`Error::Store`] if the lookup fails.
    pub async fn bearer_agent(&self, token: &str) -> Result<Evidence, Error<<S as Store>::Error>> {
        let now = self.now();
        let check = |loaded: &issuer::Loaded| {
            let profile = loaded.bearer.as_ref().ok_or(Error::NoBridge)?;
            let mut budget = SignatureBudget::new(&self.inner.limits);
            bridge::bearer(token, profile, now, &mut budget).map_err(Error::Bridge)
        };
        match check(&*self.verifiers()?) {
            Err(Error::Bridge(bridge::Error::Credential(error)))
                if issuer::unknown(&error) && self.reload_issuer().await? =>
            {
                check(&*self.verifiers()?)
            }
            evidence => evidence,
        }
    }

    /// The evidence of the client agent of the bearer bridge with the access token `token` that a DPoP key binds, for
    /// [`Auth::agent`]. The caller checked the DPoP proof `proof` of the request for its method and its URI and for
    /// `token` ([`dpop::Proof::check`]). The token must bind the key of the proof, and the replay insert of the proof
    /// comes first ([`bridge::dpop`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The check of [`Auth::bearer_agent`] and one replay insert.
    ///
    /// # Errors
    ///
    /// [`Error::NoBridge`] if no resource of the bridge has the audience of the site with the native format.
    /// [`Error::Bridge`] for a token that does not verify or binds another key, and for a proof that was used before.
    /// [`Error::Store`] if the insert fails.
    pub async fn dpop_agent(&self, token: &str, proof: &dpop::Proof) -> Result<Evidence, Error<<S as Store>::Error>> {
        let now = self.now();
        let dpop = async |loaded: &issuer::Loaded| {
            let profile = loaded.bearer.as_ref().ok_or(Error::NoBridge)?;
            let mut budget = SignatureBudget::new(&self.inner.limits);
            Ok::<_, Error<_>>(bridge::dpop(&mut self.store(), token, proof, profile, now, &mut budget).await)
        };
        Ok(match dpop(&*self.verifiers()?).await? {
            Err(bridge::Failure::Refused(bridge::Error::Credential(error)))
                if issuer::unknown(&error) && self.reload_issuer().await? =>
            {
                dpop(&*self.verifiers()?).await??
            }
            evidence => evidence?,
        })
    }

    /// The native session of an agent on a TLS connection: the agent credential `credential` for the audience of the
    /// site, checked with the issuer keys of this server, and the `proof` of the agent for `challenge` on `connection`
    /// ([`Challenge::verify`]). A renewal on the same connection takes the challenge of [`Session::renewal`]. The
    /// session holds no authority: check each action with [`Auth::agent`] and [`Session::evidence`].
    ///
    /// Bound the credential to [`credential::MAX_BYTES`](crate::credential::MAX_BYTES) and the proof to
    /// [`PROOF_BYTES_MAX`](crate::session_binding::PROOF_BYTES_MAX) before you read them from the connection.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The signature check of the proof, that of the credential at
    /// its first use, and one exporter call. After an unknown `kid`, at most one keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Credential`] for a credential that does not verify.
    /// [`Error::Native`] for each refusal of the proof, such as a proof for another connection or an expired challenge.
    pub async fn native_session(
        &self,
        challenge: Challenge<'_>,
        connection: &impl Connection,
        credential: &[u8],
        proof: &[u8],
    ) -> Result<Session, Error<<S as Store>::Error>> {
        let now = self.now();
        // One budget for each artifact: the credential, and the proof.
        let budget = || SignatureBudget::new(&self.inner.limits);
        let mut loaded = self.verifiers()?;
        let verified = match loaded.agents.verify(credential, now, &mut budget()) {
            // An unknown issuer key can be the key of a rotation that this server did not load yet.
            Err(error) if issuer::unknown(&error) && self.reload_issuer().await? => {
                loaded = self.verifiers()?;
                loaded.agents.verify(credential, now, &mut budget())
            }
            verified => verified,
        }?;
        challenge
            .verify(connection, &verified, proof, now, &mut budget())
            .map_err(Error::Native)
    }

    /// The scope of the agent of `evidence` for `action` on `resource`, under its grant and the authorization policy.
    /// Call it before the work of each request, also before an effect outside the store, and before each use on a native
    /// connection ([`Session::evidence`]): a revocation, the end of the grant, or a lost permission of the owner refuses
    /// the next one. It refuses an action that the owner limits with a budget or an approval of each operation, because a
    /// path that does not serve the limit would ignore it. A path that serves both calls [`Auth::agent_limited`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The work of [`Auth::agent_limited`].
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::agent_limited`], and [`Error::Grant`] with [`grant::Error::Limited`] for a limited action.
    pub async fn agent(
        &self,
        evidence: &Evidence,
        action: &Id<Action>,
        resource: &Id<Resource>,
    ) -> Result<Granted, Error<<S as Store>::Error>> {
        let scope = self.agent_limited(evidence, action, resource).await?;
        scope.ready().map_err(|_| grant::Error::Limited)?;
        Ok(scope)
    }

    /// The scope of [`Auth::agent`], also for an action that the owner limits. The path charges the cost of the operation
    /// that it executes ([`Auth::charge`]) and consumes its approval ([`Auth::approval_consume`]), and then commits its
    /// proposal ([`Granted::propose`]). Or it takes a hold, which does both ([`Auth::hold`]). A proposal, a hold, and a use
    /// of the scope ([`Granted::enforce`]) refuse without them.
    ///
    /// The first use of a grant in each window of [`GRANULARITY_DEFAULT`](grant::GRANULARITY_DEFAULT) also commits its
    /// last use for the active-access page ([`Auth::agents`]), when a driver is free.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`check_agent`](authz::check_agent), and once in
    /// each window one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy. [`Error::Grant`] for each refusal of the check.
    pub async fn agent_limited(
        &self,
        evidence: &Evidence,
        action: &Id<Action>,
        resource: &Id<Resource>,
    ) -> Result<Granted, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let (grants, now) = (&self.inner.grants, self.now());
        let scope = authz::check_agent(grants, &mut self.store(), evidence, action, resource, policy, now).await?;
        self.record_use(&scope, now).await;
        Ok(scope)
    }

    /// The use of `scope` for `action` on `resource` now ([`Granted::enforce`]). Call it before each part of a long
    /// response: a revocation, a change of the grant, or a lost permission of the owner refuses the next part.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of [`Granted::enforce`].
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, and [`Error::Grant`] for each refusal of the use.
    pub async fn agent_enforce(
        &self,
        scope: &Granted,
        action: &Id<Action>,
        resource: &Id<Resource>,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        Ok(scope
            .enforce(&mut self.store(), action, resource, policy, self.now())
            .await?)
    }

    /// Records the use of `scope` at `now` for the active-access page, at most once in each window. The record gives no
    /// authority, so it refuses no request, and it takes only a free driver: a caller can hold a slot of the pool.
    async fn record_use(&self, scope: &Granted, now: Reading) {
        let uses = || self.inner.uses.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(last_use) = uses().note(scope, now) else {
            return;
        };
        let Some(mut slot) = self.idle(now).await else {
            return uses().forget(&last_use);
        };
        // After a refusal, a use in a later window gives the next record.
        if let Ok(Some((proposal, plan))) = self.inner.grants.record(slot.parts().0, &last_use, now).await {
            let _kept = slot.commit(proposal, plan, now).await;
        }
    }

    /// The resource of the bridge that is the site: its audience is [`audience`](super::audience), and its tokens have the
    /// native format. A route of the site checks its bearer tokens ([`Auth::bearer_agent`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn resource(&self) -> Option<&bridge::Resource> {
        self.inner.site.as_ref()
    }

    /// The verifier of the HTTP message signatures of agents for the audience of the site, `rsauthnz:site`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key.
    pub fn signatures(&self) -> Result<Arc<httpsig::Profile>, Error<<S as Store>::Error>> {
        Ok(Arc::clone(&self.verifiers()?.signatures))
    }

    /// The bearer bridge of the site.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::NoBridge`] with no bridge ([`Builder::bridge`](super::Builder::bridge)).
    pub fn bridge(&self) -> Result<&Bridge, Error<<S as Store>::Error>> {
        self.inner.bridge.as_deref().ok_or(Error::NoBridge)
    }

    /// The check of the OAuth request of the query `query` of the consent page, with no `?` ([`Bridge::authorization`]).
    /// For a client of a metadata document, the request first gets the document: from the documents of the `Auth`, or
    /// from the fetch of the host when it is due ([`Builder::documents`](super::Builder::documents)). The inner result
    /// is the answer to the request: show the authorization, or the refusal.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most one fetch of the host and one check of a document.
    ///
    /// # Errors
    ///
    /// [`Error::NoBridge`] with no bridge. [`Error::Overload`] when the document has no fetch place now: send the
    /// request again later. [`Error::Clock`] for a reading with no bound. A failed fetch or a document that refuses
    /// gives the inner [`Refusal::Show`](bridge::Refusal::Show) with [`bridge::Error::Document`].
    pub async fn authorization_request(
        &self,
        query: &str,
    ) -> Result<Result<Authorization, bridge::Refusal>, Error<<S as Store>::Error>> {
        let bridge = self.bridge()?;
        let document = match self.document(bridge, query.as_bytes()).await? {
            Ok(document) => document,
            Err(error) => return Ok(Err(bridge::Refusal::Show(error))),
        };
        Ok(bridge.authorization(query, document.as_deref()))
    }

    /// The metadata document of the client of the form `form`, an authorization query or a token request, or `None`
    /// for a configured client. The inner error is the refusal of the document.
    async fn document(
        &self,
        bridge: &Bridge,
        form: &[u8],
    ) -> Result<Result<Option<Arc<bridge::Document>>, bridge::Error>, Error<<S as Store>::Error>> {
        self.document_at(bridge.document_url(form)).await
    }

    /// The metadata document at `url`, or `None` with no URL or no fetch of documents ([`Self::document`]).
    async fn document_at(
        &self,
        url: Option<String>,
    ) -> Result<Result<Option<Arc<bridge::Document>>, bridge::Error>, Error<<S as Store>::Error>> {
        let (Some(url), Some(documents)) = (url, self.inner.documents.as_deref()) else {
            return Ok(Ok(None));
        };
        match documents.get(&url, || self.now()).await {
            Ok(document) => Ok(Ok(Some(document))),
            Err(Lookup::Busy) => Err(Error::Overload),
            Err(Lookup::Clock) => Err(Error::Clock),
            Err(Lookup::Refused(error)) => Ok(Err(bridge::Error::Document(error))),
        }
    }

    /// The approval of the OAuth request `authorization` by the account of `access`, with a fresh user verification:
    /// one commit writes a client agent of the client, owned by the account, its grant of `permissions` until
    /// `deadline`, and an authorization code. The person chooses the permissions on the consent page: each names an
    /// action of the request, and the resource of the request where it names one. It gives the redirect to the client
    /// with the code.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One policy decision for each permission, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, and [`Error::Account`] with no fresh user verification.
    /// [`Error::Bridge`] with [`bridge::Error::Scope`] for a permission that the request does not name, and for each
    /// refusal of the approval, such as permissions that the owner does not hold. [`Error::Outcome`] when the commit
    /// gives no redirect. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn approve_client(
        &self,
        access: &Access,
        authorization: &Authorization,
        permissions: &[Permission],
        deadline: Duration,
    ) -> Result<String, Error<<S as Store>::Error>> {
        let (bridge, policy) = (self.bridge()?, &*self.authorization().await?);
        let requested = |permission: &Permission| {
            authorization.requested().iter().any(|requested| {
                requested.action == permission.action
                    && requested
                        .resource
                        .as_ref()
                        .is_none_or(|resource| *resource == permission.resource)
            })
        };
        permissions
            .iter()
            .all(requested)
            .ok_or(Error::Bridge(bridge::Error::Scope))?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let anchor = self.inner.grants.agents.anchor(store, fresh.account(), driver).await?;
        let approve = bridge.approve(
            store,
            &fresh,
            authorization,
            permissions,
            deadline,
            policy,
            &anchor,
            now,
            random,
            driver,
        );
        let (proposal, plan, approved) = approve.await?;
        let receipt = slot.commit(proposal, plan, now).await?;
        approved
            .release(Outcome::Accepted(receipt))
            .map_err(|release| Error::Outcome(release.recovery()))
    }

    /// The token response of the form `body` of the token endpoint, for an authorization code or a refresh token: an
    /// access token and a new refresh token after their commit. For the JWT bearer grant with an ID-JAG of a provider
    /// of [`Builder::enterprise`](super::Builder::enterprise), an access token with no refresh token
    /// ([`Bridge::assert`]): the ID-JAG names the client, which authenticates with an assertion, and the provider link
    /// of its issuer and subject names the owner. A second use of a code, or of a refresh token of an
    /// earlier generation, commits the revocation of its client agent and its grant, and refuses. `proof` is the DPoP
    /// proof of the request, checked for `POST` to the token endpoint ([`dpop::Proof::check`]): its key then binds the
    /// token, and a refresh family that a key binds needs a proof of that key ([`Bridge::exchange`]).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of [`Bridge::exchange`], one signature of
    /// custody, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoBridge`], [`Error::NoIssuer`], and [`Error::NoPolicy`] for a missing part. [`Error::Bridge`] for each
    /// refusal of the request, with the code of the token endpoint: for an ID-JAG also [`bridge::Error::Unlinked`]
    /// when its subject links no account. [`Error::Provider`] when the metadata or the keys of the issuer of an ID-JAG
    /// cannot be fetched. [`Error::Custody`] if the custody refuses the
    /// signature. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn token(&self, body: &[u8], proof: Option<&dpop::Proof>) -> Result<Token, Error<<S as Store>::Error>> {
        let bridge = self.bridge()?;
        self.issuer()?;
        let policy = &*self.authorization().await?;
        if Bridge::asserts(body) {
            return self.asserted(bridge, body, proof).await;
        }
        // The document comes before the driver: a fetch holds no place of the pool.
        let document = self.document(bridge, body).await??;
        let now = self.now();
        let loaded = self.jwt_signing(now).await?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let exchange = bridge
            .exchange(
                store,
                body,
                proof,
                document.as_deref(),
                &loaded.signers(),
                policy,
                now,
                random,
                driver,
            )
            .await?;
        self.token_of(exchange, slot, now).await
    }

    /// The token response of the form `body` of the JWT bearer grant with an ID-JAG ([`Bridge::assert`]): the ID-JAG
    /// of a trusted issuer ([`Auth::id_jag`]) finds the owner through its provider link, and the commit issues an
    /// access token with no refresh token.
    async fn asserted(
        &self,
        bridge: &Bridge,
        body: &[u8],
        proof: Option<&dpop::Proof>,
    ) -> Result<Token, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let id_jag = self.id_jag(bridge, body).await?;
        // The fetches come before the driver: a fetch holds no place of the pool.
        let url = bridge.document_url_of(id_jag.client());
        let document = self.document_at(url).await??;
        let now = self.now();
        let loaded = self.jwt_signing(now).await?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let linked = self
            .inner
            .rp
            .provider_account(store, id_jag.issuer(), &id_jag.subject)
            .await?;
        let (owner, linked) = linked.ok_or(Error::Bridge(bridge::Error::Unlinked))?;
        let anchor = self.inner.grants.agents.anchor(store, &owner, driver).await?;
        let exchange = bridge
            .assert(
                store,
                body,
                &id_jag,
                &owner,
                &linked,
                &anchor,
                proof,
                document.as_deref(),
                &loaded.signers(),
                policy,
                now,
                random,
                driver,
            )
            .await?;
        self.token_of(exchange, slot, now).await
    }

    /// The token of `exchange` after its commit in `slot`: custody signs the token of [`bridge::Exchange::Issue`], and
    /// holds no driver of the pool while it signs. A second use commits its revocation and refuses.
    async fn token_of(
        &self,
        exchange: bridge::Exchange,
        slot: super::Slot<'_, S>,
        now: crate::time::Reading,
    ) -> Result<Token, Error<<S as Store>::Error>> {
        let mut slot = slot;
        match exchange {
            bridge::Exchange::Issue(pending) => {
                // The signature holds no driver of the pool: a custody that waits delays no other commit of the site.
                drop(slot);
                let signature = self.sign(pending.signer(), &pending.to_be_signed()).await?;
                let mut budget = SignatureBudget::new(&self.inner.limits);
                let (proposal, plan, awaiting) = pending.finish(&signature, &mut budget)?;
                let mut slot = self.take(None, now).await?;
                let receipt = slot.commit(proposal, plan, now).await?;
                awaiting
                    .release(Outcome::Accepted(receipt))
                    .map_err(|release| Error::Outcome(release.recovery()))
            }
            bridge::Exchange::Reference(proposal, plan, awaiting) => {
                let receipt = slot.commit(*proposal, plan, now).await?;
                awaiting
                    .release(Outcome::Accepted(receipt))
                    .map_err(|release| Error::Outcome(release.recovery()))
            }
            bridge::Exchange::Reused(proposal, plan, error) => {
                slot.commit(*proposal, plan, now).await?;
                Err(Error::Bridge(error))
            }
        }
    }

    /// The introspection answer of RFC 7662 to the form body `body` of the introspection endpoint, for the resource
    /// server that `authorization`, the value of the `Authorization` field, authenticates ([`Bridge::introspect`]).
    /// Send it with `Cache-Control: no-store`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The digest and the reads of [`Bridge::introspect`].
    ///
    /// # Errors
    ///
    /// [`Error::NoBridge`] and [`Error::NoPolicy`] for a missing part. [`Error::Bridge`] with
    /// [`bridge::Error::Unauthorized`] for a caller with no secret of a resource of reference tokens: answer `401` with
    /// `WWW-Authenticate: Basic`. The other refusals of [`Bridge::introspect`], and [`Error::Store`] if a read fails.
    pub async fn introspect(
        &self,
        authorization: Option<&str>,
        body: &[u8],
    ) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let (bridge, policy) = (self.bridge()?, &*self.authorization().await?);
        let mut store = self.store();
        Ok(bridge
            .introspect(&mut store, authorization, body, policy, self.now())
            .await?)
    }
}
