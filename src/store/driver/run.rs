//! The production loop of a driver on a binding: each effect goes to its primitive, and a lost reply resolves by
//! recovery. The conformance suite, the examples, and `Auth` all drive a binding through it.

use alloc::vec::Vec;

use super::{Answer, Driver, Effect, Error, Output, Plan, Recovered, Ticket};
use crate::store::{Journal, Store, read_many};
use crate::time::Reading;
use crate::transition::{Outcome, Proposal};

/// The output of the primitive call `effect` on `binding`, for [`Driver::give`]. A failed primitive gives
/// [`Output::Failed`]: it is a crash, and nothing retries it.
pub async fn execute<B: Store + Journal>(binding: &mut B, effect: Effect<'_>) -> Output {
    match effect {
        Effect::Start(after) => binding.start(after).await.map_or(Output::Failed, Output::Started),
        Effect::Instance => binding.instance().await.map_or(Output::Failed, Output::Instance),
        Effect::Read(key) => Store::read(binding, key).await.map_or(Output::Failed, Output::Read),
        Effect::ReadKeys(keys) => read_many(binding, &keys.iter().collect::<Vec<_>>())
            .await
            .map_or(Output::Failed, Output::Records),
        Effect::Commit(proposal, instance) => binding
            .commit(proposal, instance)
            .await
            .map_or(Output::Failed, Output::Committed),
        Effect::Candidates(kind, before, limit) => binding
            .candidates(kind, before, limit)
            .await
            .map_or(Output::Failed, Output::Candidates),
        Effect::Remove(keys, before, instance) => binding
            .remove(keys, before, instance)
            .await
            .map_or(Output::Failed, Output::Removed),
        Effect::RaiseClock(latest) => binding.raise_clock(latest).await.map_or(Output::Failed, Output::Raised),
        Effect::Range(prefix, after, limit) => binding
            .range(prefix, after, limit)
            .await
            .map_or(Output::Failed, Output::Range),
        Effect::Append(append, instance) => binding
            .append(append, instance)
            .await
            .map_or(Output::Failed, Output::Appended),
        Effect::Sync(instance) => binding.sync(instance).await.map_or(Output::Failed, Output::Synced),
        Effect::ReadJournal(after, limit) => Journal::read(binding, after, limit)
            .await
            .map_or(Output::Failed, Output::Journal),
    }
}

impl Driver {
    /// Gives each effect of the driver to `binding`, and each output back to the driver, until the driver waits for a
    /// request.
    ///
    /// A drop of the future of a run while the binding works on an effect, as when the request of the run stops, loses
    /// the output of that effect. The next run gives it as [`Output::Failed`]: a crash, so the binding never gets the
    /// effect again, and the next start settles the cut work.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The primitive calls of the operations in progress.
    ///
    /// # Errors
    ///
    /// The errors of [`Driver::give`].
    pub async fn run<B: Store + Journal>(&mut self, binding: &mut B) -> Result<(), Error> {
        self.drive(binding, None).await
    }

    /// [`Driver::run`] for the caller of `ticket`. If the run loses an output, the next run also cancels `ticket`, so
    /// the driver keeps no answer that no caller takes.
    async fn drive<B: Store + Journal>(&mut self, binding: &mut B, ticket: Option<Ticket>) -> Result<(), Error> {
        if let Some(lost) = self.out.take() {
            if let Some(ticket) = lost {
                self.cancel(ticket);
            }
            self.give(Output::Failed)?;
        }
        loop {
            self.out = Some(ticket);
            let Some(effect) = self.effect() else {
                self.out = None;
                return Ok(());
            };
            let output = execute(binding, effect).await;
            self.give(output)?;
        }
    }

    /// Commits `proposal` with `plan` on `binding`, and gives its outcome. After a lost reply, the driver starts again
    /// on `binding` at `now`, and it recovers the operation ([`Driver::recover`]), which never repeats it:
    ///
    /// | Recovery | Outcome |
    /// | --- | --- |
    /// | [`Recovered::Committed`] | [`Outcome::Accepted`], with a receipt that has no artifact, so it releases no secret again |
    /// | [`Recovered::Fresh`] | [`Outcome::Conflict`]: the operation never commits, so a new request can start |
    /// | [`Recovered::Refused`] | [`Outcome::Refused`] |
    /// | [`Recovered::Unknown`], or no recovery | [`Outcome::Unknown`] under the original operation |
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The commit, and after a lost reply a start and a recovery.
    ///
    /// # Errors
    ///
    /// The errors of [`Driver::handle`] and [`Driver::submit`]: a refused proposal never reaches the binding. The
    /// errors of [`Driver::give`].
    pub async fn commit<B: Store + Journal>(
        &mut self,
        binding: &mut B,
        proposal: Proposal,
        plan: Plan,
        now: Reading,
    ) -> Result<Outcome, Error> {
        let handle = self.handle(&proposal)?;
        let operation = proposal.operation().clone();
        let ticket = self.submit(proposal, plan)?;
        self.drive(binding, Some(ticket)).await?;
        match self.take(ticket) {
            Some(Answer::Outcome(Outcome::Unknown(_))) | None => {}
            Some(Answer::Outcome(outcome)) => return Ok(outcome),
            Some(Answer::Lookup(_) | Answer::Recovered(_)) => return Ok(Outcome::Unknown(operation)),
        }
        // A lost reply stops the driver. The start settles the work that the crash cut, then the recovery decides.
        self.start(now);
        self.run(binding).await?;
        let Ok(ticket) = self.recover(handle, now) else {
            return Ok(Outcome::Unknown(operation));
        };
        self.drive(binding, Some(ticket)).await?;
        Ok(match self.take(ticket) {
            Some(Answer::Recovered(Recovered::Committed(receipt))) => Outcome::Accepted(receipt),
            Some(Answer::Recovered(Recovered::Fresh)) => Outcome::Conflict,
            Some(Answer::Recovered(Recovered::Refused(error))) => Outcome::Refused(error),
            _ => Outcome::Unknown(operation),
        })
    }
}
