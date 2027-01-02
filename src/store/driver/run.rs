//! The production loop of a driver on a binding: each effect goes to its primitive, and a lost reply resolves by
//! recovery. The conformance suite, the examples, and `Auth` all drive a binding through it.

use alloc::vec::Vec;

use super::{Answer, Driver, Effect, Error, Output, Plan, Recovered, Ticket};
use crate::store::{Journal, Store, read_many};
use crate::time::Reading;
use crate::transition::{Outcome, Proposal};

/// The output of the primitive call `effect` on `binding`, for [`Driver::give`].
///
/// # Errors
///
/// The error of the primitive. It is a crash, and nothing retries it: give [`Output::Failed`].
pub async fn execute<B: Store + Journal>(binding: &mut B, effect: Effect<'_>) -> Result<Output, <B as Store>::Error> {
    Ok(match effect {
        Effect::Start(after) => Output::Started(binding.start(after).await?),
        Effect::Instance => Output::Instance(binding.instance().await?),
        Effect::Read(key) => Output::Read(Store::read(binding, key).await?),
        Effect::ReadKeys(keys) => Output::Records(read_many(binding, &keys.iter().collect::<Vec<_>>()).await?),
        Effect::Commit(proposal, instance) => Output::Committed(binding.commit(proposal, instance).await?),
        Effect::Candidates(kind, before, limit) => Output::Candidates(binding.candidates(kind, before, limit).await?),
        Effect::Remove(keys, before, instance) => Output::Removed(binding.remove(keys, before, instance).await?),
        Effect::RaiseClock(latest) => Output::Raised(binding.raise_clock(latest).await?),
        Effect::Range(prefix, after, limit) => Output::Range(binding.range(prefix, after, limit).await?),
        Effect::Append(append, instance) => Output::Appended(binding.append(append, instance).await?),
        Effect::Sync(instance) => Output::Synced(binding.sync(instance).await?),
        Effect::ReadJournal(after, limit) => Output::Journal(Journal::read(binding, after, limit).await?),
    })
}

impl Driver {
    /// Gives each effect of the driver to `binding`, and each output back to the driver, until the driver waits for a
    /// request. It gives the error of the first primitive that failed, for a log: the driver stopped there, and it serves
    /// again only after a start.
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
    pub async fn run<B: Store + Journal>(&mut self, binding: &mut B) -> Result<Option<<B as Store>::Error>, Error> {
        let mut failed = None;
        self.drive(binding, None, &mut failed).await?;
        Ok(failed)
    }

    /// [`Driver::run`] for the caller of `ticket`. If the run loses an output, the next run also cancels `ticket`, so
    /// the driver keeps no answer that no caller takes. `failed` keeps the first error of a primitive.
    async fn drive<B: Store + Journal>(
        &mut self,
        binding: &mut B,
        ticket: Option<Ticket>,
        failed: &mut Option<<B as Store>::Error>,
    ) -> Result<(), Error> {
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
            let output = execute(binding, effect).await.unwrap_or_else(|error| {
                failed.get_or_insert(error);
                Output::Failed
            });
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
        let (outcome, _) = self.attempt(binding, proposal, plan, now).await?;
        Ok(outcome)
    }

    /// [`Driver::commit`], with the first error of a primitive.
    pub(crate) async fn attempt<B: Store + Journal>(
        &mut self,
        binding: &mut B,
        proposal: Proposal,
        plan: Plan,
        now: Reading,
    ) -> Result<(Outcome, Option<<B as Store>::Error>), Error> {
        let handle = self.handle(&proposal)?;
        let operation = proposal.operation().clone();
        let mut failed = None;
        let ticket = self.submit(proposal, plan)?;
        self.drive(binding, Some(ticket), &mut failed).await?;
        match self.take(ticket) {
            Some(Answer::Outcome(Outcome::Unknown(_))) | None => {}
            Some(Answer::Outcome(outcome)) => return Ok((outcome, failed)),
            Some(Answer::Lookup(_) | Answer::Recovered(_)) => return Ok((Outcome::Unknown(operation), failed)),
        }
        // A lost reply stops the driver. The start settles the work that the crash cut, then the recovery decides.
        self.start(now);
        self.drive(binding, None, &mut failed).await?;
        let Ok(ticket) = self.recover(handle, now) else {
            return Ok((Outcome::Unknown(operation), failed));
        };
        self.drive(binding, Some(ticket), &mut failed).await?;
        let outcome = match self.take(ticket) {
            Some(Answer::Recovered(Recovered::Committed(receipt))) => Outcome::Accepted(receipt),
            Some(Answer::Recovered(Recovered::Fresh)) => Outcome::Conflict,
            Some(Answer::Recovered(Recovered::Refused(error))) => Outcome::Refused(error),
            _ => Outcome::Unknown(operation),
        };
        Ok((outcome, failed))
    }
}
