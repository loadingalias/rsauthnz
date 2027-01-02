//! A store whose commits wait at a gate, so a test selects what comes before a commit.

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::task::{Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use rsauthnz::store::journal::Append;
use rsauthnz::store::{
    Commit, Declaration, Entry, Expiry, Insert, Inserted, Instance, Journal, JournalWrite, Kind, Raise, Record,
    Sequence, Store,
};
use rsauthnz::transition::{Key, OperationId, Proposal};

/// The binding `inner`, whose commits wait at a gate. Each other call goes to `inner` at once.
#[derive(Clone)]
pub(crate) struct Held<S> {
    pub(crate) inner: S,
    gate: Arc<Mutex<Gate>>,
}

#[derive(Default)]
struct Gate {
    /// The commits that pass before each later one waits, or `None` while the gate is open.
    passes: Option<usize>,
    /// The commits that reached the gate since [`Held::pass`].
    arrived: usize,
    /// The operation of each commit that reached the gate.
    sent: Vec<OperationId>,
    waiting: Vec<Waker>,
}

impl<S> Held<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            gate: Arc::default(),
        }
    }

    /// Closes the gate after the next `commits` commits, and counts the commits from zero.
    pub(crate) fn pass(&self, commits: usize) {
        let mut gate = self.gate.lock().expect("the gate");
        gate.passes = Some(commits);
        gate.arrived = 0;
    }

    pub(crate) fn open(&self) {
        let waiting = {
            let mut gate = self.gate.lock().expect("the gate");
            gate.passes = None;
            core::mem::take(&mut gate.waiting)
        };
        waiting.into_iter().for_each(Waker::wake);
    }

    pub(crate) fn arrived(&self) -> usize {
        self.gate.lock().expect("the gate").arrived
    }

    pub(crate) fn sent(&self) -> Vec<OperationId> {
        self.gate.lock().expect("the gate").sent.clone()
    }
}

impl<S: Store> Store for Held<S> {
    type Error = S::Error;

    fn declaration(&self) -> Declaration {
        self.inner.declaration()
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, S::Error> {
        self.inner.start(after).await
    }

    async fn instance(&mut self) -> Result<Instance, S::Error> {
        self.inner.instance().await
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, S::Error> {
        self.inner.read(key).await
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], S::Error> {
        self.inner.read_keys(keys).await
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, S::Error> {
        let mut number = None;
        poll_fn(|context| {
            let mut gate = self.gate.lock().expect("the gate");
            let number = *number.get_or_insert_with(|| {
                gate.arrived += 1;
                gate.sent.push(proposal.operation().id.clone());
                gate.arrived
            });
            if gate.passes.is_some_and(|passes| number > passes) {
                gate.waiting.push(context.waker().clone());
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        self.inner.commit(proposal, instance).await
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, S::Error> {
        self.inner.insert_replay(insert).await
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, S::Error> {
        self.inner.candidates(kind, before, limit).await
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, S::Error> {
        self.inner.remove(keys, before, instance).await
    }

    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, S::Error> {
        self.inner.settle(after).await
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<Raise, S::Error> {
        self.inner.raise_clock(latest).await
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, S::Error> {
        self.inner.range(prefix, after, limit).await
    }
}

impl<S: Journal> Journal for Held<S> {
    type Error = <S as Journal>::Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, <S as Journal>::Error> {
        self.inner.append(append, instance).await
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, <S as Journal>::Error> {
        self.inner.sync(instance).await
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, <S as Journal>::Error> {
        Journal::read(&mut self.inner, after, limit).await
    }
}
