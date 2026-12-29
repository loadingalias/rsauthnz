//! The bounded pool of commit drivers of an [`Auth`](super::Auth), and its wait queue.
//!
//! Each driver of the pool is an independent committer on its own handle of the store, under the rules of several
//! application servers, so the pool adds no rule to the commit protocol. A request takes a free driver, or it waits in
//! a queue of at most [`Admission::waiting_max`] places. The pool waits with wakers only, so it runs on any executor.
//!
//! Requests that change one record take turns: one of them at a time has a driver, so they do not conflict, and a burst
//! of them leaves the other drivers to other requests. A free driver goes to the first waiting request whose turn it is.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::future::poll_fn;
use core::mem::DropGuard;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rscrypto::ChaCha20Rng;

use crate::store::driver::Driver;
use crate::transition::Key;

/// The admission limits of the commits of an [`Auth`](super::Auth).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// The most requests that wait for a driver. The next one refuses with overload.
    pub waiting_max: usize,
    /// The most requests of one share key, such as one passkey, that wait for a driver or hold one. The next one
    /// refuses with overload, so a flood of one key leaves places for each other key.
    pub share_max: usize,
    /// The commit budget: one commit in each interval, and at most this many intervals ahead of the clock. `None` sets
    /// no budget.
    pub budget: Option<Budget>,
}

/// A commit budget: at most `burst` commits at one time, and one more in each `interval`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// The time of one commit at the rate of the budget.
    pub interval: Duration,
    /// The most commits at one time.
    pub burst: u32,
}

/// The pool was full: no driver is free, and the queue or the share of the key has no place. Nothing committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Overload;

/// A driver of the pool, with its own handle of the store and its own generator.
#[derive(Debug)]
pub(super) struct Driven<S> {
    pub(super) store: S,
    pub(super) driver: Driver,
    pub(super) random: ChaCha20Rng,
    /// The estimate of the latest raise of the clock record by this driver.
    pub(super) raised: Option<Duration>,
    /// The turn of the request that has the driver.
    pub(super) turn: Option<Key>,
}

#[derive(Debug)]
pub(super) struct Pool<S> {
    state: Mutex<State<S>>,
    limits: Admission,
}

#[derive(Debug)]
struct State<S> {
    free: Vec<Driven<S>>,
    /// The waiting requests, first in first out. While a driver is free, each one waits for its turn.
    waiting: VecDeque<Waiter>,
    /// The drivers that went to a waiting request that did not take it yet.
    granted: Vec<(u64, Driven<S>)>,
    /// The turn of each request that has a driver.
    turns: Vec<Key>,
    /// The number of the next waiting request.
    next: u64,
    /// The requests of each share key.
    shares: BTreeMap<Box<[u8]>, usize>,
    /// The time of the next commit at the rate of the budget.
    commit_next: Duration,
}

#[derive(Debug)]
struct Waiter {
    id: u64,
    turn: Option<Key>,
    waker: Option<Waker>,
}

impl<S> State<S> {
    /// Whether no request has the turn `turn`.
    fn is_free(&self, turn: Option<&Key>) -> bool {
        turn.is_none_or(|turn| !self.turns.contains(turn))
    }
}

impl<S> Pool<S> {
    pub(super) fn new(free: Vec<Driven<S>>, limits: Admission) -> Self {
        Self {
            state: Mutex::new(State {
                free,
                waiting: VecDeque::new(),
                granted: Vec::new(),
                turns: Vec::new(),
                next: 0,
                shares: BTreeMap::new(),
                commit_next: Duration::ZERO,
            }),
            limits,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<S>> {
        // Each critical section leaves the state whole, also when a waker panics after it.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A free driver, after a wait in the queue when none is free or when another request has the turn `turn`. The request
    /// first takes a place of the key `share`.
    pub(super) async fn acquire(
        &self,
        share: Option<&[u8]>,
        turn: Option<&Key>,
    ) -> Result<(Driven<S>, Option<Share<'_, S>>), Overload> {
        let (id, share) = {
            let mut state = self.lock();
            if let Some(key) = share {
                let held = state.shares.get(key).copied().unwrap_or(0);
                (held < self.limits.share_max).ok_or(Overload)?;
                state.shares.insert(key.into(), held.saturating_add(1));
            }
            let share = share.map(|key| Share {
                pool: self,
                key: key.into(),
            });
            if state.is_free(turn)
                && let Some(mut driven) = state.free.pop()
            {
                state.turns.extend(turn.cloned());
                driven.turn = turn.cloned();
                return Ok((driven, share));
            }
            if state.waiting.len() >= self.limits.waiting_max {
                drop(state);
                return Err(Overload);
            }
            let id = state.next;
            state.next = state.next.wrapping_add(1);
            state.waiting.push_back(Waiter {
                id,
                turn: turn.cloned(),
                waker: None,
            });
            (id, share)
        };
        // A request that stops waiting gives its place, or its driver, to the next one.
        let waiting = DropGuard::new(id, |id| self.abandon(id));
        let driven = poll_fn(|context| self.poll_grant(id, context)).await;
        DropGuard::dismiss(waiting);
        Ok((driven, share))
    }

    /// A free driver, or `None` when no driver is free. It never waits, so a caller that holds a driver of the pool can
    /// call it.
    pub(super) fn idle(&self) -> Option<Driven<S>> {
        self.lock().free.pop()
    }

    fn poll_grant(&self, id: u64, context: &Context<'_>) -> Poll<Driven<S>> {
        let mut state = self.lock();
        if let Some(at) = state.granted.iter().position(|(granted, _)| *granted == id) {
            let (_, driven) = state.granted.swap_remove(at);
            return Poll::Ready(driven);
        }
        if let Some(waiter) = state.waiting.iter_mut().find(|waiter| waiter.id == id) {
            waiter.waker = Some(context.waker().clone());
        }
        Poll::Pending
    }

    /// The end of the wait of `id` before it took its driver.
    fn abandon(&self, id: u64) {
        let granted = {
            let mut state = self.lock();
            state.waiting.retain(|waiter| waiter.id != id);
            let at = state.granted.iter().position(|(granted, _)| *granted == id);
            at.map(|at| state.granted.swap_remove(at).1)
        };
        if let Some(driven) = granted {
            self.release(driven);
        }
    }

    /// Ends the turn of `driven`, and gives it to the first waiting request whose turn is free, or keeps it free.
    pub(super) fn release(&self, mut driven: Driven<S>) {
        let waker = {
            let mut state = self.lock();
            let ended = driven.turn.take();
            state.turns.retain(|turn| Some(turn) != ended.as_ref());
            let mut waiting = state.waiting.iter();
            let next = waiting.position(|waiter| state.is_free(waiter.turn.as_ref()));
            match next.and_then(|at| state.waiting.remove(at)) {
                Some(waiter) => {
                    state.turns.extend(waiter.turn.clone());
                    driven.turn = waiter.turn;
                    state.granted.push((waiter.id, driven));
                    waiter.waker
                }
                None => {
                    state.free.push(driven);
                    None
                }
            }
        };
        // The waker runs with no lock held.
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Charges the budget with one commit at `now`, the estimate of the clock.
    pub(super) fn charge(&self, now: Duration) -> Result<(), Overload> {
        let Some(budget) = self.limits.budget else {
            return Ok(());
        };
        let mut state = self.lock();
        let next = state.commit_next.max(now).saturating_add(budget.interval);
        (next.saturating_sub(now) <= budget.interval.saturating_mul(budget.burst)).ok_or(Overload)?;
        state.commit_next = next;
        Ok(())
    }
}

/// A place of a share key in a pool. Its drop gives the place back.
#[derive(Debug)]
pub(super) struct Share<'a, S> {
    pool: &'a Pool<S>,
    key: Box<[u8]>,
}

impl<S> Drop for Share<'_, S> {
    fn drop(&mut self) {
        let mut state = self.pool.lock();
        if let Some(held) = state.shares.get_mut(&self.key) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                state.shares.remove(&self.key);
            }
        }
    }
}
