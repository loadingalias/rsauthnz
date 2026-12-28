//! The clock of a site in the tests.

use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::time::{Reading, ReadingSource};

/// The first second of each clock.
pub(crate) const START: u64 = 1_800_000_000;

/// Whole seconds that the test moves, with a bound of one second. Each clone gives the same time.
#[derive(Clone)]
pub(crate) struct Clock(Arc<AtomicU64>);

impl Clock {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU64::new(START)))
    }

    pub(crate) fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    pub(crate) fn now(&self) -> Reading {
        Reading::new(
            Duration::from_secs(self.0.load(Ordering::SeqCst)),
            Some(Duration::from_secs(1)),
            ReadingSource::Caller,
        )
    }

    /// The readings of the clock, for a server or a store.
    pub(crate) fn reading(&self) -> impl Fn() -> Reading + Send + Sync + 'static {
        let clock = self.clone();
        move || clock.now()
    }
}
