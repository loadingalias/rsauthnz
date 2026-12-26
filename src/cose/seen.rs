//! The signatures that a trusted key verified before.

use alloc::collections::BTreeSet;
use core::mem;
use std::sync::{PoisonError, RwLock};

/// The most digests of one generation. A key keeps two generations.
pub(super) const GENERATION_MAX: usize = 1 << 14;

/// The digests of the messages with their signatures that one key verified. A signature check has the same result for
/// the same input, so the key does it once. Only a signature that verified enters, so a peer cannot fill the set with
/// other input. A use moves a digest to the new generation, and the old generation ends when the new one is full. Thus
/// the set keeps each digest in use, and it has a bound with no clock.
#[derive(Default)]
pub(super) struct Seen(RwLock<[BTreeSet<[u8; 32]>; 2]>);

impl Seen {
    /// Runs `verify`, unless it passed for `digest` before.
    pub(super) fn once<E>(&self, digest: [u8; 32], verify: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        let held = |generation: usize| {
            let generations = self.0.read().unwrap_or_else(PoisonError::into_inner);
            generations[generation].contains(&digest)
        };
        if held(0) {
            return Ok(());
        }
        if !held(1) {
            verify()?;
        }
        let [new, old] = &mut *self.0.write().unwrap_or_else(PoisonError::into_inner);
        if new.len() == GENERATION_MAX {
            *old = mem::take(new);
        }
        new.insert(digest);
        Ok(())
    }
}
