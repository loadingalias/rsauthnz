//! The clear of the stack after the work of a secret.
//!
//! Each owner of a secret clears its own memory when it drops. A move by value, and a spill of a kernel such as a hash
//! or a generator, can still leave a copy in a stack frame that returned. A later frame at the same addresses can copy
//! those bytes to the heap, for example in the padding of a value that `Box::new` moves there. So each operation that
//! handles a secret runs that work through [`cleared`], which zeroes the stack where the work ran. libsodium's
//! `sodium_stackzero` uses the same defense. It does not clear registers or a copy that the work stored elsewhere.

use core::hint::black_box;

/// The bytes of the stack that [`cleared`] zeroes below its own frame. The deepest stale copy that the residue tests
/// found was between 16 and 24 KiB below the boundary, in the test build of the bootstrap issue on aarch64. This size
/// keeps more than twice that depth. Each secret operation needs this free stack on its thread.
const CLEAR_BYTES: usize = 64 * 1024;

/// Runs `work` in frames below the frame of this function, then zeroes [`CLEAR_BYTES`] of the stack below it, where
/// those frames were, and gives the value of `work`.
#[inline(never)]
pub(crate) fn cleared<T>(work: impl FnOnce() -> T) -> T {
    let value = below(work);
    zero();
    value
}

/// Runs `work` in its own frame, below the frame of [`cleared`].
#[inline(never)]
fn below<T>(work: impl FnOnce() -> T) -> T {
    work()
}

/// Writes zeros over [`CLEAR_BYTES`] of the stack below the frame of [`cleared`]. The address of the zeros escapes to
/// `black_box`, so the compiler keeps the writes.
#[inline(never)]
fn zero() {
    let mut bytes = [0_u8; CLEAR_BYTES];
    black_box(&mut bytes);
}
