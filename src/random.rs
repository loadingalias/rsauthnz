//! The random generator of the operating system.
//!
//! Each random value of this crate comes from a seeded [`ChaCha20Rng`] that the caller gives. [`system`] seeds one from
//! the operating system. [`Auth`](crate::auth::Auth) takes it as its root, and derives the generator of each part from
//! it with [`ChaCha20Rng::child`], so one seed replays the whole stack. A target with no source of the operating
//! system, such as `wasm32-unknown-unknown`, has no [`system`]: its host seeds the generator with
//! [`ChaCha20Rng::try_generate_with`] and its own source, such as `crypto.getRandomValues` in a browser.

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
use core::random::Rng as _;

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
use rscrypto::ChaCha20Rng;

/// A generator with a seed of 32 bytes from the operating system: `getrandom` on Linux, `CCRandomGenerateBytes` on
/// macOS and iOS, and `ProcessPrng` on Windows, through `std::random::SystemRng` of the pinned toolchain. No entropy
/// crate takes part.
///
/// Cost class: [`External`](crate::limits::Class::External). One read of the operating system.
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
#[must_use]
pub fn system() -> ChaCha20Rng {
    let Ok(random) = ChaCha20Rng::try_generate_with(|seed| {
        std::random::SystemRng.fill_bytes(seed);
        Ok::<_, !>(())
    });
    random
}
