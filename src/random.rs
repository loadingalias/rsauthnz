//! The random generator of the operating system.
//!
//! Each random value of this crate comes from a seeded [`ChaCha20Rng`](rscrypto::ChaCha20Rng) that the caller gives.
//! [`system`] seeds one from the operating system. [`Auth`](crate::auth::Auth) takes it as its root, and derives the
//! generator of each part from it with [`child`](rscrypto::ChaCha20Rng::child), so one seed replays the whole stack.
//!
//! Linux, Android, macOS, and Windows have [`system`]. The host of another target seeds the generator from its own source
//! with [`try_generate_with`](rscrypto::ChaCha20Rng::try_generate_with), such as `crypto.getRandomValues` in a browser and
//! `SecRandomCopyBytes` on iOS.

/// A generator with a seed of 32 bytes from the operating system: `getrandom` on Linux, `getentropy` on macOS, and
/// `ProcessPrng` on Windows.
///
/// Cost class: [`External`](crate::limits::Class::External). One read of the operating system.
///
/// # Panics
///
/// If the operating system gives no entropy, such as in a sandbox that refuses the call.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", windows))]
#[must_use]
pub fn system() -> rscrypto::ChaCha20Rng {
    rscrypto::ChaCha20Rng::try_generate().expect("the operating system gives entropy")
}
