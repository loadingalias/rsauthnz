//! The cost of an `Auth` for a server that holds one `Auth` for each active tenant: the heap that an idle `Auth` with a
//! pool of one driver holds, and the time of its build.
//!
//! The heap is the bytes that the `Auth` holds after its build: the live bytes with the `Auth`, less the live bytes
//! after its drop, on one store that both builds share. The store keeps its own records, so the difference is the
//! `Auth` alone. The run prints it before the timed cells.
//!
//! `build/new store` builds on an empty memory binding: one start that installs the instance, and the commit of the
//! check value of the site secret. `build/joined store` builds on a store with its site record: one start that joins,
//! and one read of the two site records, the check value and the issuer key. Each build opens the secret of an in-memory custody, so the cells time the work of
//! the `Auth`, not of a custody. Each build seeds its root from the operating system, as production does.

use core::alloc::{GlobalAlloc, Layout};
use core::hint::black_box;
use core::pin::pin;
use core::sync::atomic::{AtomicIsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::alloc::System;
use std::sync::Mutex;

use criterion::{BatchSize, Criterion};
use rsauthnz::auth::Auth;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{self, Custody, Handle, Isolation, KeyId, Operation, Report};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::{ChaCha20Rng, SecretBytes};

/// The live bytes of the heap of the process.
static LIVE: AtomicIsize = AtomicIsize::new(0);

/// Counts the live bytes, then gives each call to the system allocator.
struct Counting;

#[expect(
    unsafe_code,
    reason = "a global allocator implements an unsafe trait; each method forwards to `System` unchanged"
)]
// SAFETY: each method gives its arguments, and the contract of its caller, to `System` with no change.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size().cast_signed(), Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`, which is also the contract of `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size().cast_signed(), Ordering::Relaxed);
        // SAFETY: `ptr` came from `System.alloc` with `layout`, through `Counting::alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// A custody that holds one secret in memory and no key.
struct Vault(Mutex<Option<[u8; 32]>>);

impl Custody for Vault {
    fn report(&self) -> Report {
        Report {
            owner: "the memory of the benchmark",
            plaintext: "the benchmark",
            zeroization: "none",
            recovery: "none",
            isolation: Isolation::User,
        }
    }

    fn enroll<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn rotate<'a>(&'a self, _: &'a Handle, _: KeyId, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn sign<'a>(&'a self, _: &'a Handle, _: Algorithm, _: &'a [u8], _: &'a mut ChaCha20Rng) -> Operation<'a, Vec<u8>> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn delete(&self, _: KeyId) -> Operation<'_, ()> {
        Box::pin(async { Err(custody::Error::Unknown) })
    }

    fn key<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn secret<'a>(&'a self, _: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        Box::pin(async move {
            let mut held = self.0.lock().expect("the vault");
            let secret = held.get_or_insert_with(|| {
                let mut secret = [0; 32];
                random.fill_bytes(&mut secret);
                secret
            });
            Ok(SecretBytes::new(*secret))
        })
    }
}

/// The output of a future of the memory binding, which is ready at its first poll.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

/// The clock of the benchmark: a fixed reading with a bound of one second.
fn clock() -> Reading {
    Reading::new(
        Duration::from_secs(1_800_000_000),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// An `Auth` with a pool of one driver on `store`, with the root generator of the operating system: two drivers on one
/// store need distinct identities.
fn build(store: Memory, vault: &Vault) -> Auth<Memory> {
    let builder = Auth::builder("https://app.example", "Example");
    ready(builder.build(store, vault, clock)).expect("an auth")
}

#[expect(
    clippy::print_stdout,
    reason = "the benchmark prints the heap of an `Auth` for its reader"
)]
fn main() {
    let vault = Vault(Mutex::new(None));
    let store = Memory::new(Schedule::None);
    drop(build(store.clone(), &vault));
    let before = LIVE.load(Ordering::Relaxed);
    let auth = build(store.clone(), &vault);
    let with = LIVE.load(Ordering::Relaxed);
    drop(auth);
    let after = LIVE.load(Ordering::Relaxed);
    println!("heap of an idle Auth with a pool of one driver: {} bytes", with - after);
    println!("growth of the store at a joined build: {} bytes", after - before);

    let mut criterion = Criterion::default().configure_from_args();
    let mut group = criterion.benchmark_group("build");
    group.bench_function("new store", |bench| {
        bench.iter_batched(
            || (Memory::new(Schedule::None), Vault(Mutex::new(None))),
            |(store, vault)| black_box(build(store, &vault)),
            BatchSize::SmallInput,
        );
    });
    group.bench_function("joined store", |bench| {
        bench.iter_batched(
            || store.clone(),
            |store| black_box(build(store, &vault)),
            BatchSize::SmallInput,
        );
    });
    group.finish();
    criterion.final_summary();
}
