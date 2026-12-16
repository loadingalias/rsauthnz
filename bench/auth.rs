//! The cost of an `Auth` for a server that holds one `Auth` for each active tenant: the heap that an idle `Auth` with a
//! pool of one driver holds, and the time of its build.
//!
//! The heap is the bytes that the `Auth` holds after its build: the live bytes with the `Auth`, less the live bytes
//! after its drop, on one store that both builds share. The store keeps its own records, so the difference is the
//! `Auth` alone. The store and the custody stay live through both readings.
//!
//! A new store needs activation. A join reads an existing site. The configured site also has a composite issuer,
//! an authorization policy and a bridge. Each build seeds its root from the operating system.

mod tenant;

use core::alloc::{GlobalAlloc, Layout};
use core::hint::black_box;
use core::pin::pin;
use core::sync::atomic::{AtomicIsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::alloc::System;
use std::sync::Arc;

use criterion::{BatchSize, Criterion};
use rsauthnz::auth::Auth;
use rsauthnz::bridge::CONFIGURED_MAX;
use rsauthnz_conformance::memory::{Memory, Schedule};
use tenant::{Vault, clock, configured};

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

/// The output of a future of the memory binding, which is ready at its first poll.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

fn build(store: Memory, vault: &Arc<Vault>, clients: Option<usize>) -> Auth<Memory> {
    let site = match clients {
        None => Auth::builder("https://app.example", "Example"),
        Some(count) => configured(vault, count),
    };
    ready(site.build(store, vault, clock)).expect("an auth")
}

#[expect(
    clippy::print_stdout,
    reason = "the benchmark reports the retained bytes of the site and the store"
)]
fn heap(name: &str, build: impl FnOnce() -> Auth<Memory>) {
    let before = LIVE.load(Ordering::Relaxed);
    let auth = build();
    let with = LIVE.load(Ordering::Relaxed);
    drop(auth);
    let after = LIVE.load(Ordering::Relaxed);
    println!(
        "{name}: {} bytes idle, {} bytes of store growth",
        with - after,
        after - before
    );
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let mut group = criterion.benchmark_group("build");
    group.bench_function("new store", |bench| {
        bench.iter_batched(
            || (Memory::new(Schedule::None), Arc::default()),
            |(store, vault)| black_box(build(store, &vault, None)),
            BatchSize::SmallInput,
        );
    });
    for (name, clients) in [
        ("joined store", None),
        ("joined with issuer, policy and bridge", Some(1)),
    ] {
        let vault = Arc::default();
        let store = Memory::new(Schedule::None);
        let join = |store| build(store, &vault, clients);
        // Activate the store. Then move the mark past the site records, as in the PostgreSQL measurement.
        drop(join(store.clone()));
        drop(join(store.clone()));
        heap(name, || join(store.clone()));
        if clients.is_some() {
            heap("bridge at the client limit", || {
                build(store.clone(), &vault, Some(CONFIGURED_MAX))
            });
        }
        group.bench_function(name, |bench| {
            bench.iter_batched(|| store.clone(), |store| black_box(join(store)), BatchSize::SmallInput);
        });
    }
    group.finish();
    criterion.final_summary();
}
