//! The scan of freed heap blocks for a secret, shared by the residue tests.
//!
//! A test binary that includes this module gets its global allocator. While a thread arms it, the allocator copies
//! each block that the thread frees through the OS, before it releases the block, and it counts each block that holds
//! a part of the key. Then it clears the block. The system allocator can give a freed block to a later allocation with
//! its bytes, as glibc does. Thus the count of a later free never holds the bytes of an earlier one. The OS copy reads
//! the bytes as the hardware holds them, so no Rust load reads memory that is not initialized, such as the padding of
//! a structure.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::Cell;
use std::alloc::System;
use std::sync::OnceLock;

/// The bytes of a part of the secret that the scan looks for.
const PART: usize = 16;
/// The most bytes that one copy through the OS reads.
const CHUNK: usize = 4096;

/// The secret that the scan looks for, which each test sets once, before its first scan.
pub(crate) static KEY: OnceLock<Vec<u8>> = OnceLock::new();

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static FOUND: Cell<usize> = const { Cell::new(0) };
    static FAILED: Cell<usize> = const { Cell::new(0) };
}

/// The allocator of the test binary: the system allocator, with a scan of each block that an armed thread frees.
struct Scan;

#[global_allocator]
static ALLOCATOR: Scan = Scan;

#[expect(
    unsafe_code,
    reason = "a global allocator that scans and clears each freed block before the system frees it"
)]
// SAFETY: each call goes to `System` with the same arguments. `dealloc` reads the block through the OS and clears it
// before it releases it, and the scan allocates nothing.
unsafe impl GlobalAlloc for Scan {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if ARMED.get() {
            ARMED.set(false);
            scan(block.addr(), layout.size());
            for at in 0..layout.size() {
                // SAFETY: the block has `layout.size()` bytes, and the caller does not use it after this call. The
                // write is volatile, so the compiler keeps it before the free.
                unsafe { block.add(at).write_volatile(0) };
            }
            ARMED.set(true);
        }
        // SAFETY: the caller keeps the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(block, layout) }
    }
}

/// Counts the block of `size` bytes at `address` in `FOUND` if it holds a part of the key, and in `FAILED` if the OS
/// cannot copy it.
fn scan(address: usize, size: usize) {
    let Some(key) = KEY.get() else { return };
    let mut chunk = [0; CHUNK];
    let mut at = 0;
    while at < size {
        let len = (size - at).min(CHUNK);
        if !os::copy(address + at, &mut chunk[..len]) {
            FAILED.set(FAILED.get() + 1);
            return;
        }
        if chunk[..len]
            .windows(PART)
            .any(|bytes| key.windows(PART).any(|part| part == bytes))
        {
            FOUND.set(FOUND.get() + 1);
            return;
        }
        if at + len == size {
            return;
        }
        // The chunks overlap, so the scan also finds a part that crosses the end of a chunk.
        at += len - (PART - 1);
    }
}

/// The blocks that hold a part of the key, of those that this thread frees in `work`.
pub(crate) fn freed_with_key(work: impl FnOnce()) -> usize {
    FOUND.set(0);
    ARMED.set(true);
    work();
    ARMED.set(false);
    assert_eq!(FAILED.get(), 0, "the OS cannot copy a freed block");
    FOUND.get()
}

/// The copy of memory of this process through the OS.
#[cfg(target_os = "linux")]
pub(crate) mod os {
    use std::fs::File;
    use std::os::unix::fs::FileExt;
    use std::sync::OnceLock;

    static MEMORY: OnceLock<File> = OnceLock::new();

    /// Opens the memory of the process before a scan, because a scan allocates nothing.
    pub(crate) fn open() {
        MEMORY.get_or_init(|| File::open("/proc/self/mem").expect("open process memory for the residue scan"));
    }

    /// Copies the bytes at `address` into `out`, or gives false if the OS cannot read them.
    pub(crate) fn copy(address: usize, out: &mut [u8]) -> bool {
        MEMORY
            .get()
            .is_some_and(|memory| memory.read_exact_at(out, address as u64).is_ok())
    }
}

/// The copy of memory of this process through the OS.
#[cfg(target_os = "macos")]
pub(crate) mod os {
    /// The task port needs no setup.
    pub(crate) const fn open() {}

    /// Copies the bytes at `address` into `out`, or gives false if the OS cannot read them.
    #[expect(unsafe_code, reason = "mach_vm_read_overwrite copies memory of this task into `out`")]
    pub(crate) fn copy(address: usize, out: &mut [u8]) -> bool {
        unsafe extern "C" {
            static mach_task_self_: u32;
            fn mach_vm_read_overwrite(task: u32, address: u64, size: u64, data: u64, copied: *mut u64) -> i32;
        }
        let mut copied = 0;
        // SAFETY: the kernel reads memory of this task, and it writes at most `out.len()` bytes into `out`.
        let status = unsafe {
            mach_vm_read_overwrite(
                mach_task_self_,
                address as u64,
                out.len() as u64,
                out.as_mut_ptr().addr() as u64,
                &raw mut copied,
            )
        };
        status == 0 && copied == out.len() as u64
    }
}

/// The copy of memory of this process through the OS.
#[cfg(windows)]
pub(crate) mod os {
    use core::ffi::c_void;

    /// The process handle needs no setup.
    pub(crate) const fn open() {}

    /// Copies the bytes at `address` into `out`, or gives false if the OS cannot read them.
    #[expect(unsafe_code, reason = "ReadProcessMemory copies memory of this process into `out`")]
    pub(crate) fn copy(address: usize, out: &mut [u8]) -> bool {
        #[link(name = "kernel32", kind = "raw-dylib")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn ReadProcessMemory(
                process: *mut c_void,
                base: *const c_void,
                buffer: *mut c_void,
                size: usize,
                copied: *mut usize,
            ) -> i32;
        }
        let mut copied = 0;
        // SAFETY: the pseudo-handle of this process needs no close. The kernel reads memory of this process, and it
        // writes at most `out.len()` bytes into `out`.
        let done = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                core::ptr::without_provenance(address),
                out.as_mut_ptr().cast(),
                out.len(),
                &raw mut copied,
            )
        };
        done != 0 && copied == out.len()
    }
}
