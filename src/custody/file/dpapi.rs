//! DPAPI-NG of Windows: the protection of a secret to the user of the process, under the descriptor `LOCAL=user`. The
//! declarations are the system ABI of `ncrypt`.
//!
//! Each output buffer of DPAPI-NG comes from [`allocate`] of this module, through `NCRYPT_ALLOC_PARA`, so it is memory
//! of the allocator of the process. [`release`] clears it before its free, so a plaintext that DPAPI-NG gives never
//! stays in a freed block.

use alloc::alloc::Global;
use alloc::vec::Vec;
use core::alloc::{Allocator, Layout};
use core::ffi::c_void;
use core::mem::DropGuard;
use core::ptr::{self, NonNull};

use crate::custody::Error;

/// `NCRYPT_DESCRIPTOR_HANDLE`.
type Descriptor = *mut c_void;

/// `NCRYPT_SILENT_FLAG`: the call shows no dialog, and refuses a protection that needs one.
const SILENT: u32 = 0x40;
/// The bytes before each block of [`allocate`]: the length of its payload, at the alignment of the block.
const HEADER: usize = 16;
#[expect(clippy::cast_possible_truncation, reason = "the structure has 24 bytes")]
const PARA_BYTES: u32 = size_of::<AllocPara>() as u32;

/// `NCRYPT_ALLOC_PARA`: the allocator of each output buffer.
#[repr(C)]
struct AllocPara {
    size: u32,
    allocate: unsafe extern "system" fn(usize) -> *mut c_void,
    release: unsafe extern "system" fn(*mut c_void),
}

/// The allocator of each output buffer of DPAPI-NG.
static PARA: AllocPara = AllocPara {
    size: PARA_BYTES,
    allocate,
    release,
};

#[link(name = "ncrypt", kind = "raw-dylib")]
#[expect(unsafe_code, reason = "the system ABI of DPAPI-NG")]
unsafe extern "system" {
    fn NCryptCreateProtectionDescriptor(text: *const u16, flags: u32, descriptor: *mut Descriptor) -> i32;
    fn NCryptCloseProtectionDescriptor(descriptor: Descriptor) -> i32;
    fn NCryptProtectSecret(
        descriptor: Descriptor,
        flags: u32,
        data: *const u8,
        len: u32,
        memory: *const AllocPara,
        window: *mut c_void,
        blob: *mut *mut u8,
        blob_len: *mut u32,
    ) -> i32;
    fn NCryptUnprotectSecret(
        descriptor: *mut Descriptor,
        flags: u32,
        blob: *const u8,
        blob_len: u32,
        memory: *const AllocPara,
        window: *mut c_void,
        data: *mut *mut u8,
        data_len: *mut u32,
    ) -> i32;
}

/// A block of [`allocate`] that DPAPI-NG filled: its bytes, cleared when it drops.
pub(super) struct Block {
    data: *mut u8,
    len: usize,
}

impl Block {
    /// The bytes of the block.
    #[expect(unsafe_code, reason = "the block owns `len` initialized bytes at `data`")]
    pub(super) const fn bytes(&self) -> &[u8] {
        // SAFETY: DPAPI-NG wrote `len` bytes at `data`, a block of `allocate` that this value owns until it drops.
        unsafe { core::slice::from_raw_parts(self.data, self.len) }
    }
}

impl Drop for Block {
    #[expect(unsafe_code, reason = "the block came from `allocate`, and this is its last use")]
    fn drop(&mut self) {
        // SAFETY: `data` is a block of `allocate`, or null, that no other value frees.
        unsafe { release(self.data.cast()) };
    }
}

/// The DPAPI-NG blob of `data`, protected to the user of the process.
///
/// # Errors
///
/// [`Error::Vault`] with the `SECURITY_STATUS` of a refusal of DPAPI-NG.
#[expect(unsafe_code, reason = "NCryptProtectSecret with the allocator of this module")]
pub(super) fn protect(data: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u32::try_from(data.len()).map_err(|_| Error::Mismatch)?;
    with_descriptor(|descriptor| {
        let (mut blob, mut blob_len) = (ptr::null_mut(), 0);
        // SAFETY: `data` has `len` bytes, `PARA` lives for the program, a null window is valid with the silent flag,
        // and each out pointer is a valid place for its result.
        let status = unsafe {
            NCryptProtectSecret(
                descriptor,
                SILENT,
                data.as_ptr(),
                len,
                &raw const PARA,
                ptr::null_mut(),
                &raw mut blob,
                &raw mut blob_len,
            )
        };
        let block = block(status, blob, blob_len)?;
        Ok(block.bytes().to_vec())
    })
}

/// The data of the DPAPI-NG blob `blob`, which only the user that protected it opens.
///
/// # Errors
///
/// [`Error::Vault`] with the `SECURITY_STATUS` of a refusal of DPAPI-NG, such as a blob of another user or a changed
/// blob, and [`Error::Mismatch`] for a blob longer than 4 GiB.
#[expect(unsafe_code, reason = "NCryptUnprotectSecret with the allocator of this module")]
pub(super) fn unprotect(blob: &[u8]) -> Result<Block, Error> {
    let blob_len = u32::try_from(blob.len()).map_err(|_| Error::Mismatch)?;
    let (mut data, mut len) = (ptr::null_mut(), 0);
    // SAFETY: `blob` has `blob_len` bytes, a null descriptor out pointer is valid, `PARA` lives for the program, a null
    // window is valid with the silent flag, and each out pointer is a valid place for its result.
    let status = unsafe {
        NCryptUnprotectSecret(
            ptr::null_mut(),
            SILENT,
            blob.as_ptr(),
            blob_len,
            &raw const PARA,
            ptr::null_mut(),
            &raw mut data,
            &raw mut len,
        )
    };
    block(status, data, len)
}

/// The block of a call with the status `status` that wrote `len` bytes at `data`.
fn block(status: i32, data: *mut u8, len: u32) -> Result<Block, Error> {
    let block = Block {
        data,
        len: usize::try_from(len).map_err(|_| Error::Mismatch)?,
    };
    if status != 0 {
        return Err(Error::Vault(status));
    }
    (!block.data.is_null()).ok_or(Error::Vault(status))?;
    Ok(block)
}

/// Runs `f` with the protection descriptor `LOCAL=user`.
#[expect(
    unsafe_code,
    reason = "NCryptCreateProtectionDescriptor gives a handle that the guard closes"
)]
fn with_descriptor<T>(f: impl FnOnce(Descriptor) -> Result<T, Error>) -> Result<T, Error> {
    let text: Vec<u16> = "LOCAL=user\0".encode_utf16().collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: `text` is a NUL-terminated UTF-16 string, and `descriptor` is a valid place for the result.
    let status = unsafe { NCryptCreateProtectionDescriptor(text.as_ptr(), 0, &raw mut descriptor) };
    if status != 0 {
        return Err(Error::Vault(status));
    }
    let descriptor = DropGuard::new(descriptor, |descriptor| {
        // SAFETY: the descriptor is the valid handle that the create gave, and this is its last use.
        unsafe { NCryptCloseProtectionDescriptor(descriptor) };
    });
    f(*descriptor)
}

/// `PFN_NCRYPT_ALLOC`: a block of `size` bytes after a header that holds `size`, or null.
///
/// # Safety
///
/// None: each `size` is valid, and a size that no layout holds gives null. The function is `unsafe` only because the
/// type of `NCRYPT_ALLOC_PARA` names an `unsafe` function.
#[expect(unsafe_code, reason = "a raw allocation that `release` frees")]
unsafe extern "system" fn allocate(size: usize) -> *mut c_void {
    let Some(layout) = size
        .checked_add(HEADER)
        .and_then(|total| Layout::from_size_align(total, HEADER).ok())
    else {
        return ptr::null_mut();
    };
    let Ok(block) = Global.allocate(layout) else {
        return ptr::null_mut();
    };
    let base = block.cast::<u8>().as_ptr();
    // SAFETY: the block has at least `HEADER` bytes, and the payload starts after them.
    unsafe {
        base.cast::<usize>().write_unaligned(size);
        base.add(HEADER).cast()
    }
}

/// `PFN_NCRYPT_FREE`: clears the block of [`allocate`] at `payload` with volatile writes, so the compiler keeps them,
/// and then frees it. A null pointer does nothing.
///
/// # Safety
///
/// `payload` is null or a payload that [`allocate`] gave and that no call freed.
#[expect(unsafe_code, reason = "frees a block of `allocate`")]
unsafe extern "system" fn release(payload: *mut c_void) {
    let Some(payload) = NonNull::new(payload.cast::<u8>()) else {
        return;
    };
    // SAFETY: the caller gives a payload of `allocate`, whose header holds the size of the payload, so the block has
    // `HEADER + size` bytes at `base` and the same layout as at its allocation.
    unsafe {
        let base = payload.sub(HEADER);
        let size = base.cast::<usize>().read_unaligned();
        let total = size.unchecked_add(HEADER);
        for at in 0..total {
            base.add(at).write_volatile(0);
        }
        Global.deallocate(base, Layout::from_size_align_unchecked(total, HEADER));
    }
}
