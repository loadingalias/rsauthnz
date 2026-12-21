//! A quoted extension must never give the document its cache lifetime.
#![no_main]

use core::time::Duration;

use libfuzzer_sys::fuzz_target;

#[path = "../../rsauthnz-rsnetwork/src/documents/cache.rs"]
mod cache;

fuzz_target!(|input: &[u8]| {
    const HEAD_BYTES_MAX: usize = 64 * 1024;
    if input.len() > HEAD_BYTES_MAX {
        return;
    }
    let _ = cache::max_age(input);
    let mut field = b"x=\"".to_vec();
    for &byte in input {
        if matches!(byte, b'"' | b'\\') {
            field.push(b'\\');
        }
        field.push(byte);
    }
    field.extend_from_slice(b", max-age=1, x\" , Max-Age=620");
    assert_eq!(cache::max_age(&field), Some(Duration::from_secs(620)));
});
