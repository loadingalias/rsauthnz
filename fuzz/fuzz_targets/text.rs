//! The check of text shown to a person: `text::check` of untrusted text.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rsauthnz::text;

fuzz_target!(|input: &[u8]| {
    if let Ok(text) = str::from_utf8(input) {
        // Each text gives a result: the decomposition of a run that the check admits fits its fixed buffer.
        let _result = text::check(text);
    }
});
