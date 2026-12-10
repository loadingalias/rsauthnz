//! Client metadata documents: `bridge::Document::parse` of an untrusted body for a fixed client identifier, and of an
//! untrusted client identifier. A body over `bridge::DOCUMENT_BYTES_MAX` refuses with `DocumentError::Size`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rsauthnz::bridge::{DOCUMENT_BYTES_MAX, Document, DocumentError};
use rsauthnz::limits::Limits;

/// The client identifier of the bodies of the seeds.
const URL: &str = "https://agent.example/oauth/client.json";

fuzz_target!(|input: &[u8]| {
    let parsed = Document::parse(URL, input, Limits::default());
    if input.len() > DOCUMENT_BYTES_MAX {
        assert!(
            matches!(parsed, Err(DocumentError::Size)),
            "a document over the bound passed its limit"
        );
    }
    if let Ok(url) = str::from_utf8(input) {
        let _ = Document::parse(url, b"{}", Limits::default());
    }
});
