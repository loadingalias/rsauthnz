//! Receipts: `receipt::Verifier::receipt` and `Verifier::checkpoint` of untrusted bytes. The site of `tests/receipt/`
//! signed one receipt and one later checkpoint, so no input gives another record, place, or checkpoint.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rsauthnz::limits::Limits;
use rsauthnz::receipt::{Checkpoint, Receipt, Verifier};

const RECEIPT: &[u8] = include_bytes!("../../tests/receipt/receipt.cbor");
const CHECKPOINT: &[u8] = include_bytes!("../../tests/receipt/checkpoint.cbor");
const KEYS: &[u8] = include_bytes!("../../tests/receipt/keys.cbor");

static SITE: LazyLock<(Verifier, Receipt<'_>, Checkpoint)> = LazyLock::new(|| {
    let verifier = Verifier::new("https://app.example", KEYS, Limits::default()).expect("the keys");
    let receipt = verifier.receipt(RECEIPT, None).expect("the receipt");
    let later = verifier.checkpoint(CHECKPOINT, Some(&receipt.checkpoint));
    (verifier, receipt, later.expect("the later checkpoint"))
});

fuzz_target!(|data: &[u8]| {
    let (verifier, receipt, later) = &*SITE;
    for earlier in [None, Some(&receipt.checkpoint)] {
        if let Ok(read) = verifier.receipt(data, earlier) {
            assert_eq!(read, *receipt, "another receipt passes");
        }
        if let Ok(read) = verifier.checkpoint(data, earlier) {
            assert_eq!(read, *later, "another checkpoint passes");
        }
    }
});
