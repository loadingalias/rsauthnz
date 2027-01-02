//! Receipts: `receipt::Verifier::receipt`, `Verifier::checkpoint`, and `Verifier::proof` of untrusted bytes. The sites of
//! `tests/receipt/` signed one receipt, one later checkpoint, and one proof, so no input gives another one.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rsauthnz::limits::Limits;
use rsauthnz::receipt::{Checkpoint, Proof, Receipt, Verifier};

const RECEIPT: &[u8] = include_bytes!("../../tests/receipt/receipt.cbor");
const CHECKPOINT: &[u8] = include_bytes!("../../tests/receipt/checkpoint.cbor");
const KEYS: &[u8] = include_bytes!("../../tests/receipt/keys.cbor");
const PROOF: &str = include_str!("../../tests/receipt/proof.txt");
const PROOF_KEYS: &[u8] = include_bytes!("../../tests/receipt/proof-keys.cbor");

static SITE: LazyLock<(Verifier, Receipt<'_>, Checkpoint)> = LazyLock::new(|| {
    let verifier = Verifier::new("https://app.example", KEYS, Limits::default()).expect("the keys");
    let receipt = verifier.receipt(RECEIPT, None).expect("the receipt");
    let later = verifier.checkpoint(CHECKPOINT, Some(&receipt.checkpoint));
    (verifier, receipt, later.expect("the later checkpoint"))
});

static PERSON: LazyLock<(Verifier, Proof)> = LazyLock::new(|| {
    let verifier = Verifier::new("https://app.example", PROOF_KEYS, Limits::default()).expect("the keys");
    let proof = verifier.proof(PROOF).expect("the proof");
    (verifier, proof)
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
    let (verifier, proof) = &*PERSON;
    if let Ok(read) = verifier.proof(&String::from_utf8_lossy(data)) {
        assert_eq!(read, *proof, "another proof passes");
    }
});
