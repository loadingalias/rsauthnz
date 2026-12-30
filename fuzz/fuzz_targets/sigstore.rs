//! Build attestations: `TrustedRoot::parse` of untrusted JSON, and `TrustedRoot::verify` of an untrusted bundle with the
//! public trusted root. A log signed the attestation of the file, so no input gives it another time.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rsauthnz::sigstore::TrustedRoot;

/// The digest of `ripgrep-16.0.0-aarch64-apple-darwin.tar.gz`, whose bundle is in `tests/sigstore/`.
const FILE: [u8; 32] = [
    0x5a, 0x14, 0x56, 0x56, 0xd5, 0x06, 0x71, 0x44, 0x00, 0x1b, 0xfc, 0xe6, 0x64, 0x87, 0x67, 0xfd, 0x32, 0x54, 0x59,
    0x9a, 0xa7, 0x36, 0xf1, 0xff, 0xdb, 0x7f, 0xb9, 0x07, 0x76, 0x0b, 0x8c, 0xa1,
];

static ROOT: LazyLock<TrustedRoot> = LazyLock::new(|| {
    TrustedRoot::parse(include_bytes!("../../tests/sigstore/trusted_root.json")).expect("the trusted root")
});

fuzz_target!(|input: &[u8]| {
    let _ = TrustedRoot::parse(input);
    if let Ok(time) = ROOT.verify(input, &FILE, |_| true) {
        assert_eq!(time.as_secs(), 1_795_388_209, "another attestation passes");
    }
});
