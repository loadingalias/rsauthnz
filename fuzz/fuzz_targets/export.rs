//! Export: `export::Importer::read` of an untrusted stream, item after item, and `Importer::finish`, with the limits
//! that the input draws (`rsauthnz_fuzz::drawn`). The import pins the key of the seed (`rsauthnz_fuzz::EXPORT`), so the
//! seed reaches the check of the manifest. Each write that the import waits for lands. No item past the bytes of the
//! drawn limits and 16 KiB reads.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rsauthnz::export::Importer;
use rsauthnz::store::Installed;
use rsauthnz_fuzz::{EXPORT, drawn, now};

/// The bytes that an item can add to the bytes of the drawn limits.
const ITEM_OVERHEAD: usize = 16_384;

fuzz_target!(|data: &[u8]| {
    let Some((mut input, limits)) = drawn(data) else {
        return;
    };
    let mut importer = Importer::new("app.example", EXPORT, limits);
    loop {
        while importer.effect().is_some() {
            importer.give(Installed::Accepted).expect("a write waits");
        }
        match importer.read(input) {
            Ok(Some(read)) => {
                assert!(read <= limits.bytes + ITEM_OVERHEAD, "an item past its bound reads");
                input = &input[read..];
            }
            Ok(None) | Err(_) => break,
        }
    }
    drop(importer.finish(now()));
});
