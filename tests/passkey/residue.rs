//! The contract of zeroization for a session identifier and a recovery code: no heap block that the work frees holds a
//! part of the secret, through the commit loop of the core. The scan of `residue/scan.rs` checks each block.
//!
//! An identical world on another thread does the work first, so the test knows the secret from a stack of its own.

use core::hint::black_box;

use rsauthnz::session::IDENTIFIER_BYTES;
use rscodec::base64::Profile::Url;
use rscodec::hex;

use super::agent::World;
use super::scan::{KEY, freed_with_key, os};

/// The first byte of the random part of a session identifier, and the first of its base64url characters. The bytes
/// before it name the locator, the family, and the epoch, which the records of a session also hold.
const TAIL_BYTES: usize = 72;
const TAIL_CHARS: usize = 96;

/// The random part of the identifier of a sign-in, and its text, leave no freed block.
#[test]
fn a_session_identifier_leaves_no_secret_in_freed_memory() {
    os::open();
    let expected = std::thread::spawn(|| World::new().signed_in().2).join().unwrap();
    let mut raw = [0; IDENTIFIER_BYTES];
    Url.decode(&expected, &mut raw).unwrap();
    KEY.set([&raw[TAIL_BYTES..], &expected[TAIL_CHARS..]].concat()).unwrap();
    // The positive control: a copy of the text in a `Vec` that drops with no zeroization.
    assert_eq!(freed_with_key(|| drop(black_box(expected.clone()))), 1);

    let mut world = World::new();
    let mut signed = None;
    let found = freed_with_key(|| signed = Some(world.signed_in()));
    let (_, _, cookie) = signed.unwrap();
    assert_eq!(cookie, expected, "two identical worlds give one identifier");
    assert_eq!(found, 0);
}

/// A new recovery code and its text leave no freed block.
#[test]
fn a_recovery_code_leaves_no_secret_in_freed_memory() {
    os::open();
    let expected = std::thread::spawn(|| {
        let mut world = World::new();
        let (_, fresh) = world.session();
        world.site.new_code(&fresh, 13)
    })
    .join()
    .unwrap();
    let digits: Vec<u8> = expected.iter().copied().filter(|byte| *byte != b'-').collect();
    let mut raw = vec![0; digits.len() / 2];
    hex::decode(&digits, &mut raw).unwrap();
    KEY.set([raw.as_slice(), &expected].concat()).unwrap();
    assert_eq!(freed_with_key(|| drop(black_box(expected.clone()))), 1);

    let mut world = World::new();
    let (_, fresh) = world.session();
    let mut code = None;
    let found = freed_with_key(|| code = Some(world.site.new_code(&fresh, 13)));
    assert_eq!(code.unwrap(), expected, "two identical worlds give one code");
    assert_eq!(found, 0);
}
