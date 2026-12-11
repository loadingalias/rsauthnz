//! The contracts of the enclave custody on the Secure Enclave of this Mac: a composite that verifies, a key that cannot
//! leave the custody, and a typed refusal of the enclave with no software key in its place.

use alloc::format;
use core::assert_matches;
use core::mem::DropGuard;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::fs;
use std::path::PathBuf;

use rscrypto::ChaCha20Rng;

use super::EnclaveCustody;
use crate::crypto::Algorithm;
use crate::custody::{Custody, Error, Handle, Isolation, Item, KeyId};
use crate::limits::{Limits, SignatureBudget};

/// The output of a custody operation: a native custody waits for nothing, so its future is ready at its first poll.
fn ready<F: Future>(operation: F) -> F::Output {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a native custody waits for nothing"),
    }
}

/// A new directory of the test `name`, which the guard removes.
fn scratch(name: &str) -> DropGuard<PathBuf, impl FnOnce(PathBuf)> {
    let dir = std::env::temp_dir().join(format!("rsauthnz-enclave-{}-{name}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    DropGuard::new(dir, |dir| fs::remove_dir_all(dir).unwrap())
}

/// Whether `signature` is a signature of `message` by the key of `handle`.
fn verifies(handle: &Handle, message: &[u8], signature: &[u8]) -> bool {
    handle.verify(message, signature, &mut SignatureBudget::new(&Limits::default())) == Ok(true)
}

/// Contract: an enclave key signs an ML-DSA-65 + ECDSA P-256 composite that its public key verifies, also after another
/// custody of the directory opens it. It cannot leave the custody: its seal refuses with `Bound`. After its delete, a
/// signature refuses.
#[test]
fn an_enclave_key_signs_a_composite_and_cannot_leave_the_custody() {
    let dir = scratch("sign");
    let mut random = ChaCha20Rng::from_seed([1; 32]);
    let custody = EnclaveCustody::open(&*dir, Isolation::User).unwrap();
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    let signature = ready(custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)).unwrap();
    assert!(verifies(&handle, b"message", &signature));

    let again = EnclaveCustody::open(&*dir, Isolation::User).unwrap();
    let opened = ready(again.key(id, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    assert_eq!(opened.public_key(), handle.public_key());
    let signature = ready(again.sign(&opened, Algorithm::MlDsa65EcdsaP256, b"other", &mut random)).unwrap();
    assert!(verifies(&handle, b"other", &signature));

    let recipient = ready(custody.recipient(KeyId::random(&mut random), &mut random)).unwrap();
    let item = Item::Key(Algorithm::MlDsa65EcdsaP256);
    assert_eq!(
        ready(custody.seal(id, item, &recipient, &mut random)).err(),
        Some(Error::Bound)
    );

    ready(custody.delete(id)).unwrap();
    let refused = ready(custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random));
    assert_eq!(refused.err(), Some(Error::Unknown));
}

/// Contract: a wrapped form that the enclave of this Mac did not make refuses with the code of the enclave. No
/// software key signs in its place.
#[test]
fn a_changed_wrapped_key_refuses_with_the_code_of_the_enclave() {
    let dir = scratch("changed");
    let mut random = ChaCha20Rng::from_seed([2; 32]);
    let custody = EnclaveCustody::open(&*dir, Isolation::User).unwrap();
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    let path = custody.path(id);
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&path, bytes).unwrap();
    let refused = ready(custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random));
    assert_matches!(refused, Err(Error::Vault(_)));
}
