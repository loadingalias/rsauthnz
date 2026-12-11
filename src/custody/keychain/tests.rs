//! The contracts of the Keychain custody: sign, rotate, and delete through the login keychain, the absence of a deleted
//! key from the vault, the match of an item, and the isolation.
//!
//! Each test has a service of its own, and it deletes each of its keys at its end, so a test leaves no item in the
//! keychain.

use alloc::format;
use core::assert_matches;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::process::Command;

use rscrypto::ChaCha20Rng;

use super::{KeychainCustody, sys};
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

/// A custody with the service of one test, and the IDs of its keys. It deletes each key that remains when it drops.
struct Scratch<const N: usize> {
    custody: KeychainCustody,
    ids: [KeyId; N],
}

impl<const N: usize> Scratch<N> {
    /// The custody of the test `name`, and `N` key IDs from `random`.
    fn new(name: &str, random: &mut ChaCha20Rng) -> Self {
        let service = format!("rsauthnz-test-{}-{name}", std::process::id());
        Self {
            custody: KeychainCustody::open(service, Isolation::User).unwrap(),
            ids: core::array::from_fn(|_| KeyId::random(random)),
        }
    }
}

impl<const N: usize> Drop for Scratch<N> {
    fn drop(&mut self) {
        for id in self.ids {
            ready(self.custody.delete(id)).unwrap_or_default();
        }
    }
}

/// Whether the login keychain has the item of `id`, as the `security` tool of macOS reads it. The tool reads only the
/// attributes of the item, so it shows no dialog.
fn in_vault(custody: &KeychainCustody, id: KeyId) -> bool {
    let account = format!("{id}");
    let found = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", &custody.service, "-a", &account])
        .output()
        .unwrap();
    // The tool exits with 44 if the item does not exist.
    assert_matches!(found.status.code(), Some(0 | 44));
    found.status.success()
}

/// Whether `signature` is a signature of `message` by the key of `handle`.
fn verifies(handle: &Handle, message: &[u8], signature: &[u8]) -> bool {
    handle.verify(message, signature, &mut SignatureBudget::new(&Limits::default())) == Ok(true)
}

#[test]
fn sign_rotate_and_delete_work_through_the_keychain() {
    // The keychain is the stronger store of a root key on macOS, so a root key runs the same life.
    for (name, algorithm) in [
        ("lifecycle", Algorithm::MlDsa65Ed25519),
        ("root", Algorithm::SlhDsaSha2_128s),
    ] {
        lifecycle(name, algorithm);
    }
}

/// Enroll, sign, rotate, and delete of a key of `algorithm` in a scratch service `name`.
fn lifecycle(name: &str, algorithm: Algorithm) {
    let mut random = ChaCha20Rng::from_seed([1; 32]);
    let scratch = Scratch::<2>::new(name, &mut random);
    let (custody, [first_id, second_id]) = (&scratch.custody, scratch.ids);
    let first = ready(custody.enroll(first_id, algorithm, &mut random)).unwrap();
    assert!(in_vault(custody, first_id));
    assert_eq!(
        ready(custody.enroll(first_id, algorithm, &mut random)),
        Err(Error::Exists)
    );
    // The application stores the parts of a handle, and it makes the handle again after a restart.
    let stored = Handle::new(first_id, first.algorithm(), &first.public_key()).unwrap();
    let second = ready(custody.rotate(&stored, second_id, &mut random)).unwrap();
    assert_eq!(second.algorithm(), algorithm);
    for handle in [&stored, &second] {
        let signature = ready(custody.sign(handle, algorithm, b"message", &mut random)).unwrap();
        assert!(verifies(handle, b"message", &signature));
    }

    ready(custody.delete(first_id)).unwrap();
    assert!(!in_vault(custody, first_id));
    assert_eq!(
        ready(custody.sign(&stored, algorithm, b"message", &mut random)),
        Err(Error::Unknown)
    );
    assert_eq!(ready(custody.delete(first_id)), Err(Error::Unknown));
    // The successor stays until its own delete.
    let signature = ready(custody.sign(&second, algorithm, b"message", &mut random)).unwrap();
    assert!(verifies(&second, b"message", &signature));
}

#[test]
fn a_keychain_item_that_does_not_match_the_handle_refuses() {
    let mut random = ChaCha20Rng::from_seed([2; 32]);
    let scratch = Scratch::<2>::new("mismatch", &mut random);
    let (custody, ids) = (&scratch.custody, scratch.ids);
    let first = ready(custody.enroll(ids[0], Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    let second = ready(custody.enroll(ids[1], Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    assert_eq!(
        ready(custody.sign(&first, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Algorithm)
    );
    // A stored handle with the ID of the first key and the public key of the second.
    let crossed = Handle::new(ids[0], Algorithm::MlDsa65EcdsaP256, &second.public_key()).unwrap();
    assert_eq!(
        ready(custody.sign(&crossed, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)),
        Err(Error::Mismatch)
    );
}

#[test]
fn a_request_for_process_isolation_refuses_the_keychain_custody() {
    assert_matches!(
        KeychainCustody::open("rsauthnz-test-isolation", Isolation::Process),
        Err(Error::Isolation)
    );
}

/// Contract: a key is made once, and a repeat, as after a lost response, opens it.
#[test]
fn a_key_is_made_once_and_a_repeat_opens_it() {
    let mut random = ChaCha20Rng::from_seed([11; 32]);
    let scratch = Scratch::<1>::new("issuer", &mut random);
    let [id] = scratch.ids;
    let made = ready(scratch.custody.key(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let again = ready(
        scratch
            .custody
            .key(id, Algorithm::MlDsa65Ed25519, &mut ChaCha20Rng::from_seed([12; 32])),
    )
    .unwrap();
    assert_eq!(again, made);
}

#[test]
fn a_secret_is_made_once_and_a_repeat_opens_it() {
    let mut random = ChaCha20Rng::from_seed([9; 32]);
    let scratch = Scratch::<1>::new("secret", &mut random);
    let [id] = scratch.ids;
    let made = ready(scratch.custody.secret(id, &mut random)).unwrap().expose();
    // A repeat, as after a lost response, opens the same secret.
    let again = ready(scratch.custody.secret(id, &mut ChaCha20Rng::from_seed([10; 32]))).unwrap();
    assert_eq!(again.expose(), made);
    // The item of the secret has its own account, so the drop of the scratch deletes it with this call.
    sys::delete(&scratch.custody.service, &format!("{id}.secret")).unwrap();
}

#[test]
fn a_sealed_key_and_secret_open_in_the_keychain_of_their_recipient() {
    let mut random = ChaCha20Rng::from_seed([12; 32]);
    let source = Scratch::<3>::new("seal-source", &mut random);
    let service = format!("rsauthnz-test-{}-seal-destination", std::process::id());
    let destination = Scratch {
        custody: KeychainCustody::open(service, Isolation::User).unwrap(),
        ids: source.ids,
    };
    let [key, secret, with] = source.ids;
    let handle = ready(source.custody.enroll(key, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let kept = ready(source.custody.secret(secret, &mut random)).unwrap();
    let recipient = ready(destination.custody.recipient(with, &mut random)).unwrap();
    for (id, item) in [(key, Item::Key(Algorithm::MlDsa65Ed25519)), (secret, Item::Secret)] {
        let sealed = ready(source.custody.seal(id, item, &recipient, &mut random)).unwrap();
        ready(destination.custody.open(&sealed, with, &mut random)).unwrap();
        // A repeat after a lost response opens it again with no change.
        ready(destination.custody.open(&sealed, with, &mut random)).unwrap();
    }
    let signature = ready(
        destination
            .custody
            .sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random),
    )
    .unwrap();
    assert!(verifies(&handle, b"message", &signature));
    let moved = ready(destination.custody.secret(secret, &mut random)).unwrap();
    assert_eq!(moved.as_bytes(), kept.as_bytes());
    // The items of the secrets have their own accounts, so the drop of the scratches deletes them with these calls.
    for (custody, id) in [
        (&source.custody, secret),
        (&destination.custody, secret),
        (&destination.custody, with),
    ] {
        sys::delete(&custody.service, &format!("{id}.secret")).unwrap();
    }
}
