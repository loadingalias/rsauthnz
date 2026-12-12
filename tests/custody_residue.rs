//! The contract of zeroization: the software custody frees no heap block that holds key bytes, and a bootstrap value of
//! a local authority leaves no heap block that holds its secret. The scan of `residue/scan.rs` checks each block that
//! the work frees.
#![cfg(all(feature = "native-custody", any(target_os = "linux", target_os = "macos", windows)))]

use core::hint::black_box;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Isolation, Item, KeyId};
use rscrypto::ChaCha20Rng;
use rscrypto::auth::{EcdsaP256SecretKey, MlDsa65EcdsaP256, MlDsa65Ed25519, SlhDsaSha2_128s};

#[path = "residue/scan.rs"]
mod scan;

use scan::{KEY, freed_with_key, os};

/// The output of a custody operation: a native custody waits for nothing, so its future is ready at its first poll.
fn ready<F: Future>(operation: F) -> F::Output {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a native custody waits for nothing"),
    }
}

#[test]
fn custody_frees_no_heap_block_that_holds_key_bytes() {
    os::open();
    let dir = std::env::temp_dir().join(format!("rsauthnz-custody-residue-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let custody = FileCustody::open(&dir, Isolation::User).unwrap();
    let seed = [6; 32];
    let mut random = ChaCha20Rng::from_seed(seed);
    let id = KeyId::random(&mut random);
    // A twin generator draws what enroll draws. Thus the test knows the key, and it reads no custody memory.
    let mut twin = ChaCha20Rng::from_seed(seed);
    assert_eq!(KeyId::random(&mut twin), id);
    let (public, key) = MlDsa65Ed25519::generate_keypair(|out| {
        twin.fill_bytes(out);
        Ok(())
    })
    .unwrap();
    KEY.set(key.expose_secret().as_bytes().to_vec()).unwrap();
    drop(key);

    // The positive control: a copy of the key in a `Vec` that drops with no zeroization.
    assert_eq!(freed_with_key(|| drop(black_box(KEY.get().unwrap().to_vec()))), 1);

    let found = freed_with_key(|| {
        let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
        assert_eq!(
            handle.public_key(),
            public.to_bytes(),
            "enroll made the key of the twin"
        );
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
        ready(custody.rotate(&handle, KeyId::random(&mut random), &mut random)).unwrap();
        ready(custody.delete(id)).unwrap();
    });
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found, 0);
}

/// The CNG custody of Windows opens each DPAPI-NG blob into a buffer of the allocator of the process, and clears it
/// before its free. The wrong implementation that frees the buffer with no clear leaves the key in a freed block.
#[cfg(windows)]
#[test]
fn cng_custody_frees_no_heap_block_that_holds_key_bytes() {
    use rsauthnz::custody::CngCustody;

    os::open();
    let dir = std::env::temp_dir().join(format!("rsauthnz-cng-residue-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let custody = CngCustody::open(&dir, Isolation::User).unwrap();
    let seed = [8; 32];
    let mut random = ChaCha20Rng::from_seed(seed);
    let id = KeyId::random(&mut random);
    let mut twin = ChaCha20Rng::from_seed(seed);
    assert_eq!(KeyId::random(&mut twin), id);
    let (public, key) = MlDsa65Ed25519::generate_keypair(|out| {
        twin.fill_bytes(out);
        Ok(())
    })
    .unwrap();
    KEY.set(key.expose_secret().as_bytes().to_vec()).unwrap();
    drop(key);

    // The positive control: a copy of the key in a `Vec` that drops with no zeroization.
    assert_eq!(freed_with_key(|| drop(black_box(KEY.get().unwrap().to_vec()))), 1);

    let found = freed_with_key(|| {
        let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
        assert_eq!(
            handle.public_key(),
            public.to_bytes(),
            "enroll made the key of the twin"
        );
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
        ready(custody.rotate(&handle, KeyId::random(&mut random), &mut random)).unwrap();
        ready(custody.delete(id)).unwrap();
    });
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found, 0);
}

#[test]
fn custody_frees_no_heap_block_that_holds_root_key_bytes() {
    os::open();
    let dir = std::env::temp_dir().join(format!("rsauthnz-custody-root-residue-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let custody = FileCustody::open(&dir, Isolation::User).unwrap();
    let seed = [7; 32];
    let mut random = ChaCha20Rng::from_seed(seed);
    let id = KeyId::random(&mut random);
    let mut twin = ChaCha20Rng::from_seed(seed);
    assert_eq!(KeyId::random(&mut twin), id);
    let (public, key) = SlhDsaSha2_128s::generate_keypair(|out| {
        twin.fill_bytes(out);
        Ok(())
    })
    .unwrap();
    // The needle is SK.seed || SK.prf: the handle holds the public half of the key.
    KEY.set(key.expose_secret().as_bytes()[..32].to_vec()).unwrap();
    drop(key);

    // The positive control: a copy of the key in a `Vec` that drops with no zeroization.
    assert_eq!(freed_with_key(|| drop(black_box(KEY.get().unwrap().to_vec()))), 1);

    let found = freed_with_key(|| {
        let handle = ready(custody.enroll(id, Algorithm::SlhDsaSha2_128s, &mut random)).unwrap();
        assert_eq!(
            handle.public_key(),
            public.as_bytes(),
            "enroll made the key of the twin"
        );
        ready(custody.sign(&handle, Algorithm::SlhDsaSha2_128s, b"issuer key", &mut random)).unwrap();
        ready(custody.rotate(&handle, KeyId::random(&mut random), &mut random)).unwrap();
        ready(custody.delete(id)).unwrap();
    });
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found, 0);
}

/// A move seals the key in the source custody and opens it in the destination custody, each in a cleared frame.
#[test]
fn a_sealed_and_opened_key_leaves_no_heap_block_that_holds_key_bytes() {
    os::open();
    let dir = |name: &str| {
        let dir = std::env::temp_dir().join(format!("rsauthnz-custody-seal-residue-{}-{name}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    };
    let (source_dir, destination_dir) = (dir("source"), dir("destination"));
    let source = FileCustody::open(&source_dir, Isolation::User).unwrap();
    let destination = FileCustody::open(&destination_dir, Isolation::User).unwrap();
    let seed = [9; 32];
    let mut random = ChaCha20Rng::from_seed(seed);
    let id = KeyId::random(&mut random);
    let mut twin = ChaCha20Rng::from_seed(seed);
    assert_eq!(KeyId::random(&mut twin), id);
    let (public, key) = MlDsa65Ed25519::generate_keypair(|out| {
        twin.fill_bytes(out);
        Ok(())
    })
    .unwrap();
    KEY.set(key.expose_secret().as_bytes().to_vec()).unwrap();
    drop(key);

    // The positive control: a copy of the key in a `Vec` that drops with no zeroization.
    assert_eq!(freed_with_key(|| drop(black_box(KEY.get().unwrap().to_vec()))), 1);

    let found = freed_with_key(|| {
        let handle = ready(source.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
        assert_eq!(
            handle.public_key(),
            public.to_bytes(),
            "enroll made the key of the twin"
        );
        let with = KeyId::random(&mut random);
        let recipient = ready(destination.recipient(with, &mut random)).unwrap();
        let item = Item::Key(Algorithm::MlDsa65Ed25519);
        let sealed = ready(source.seal(id, item, &recipient, &mut random)).unwrap();
        ready(destination.open(&sealed, with, &mut random)).unwrap();
        ready(destination.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
    });
    std::fs::remove_dir_all(&source_dir).unwrap();
    std::fs::remove_dir_all(&destination_dir).unwrap();
    assert_eq!(found, 0);
}

/// rscrypto builds a P-256 key by value, so custody builds it in a cleared frame and moves it to a box.
#[test]
fn custody_frees_no_heap_block_that_holds_client_key_bytes() {
    os::open();
    let dir = std::env::temp_dir().join(format!("rsauthnz-custody-client-residue-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let custody = FileCustody::open(&dir, Isolation::User).unwrap();
    let seed = [8; 32];
    let mut random = ChaCha20Rng::from_seed(seed);
    let id = KeyId::random(&mut random);
    let mut twin = ChaCha20Rng::from_seed(seed);
    assert_eq!(KeyId::random(&mut twin), id);
    let key = EcdsaP256SecretKey::generate(|out| twin.fill_bytes(out)).unwrap();
    KEY.set(key.as_bytes().to_vec()).unwrap();
    let public = key.public_key().to_sec1_bytes();
    drop(key);

    // The positive control: a copy of the key in a `Vec` that drops with no zeroization.
    assert_eq!(freed_with_key(|| drop(black_box(KEY.get().unwrap().to_vec()))), 1);

    let found = freed_with_key(|| {
        let handle = ready(custody.enroll(id, Algorithm::Es256, &mut random)).unwrap();
        assert_eq!(handle.public_key(), public, "enroll made the key of the twin");
        ready(custody.sign(&handle, Algorithm::Es256, b"client assertion", &mut random)).unwrap();
        ready(custody.delete(id)).unwrap();
    });
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found, 0);
}

#[test]
fn a_bootstrap_value_leaves_no_secret_in_freed_memory() {
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use core::time::Duration;

    use rsauthnz::credential::Serial;
    use rsauthnz::custody::Handle;
    use rsauthnz::id::Id;
    use rsauthnz::limits::Limits;
    use rsauthnz::local::{Authority, Bootstrap, HostGrant};
    use rsauthnz::store::driver::{Answer, Driver, Plan};
    use rsauthnz::store::{self, Store};
    use rsauthnz::time::{Reading, ReadingSource};
    use rsauthnz::transition::{OperationId, Outcome, Proposal};
    use rsauthnz_conformance::memory::{Memory, Schedule};

    fn ready<T>(future: impl Future<Output = T>) -> T {
        let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("the memory binding does no I/O");
        };
        output
    }
    fn settle(memory: &mut Memory, driver: &mut Driver) {
        ready(driver.run(memory)).unwrap();
    }
    fn commit(memory: &mut Memory, driver: &mut Driver, (proposal, plan): (Proposal, Plan)) -> Outcome {
        let ticket = driver.submit(proposal, plan).unwrap();
        settle(memory, driver);
        let Some(Answer::Outcome(outcome)) = driver.take(ticket) else {
            panic!("the commit gave no outcome");
        };
        outcome
    }

    os::open();
    let seed = [8; 32];
    // A twin generator draws what the issue draws first: the secret of the value. Thus the test knows the secret and
    // its text, and it reads no memory of the authority.
    let mut twin = ChaCha20Rng::from_seed(seed);
    let mut secret = [0; 32];
    twin.fill_bytes(&mut secret);
    let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    KEY.set([secret.as_slice(), hex.as_bytes()].concat()).unwrap();
    // The positive control: a copy of the text in a `Vec` that drops with no zeroization.
    assert_eq!(freed_with_key(|| drop(black_box(hex.clone().into_bytes()))), 1);

    let now = Reading::new(
        Duration::from_secs(1_800_000_000),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    );
    let (issuer, _) = MlDsa65Ed25519::generate_keypair(|out| {
        let _: () = out.fill(1);
        Ok(())
    })
    .unwrap();
    let (holder, _) = MlDsa65EcdsaP256::generate_keypair(|out| {
        let _: () = out.fill(2);
        Ok(())
    })
    .unwrap();
    let issuer = Handle::new(
        KeyId::from_bytes([3; 16]),
        Algorithm::MlDsa65Ed25519,
        &issuer.to_bytes(),
    )
    .unwrap();
    let mut memory = Memory::new(Schedule::None);
    let profile = store::Profile::new(memory.declaration()).unwrap();
    let mut driver = Driver::new(profile, Limits::default(), &mut ChaCha20Rng::from_seed([13; 32])).unwrap();
    driver.start(now);
    settle(&mut memory, &mut driver);
    let grant = HostGrant {
        owner: Id::new("acme", "owner").unwrap(),
        origin: Id::new("acme", "build-app").unwrap(),
    };
    let authority = ready(Authority::open(
        &mut memory,
        &grant,
        Id::new("acme", "auth").unwrap(),
        issuer,
        Limits::default(),
    ))
    .unwrap();
    let (alice, operation) = (Id::new("acme", "alice").unwrap(), OperationId::new(b"issue-1").unwrap());
    let mut random = ChaCha20Rng::from_seed(seed);

    // The issue, the delivery of the value through the receipt, and the bootstrap of the client.
    let found = freed_with_key(|| {
        let issue = ready(authority.issue(&mut memory, &grant, alice, now, &mut random, operation)).unwrap();
        let Outcome::Accepted(receipt) = commit(&mut memory, &mut driver, issue) else {
            panic!("the issue did not commit");
        };
        let value = Bootstrap::parse(core::str::from_utf8(receipt.artifact().unwrap()).unwrap()).unwrap();
        drop(receipt);
        let serial = Serial(driver.allocate().unwrap());
        let pending = ready(authority.bootstrap(&mut memory, &value, &holder.to_bytes(), serial, now)).unwrap();
        drop((pending, value));
    });
    assert_eq!(found, 0);
}
