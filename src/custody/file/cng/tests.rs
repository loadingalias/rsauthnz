//! The contracts of the CNG custody: the native keys of ML-DSA-65 + ECDSA P-256, each key that CNG cannot hold under
//! DPAPI-NG, the permissions of its key file, the isolation, the report of VBS, a damaged blob, and a move into the
//! custody.

use alloc::format;
use alloc::vec::Vec;
use core::mem::DropGuard;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use rscrypto::ChaCha20Rng;

use super::super::tests::{powershell, provider_key};
use super::{CngCustody, Kind, Provider, VAULTED, ncrypt};
use crate::crypto::Algorithm;
use crate::crypto::secret::SecretKey;
use crate::custody::{Custody, Error, FileCustody, Handle, Isolation, Item, KeyId};
use crate::limits::{Limits, SignatureBudget};

/// The output of a custody operation: a native custody waits for nothing, so its future is ready at its first poll.
fn ready<F: Future>(operation: F) -> F::Output {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a native custody waits for nothing"),
    }
}

/// A new directory for the test `name`. The guard removes it.
fn scratch(name: &str) -> DropGuard<PathBuf, impl FnOnce(PathBuf)> {
    let dir = std::env::temp_dir().join(format!("rsauthnz-cng-{}-{name}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    DropGuard::new(dir, |dir| fs::remove_dir_all(dir).unwrap_or_default())
}

fn verifies(handle: &Handle, message: &[u8], signature: &[u8]) -> bool {
    handle.verify(message, signature, &mut SignatureBudget::new(&Limits::default())) == Ok(true)
}

/// Whether `haystack` holds the bytes of `needle`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Each key that CNG cannot hold enrolls, signs, rotates, and deletes, and its key file holds the DPAPI-NG blob, not
/// the key. A twin generator draws what enroll draws, so the test knows the key and reads no custody memory.
#[test]
fn each_key_that_cng_cannot_hold_enrolls_signs_rotates_and_deletes_under_dpapi_ng() {
    let dir = scratch("keys");
    let custody = CngCustody::open(&*dir, Isolation::User).unwrap();
    for (seed, algorithm) in (1..).zip(VAULTED) {
        let mut random = ChaCha20Rng::from_seed([seed; 32]);
        let mut twin = ChaCha20Rng::from_seed([seed; 32]);
        let id = KeyId::random(&mut random);
        assert_eq!(KeyId::random(&mut twin), id);
        let (key, _) = SecretKey::generate(algorithm, &mut twin).unwrap();
        let der = key.to_pkcs8().unwrap();

        let handle = ready(custody.enroll(id, algorithm, &mut random)).unwrap();
        let file = fs::read(dir.join(format!("{id}.cng"))).unwrap();
        // The last 32 bytes of the encoding are bytes of the private key in each of these forms.
        assert!(
            !holds(&file, &der.as_bytes()[der.as_bytes().len() - 32..]),
            "{algorithm:?}"
        );
        let signature = ready(custody.sign(&handle, algorithm, b"message", &mut random)).unwrap();
        assert!(verifies(&handle, b"message", &signature), "{algorithm:?}");

        let rotated = ready(custody.rotate(&handle, KeyId::random(&mut random), &mut random)).unwrap();
        let signature = ready(custody.sign(&rotated, algorithm, b"message", &mut random)).unwrap();
        assert!(verifies(&rotated, b"message", &signature), "{algorithm:?}");
        ready(custody.delete(id)).unwrap();
        assert_eq!(
            ready(custody.sign(&handle, algorithm, b"message", &mut random)),
            Err(Error::Unknown)
        );
        ready(custody.delete(rotated.id())).unwrap();
    }
}

/// A key file that another account can read refuses, as in the file custody: an ACE lets BUILTIN\Users read it.
#[test]
fn a_key_file_that_another_account_can_read_refuses() {
    let dir = scratch("readable");
    let custody = CngCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([7; 32]);
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let granted = Command::new("icacls")
        .arg(dir.join(format!("{id}.cng")))
        .args(["/grant", "*S-1-5-32-545:(R)"])
        .status()
        .unwrap();
    assert!(granted.success());
    assert_eq!(
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Permissions)
    );
}

/// The custody gives only the isolation of the user, and it holds no pure ML-DSA-65 key and no ES256 key.
#[test]
fn a_stronger_isolation_and_a_pure_ml_dsa_or_es256_key_refuse() {
    let dir = scratch("refusals");
    assert_eq!(
        CngCustody::open(&*dir, Isolation::Process).err(),
        Some(Error::Isolation)
    );
    let custody = CngCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([8; 32]);
    for algorithm in [Algorithm::MlDsa65, Algorithm::Es256] {
        let id = KeyId::random(&mut random);
        assert_eq!(
            ready(custody.enroll(id, algorithm, &mut random)).err(),
            Some(Error::Algorithm)
        );
    }
}

/// A changed blob signs nothing: DPAPI-NG refuses it.
#[test]
fn a_changed_blob_refuses() {
    let dir = scratch("changed");
    let custody = CngCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([9; 32]);
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let path = dir.join(format!("{id}.cng"));
    let mut blob: Vec<u8> = fs::read(&path).unwrap();
    let last = blob.last_mut().unwrap();
    *last ^= 1;
    // A new file with the permissions of the custody: remove the key file and write the changed blob through it.
    fs::remove_file(&path).unwrap();
    custody.files.create(&path, &[&blob]).unwrap();
    assert!(matches!(
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Vault(_))
    ));
}

/// A move seals a key and a secret in a file custody, and opens them in the CNG custody, which then signs with the key
/// and gives the same secret. A repeat after a lost response opens them again with no change.
#[test]
fn a_sealed_key_and_secret_open_in_the_cng_custody() {
    let (from, to) = (scratch("seal-source"), scratch("seal-destination"));
    let source = FileCustody::open(&*from, Isolation::User).unwrap();
    let destination = CngCustody::open(&*to, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([10; 32]);
    let [key, secret, with] = [(); 3].map(|()| KeyId::random(&mut random));
    let handle = ready(source.enroll(key, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let kept = ready(source.secret(secret, &mut random)).unwrap();
    let recipient = ready(destination.recipient(with, &mut random)).unwrap();
    for (id, item) in [(key, Item::Key(Algorithm::MlDsa65Ed25519)), (secret, Item::Secret)] {
        let sealed = ready(source.seal(id, item, &recipient, &mut random)).unwrap();
        ready(destination.open(&sealed, with, &mut random)).unwrap();
        ready(destination.open(&sealed, with, &mut random)).unwrap();
    }
    let signature = ready(destination.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
    assert!(verifies(&handle, b"message", &signature));
    let moved = ready(destination.secret(secret, &mut random)).unwrap();
    assert_eq!(moved.as_bytes(), kept.as_bytes());
    let file = fs::read(to.join(format!("{secret}.secret.cng"))).unwrap();
    assert!(
        !holds(&file, kept.as_bytes()),
        "the secret file holds the DPAPI-NG blob"
    );
}

/// The states of the two keys of the native key file `file` in the software provider, from its tag: the ML-DSA-65 half,
/// then the P-256 half.
fn native_halves(file: &[u8]) -> [String; 2] {
    let tag: String = file.iter().map(|byte| format!("{byte:02x}")).collect();
    let provider = "Microsoft Software Key Storage Provider";
    [
        provider_key(provider, &format!("rsauthnz-{tag}-ml-dsa-65"), "PQDSAPRIVATEBLOB"),
        provider_key(provider, &format!("rsauthnz-{tag}-p-256"), "ECCPRIVATEBLOB"),
    ]
}

/// Contract: a native key of ML-DSA-65 + ECDSA P-256 enrolls, signs a composite that its public key verifies, opens in
/// another custody of the directory, rotates, and deletes. Its key file holds only its tag. The provider holds both
/// halves with the reported isolation. The export policy and an export give no private key. The key cannot leave
/// the custody. After its delete, the provider has neither half, and a signature refuses.
#[test]
fn a_native_key_signs_a_composite_and_no_private_key_leaves_the_provider() {
    let dir = scratch("native");
    let custody = CngCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([11; 32]);
    let id = KeyId::random(&mut random);
    let algorithm = Algorithm::MlDsa65EcdsaP256;
    let handle = ready(custody.enroll(id, algorithm, &mut random)).unwrap();
    let signature = ready(custody.sign(&handle, algorithm, b"message", &mut random)).unwrap();
    assert!(verifies(&handle, b"message", &signature));

    let again = CngCustody::open(&*dir, Isolation::User).unwrap();
    let opened = ready(again.key(id, algorithm, &mut random)).unwrap();
    assert_eq!(opened.public_key(), handle.public_key());
    let signature = ready(again.sign(&opened, algorithm, b"other", &mut random)).unwrap();
    assert!(verifies(&handle, b"other", &signature));

    let file = fs::read(dir.join(format!("{id}.cng"))).unwrap();
    assert_eq!(file.len(), 16);
    assert_eq!(native_halves(&file), ["None kept", "None kept"]);
    let isolation = again.native(id).unwrap().map(|key| key.isolated().unwrap());
    assert_eq!(isolation, [custody.report() == CngCustody::VBS_REPORT; 2]);
    let recipient = ready(custody.recipient(KeyId::random(&mut random), &mut random)).unwrap();
    assert_eq!(
        ready(custody.seal(id, Item::Key(algorithm), &recipient, &mut random)).err(),
        Some(Error::Bound)
    );

    let rotated = ready(custody.rotate(&handle, KeyId::random(&mut random), &mut random)).unwrap();
    let signature = ready(custody.sign(&rotated, algorithm, b"message", &mut random)).unwrap();
    assert!(verifies(&rotated, b"message", &signature));
    for key in [id, rotated.id()] {
        ready(custody.delete(key)).unwrap();
    }
    assert_eq!(native_halves(&file), ["absent", "absent"]);
    assert_eq!(
        ready(custody.sign(&handle, algorithm, b"message", &mut random)),
        Err(Error::Unknown)
    );
}

/// Contract: VBS must run and the provider must support VBS for both halves. Require VBS independently of the
/// preference and implementation flags that the custody reads. An unexpected provider error fails the test.
#[test]
fn the_report_states_vbs_only_where_vbs_runs() {
    const NTE_NOT_SUPPORTED: i32 = 0x8009_0029_u32.cast_signed();
    const NTE_VBS_UNAVAILABLE: i32 = 0x8009_0039_u32.cast_signed();
    let dir = scratch("vbs");
    let custody = CngCustody::open(&*dir, Isolation::User).unwrap();
    let status = powershell(
        "(Get-CimInstance -ErrorAction Stop -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard)\
         .VirtualizationBasedSecurityStatus",
    );
    let supported = match status.as_str() {
        "0" | "1" => [false; 2],
        "2" => {
            let provider = Provider::open(ncrypt::SOFTWARE).unwrap();
            [Kind::MlDsa65, Kind::EcdsaP256].map(|kind| match provider.create(kind, None, ncrypt::REQUIRE_VBS) {
                Ok(_) => true,
                Err(Error::Vault(NTE_VBS_UNAVAILABLE | NTE_NOT_SUPPORTED)) => false,
                Err(error) => panic!("Windows could not check VBS for {kind:?}: {error:?}"),
            })
        }
        _ => panic!("unknown Windows VBS status {status:?}"),
    };
    let expected = if supported == [true; 2] {
        CngCustody::VBS_REPORT
    } else {
        CngCustody::REPORT
    };
    assert_eq!(
        custody.report(),
        expected,
        "VBS status {status}, ML-DSA-65 and P-256 support {supported:?}"
    );
}
