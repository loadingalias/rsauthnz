//! The contracts of the software custody: delete, the key ID, rotation, the isolation, the permissions and the
//! match of a key file, and the absence of key bytes in each value that the application sees.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::assert_matches;
use core::mem::DropGuard;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::fs;
use std::path::{Path, PathBuf};

use rscrypto::ChaCha20Rng;
use rscrypto::auth::MlDsa65Ed25519SecretKey;

use super::FileCustody;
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

/// A new directory for the test `name`. The guard removes it.
fn scratch(name: &str) -> DropGuard<PathBuf, impl FnOnce(PathBuf)> {
    let dir = std::env::temp_dir().join(format!("rsauthnz-custody-{}-{name}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    DropGuard::new(dir, |dir| fs::remove_dir_all(dir).unwrap_or_default())
}

/// The path of the key file of `id` in `dir`: the key ID and `.key`, as the custody page gives.
fn key_file(dir: &Path, id: KeyId) -> PathBuf {
    dir.join(format!("{id}.key"))
}

/// Whether `signature` is a signature of `message` by the key of `handle`.
fn verifies(handle: &Handle, message: &[u8], signature: &[u8]) -> bool {
    handle.verify(message, signature, &mut SignatureBudget::new(&Limits::default())) == Ok(true)
}

#[test]
fn delete_removes_the_key_file_and_each_handle_refuses() {
    let dir = scratch("delete");
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([1; 32]);
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    // The application stores the parts of a handle, and it makes the handle again after a restart.
    let stored = Handle::new(id, handle.algorithm(), &handle.public_key()).unwrap();
    let signature = ready(custody.sign(&stored, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
    assert!(verifies(&handle, b"message", &signature));

    ready(custody.delete(id)).unwrap();
    assert!(!key_file(&dir, id).exists());
    assert_eq!(
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Unknown)
    );
    // The custody keeps no key between operations, so the delete also holds for another custody of the directory.
    let other = FileCustody::open(&*dir, Isolation::User).unwrap();
    assert_eq!(
        ready(other.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Unknown)
    );
    assert_eq!(ready(custody.delete(id)), Err(Error::Unknown));
}

#[test]
fn enroll_refuses_an_existing_id_and_rotate_keeps_the_predecessor() {
    let dir = scratch("rotate");
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([2; 32]);
    let first_id = KeyId::random(&mut random);
    let first = ready(custody.enroll(first_id, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    assert_eq!(
        ready(custody.enroll(first_id, Algorithm::MlDsa65EcdsaP256, &mut random)),
        Err(Error::Exists)
    );

    let second = ready(custody.rotate(&first, KeyId::random(&mut random), &mut random)).unwrap();
    assert_eq!(second.algorithm(), Algorithm::MlDsa65EcdsaP256);
    for handle in [&first, &second] {
        let signature = ready(custody.sign(handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)).unwrap();
        assert!(verifies(handle, b"message", &signature));
    }
    ready(custody.delete(first_id)).unwrap();
    let signature = ready(custody.sign(&second, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)).unwrap();
    assert!(verifies(&second, b"message", &signature));
}

#[test]
fn a_request_for_process_isolation_refuses_before_storage_work() {
    let missing = std::env::temp_dir().join(format!("rsauthnz-custody-{}-missing", std::process::id()));
    assert_matches!(FileCustody::open(missing, Isolation::Process), Err(Error::Isolation));
}

#[test]
fn a_key_file_that_another_account_can_read_refuses() {
    let dir = scratch("permissions");
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([3; 32]);
    let mut readable = |grant: fn(&Path)| {
        let id = KeyId::random(&mut random);
        let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
        grant(&key_file(&dir, id));
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random))
    };
    #[cfg(unix)]
    assert_eq!(
        readable(|path| {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
        }),
        Err(Error::Permissions)
    );
    // A macOS ACL entry gives access that the mode bits do not show.
    #[cfg(target_os = "macos")]
    assert_eq!(
        readable(|path| {
            let mut chmod = std::process::Command::new("/bin/chmod");
            assert!(
                chmod
                    .arg("+a")
                    .arg("everyone allow read")
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        }),
        Err(Error::Permissions)
    );
    // An ACE that lets BUILTIN\Users read the file.
    #[cfg(windows)]
    assert_eq!(
        readable(|path| {
            let mut icacls = std::process::Command::new("icacls");
            assert!(
                icacls
                    .arg(path)
                    .args(["/grant", "*S-1-5-32-545:(R)"])
                    .status()
                    .unwrap()
                    .success()
            );
        }),
        Err(Error::Permissions)
    );
}

#[test]
fn a_key_file_with_another_key_or_a_request_for_another_algorithm_refuses() {
    let dir = scratch("mismatch");
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([4; 32]);
    let ids = [KeyId::random(&mut random), KeyId::random(&mut random)];
    let first = ready(custody.enroll(ids[0], Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    ready(custody.enroll(ids[1], Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    assert_eq!(
        ready(custody.sign(&first, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)),
        Err(Error::Algorithm)
    );
    // The file of the second key replaces the file of the first key.
    fs::rename(key_file(&dir, ids[1]), key_file(&dir, ids[0])).unwrap();
    assert_eq!(
        ready(custody.sign(&first, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Mismatch)
    );
}

#[test]
fn handles_reports_and_errors_show_no_key_bytes() {
    let dir = scratch("debug");
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([5; 32]);
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let key = MlDsa65Ed25519SecretKey::from_pkcs8_der(&fs::read(key_file(&dir, id)).unwrap()).unwrap();
    let errors = [
        ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)),
        ready(custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)).map(|_| handle.clone()),
    ];
    let mut shown = format!("{handle:?} {custody:?} {:?}", custody.report());
    for error in errors {
        let error = error.unwrap_err();
        shown.push_str(&format!(" {error:?} {error}"));
    }
    // Each part of 16 bytes of the key, in the decimal form of `Debug` and in hexadecimal.
    for part in key.expose_secret().as_bytes().windows(16) {
        let decimal = part.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
        let hex: String = part.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!shown.contains(&decimal) && !shown.contains(&hex), "{shown}");
    }
}

/// A link at the path of a key file refuses on each OS, and a FIFO refuses on Linux and macOS without blocking. On
/// Windows, the host makes the link only for an elevated administrator or in Developer Mode.
#[test]
fn a_key_file_that_is_a_link_or_a_fifo_refuses_at_once() {
    let dir = scratch("special");
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([5; 32]);
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
    // A link to the key file of the user, with its mode and its key: the open follows no link.
    let (path, kept) = (key_file(&dir, id), dir.join("kept.key"));
    fs::rename(&path, &kept).unwrap();
    cfg_select! {
        unix => std::os::unix::fs::symlink(&kept, &path).unwrap(),
        windows => std::os::windows::fs::symlink_file(&kept, &path)
            .expect("the host makes a link: an elevated administrator, or Developer Mode"),
    }
    assert_eq!(
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Permissions)
    );
    // A FIFO at the path refuses, and the open does not wait for a writer.
    #[cfg(unix)]
    {
        fs::remove_file(&path).unwrap();
        let mkfifo = std::process::Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(mkfifo.success());
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let signed = ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random));
            sent.send(signed).unwrap_or_default();
        });
        assert_eq!(
            received.recv_timeout(core::time::Duration::from_secs(10)),
            Ok(Err(Error::Permissions)),
            "the open of a FIFO blocked, or it did not refuse"
        );
    }
}

/// A DACL with one entry that allows only the user, but not protected: a later change of a parent passes its entries
/// on to the key file.
#[cfg(windows)]
#[test]
fn a_key_file_whose_dacl_is_not_protected_refuses() {
    use std::process::Command;

    let dir = scratch("unprotected");
    let whoami = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let user = String::from_utf8(whoami.stdout).unwrap();
    let sid = user.trim().rsplit(',').next().unwrap().trim_matches('"').to_owned();
    // The directory passes no entry on, so the key file keeps its one entry when it takes the entries of its parent.
    let grant = format!("*{sid}:(F)");
    let icacls = Command::new("icacls")
        .arg(&*dir)
        .args(["/inheritance:r", "/grant:r", &grant])
        .status()
        .unwrap();
    assert!(icacls.success());
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([6; 32]);
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
    let icacls = Command::new("icacls")
        .arg(key_file(&dir, id))
        .arg("/inheritance:e")
        .status()
        .unwrap();
    assert!(icacls.success());
    assert_eq!(
        ready(custody.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)),
        Err(Error::Permissions)
    );
}

#[test]
fn a_root_key_enrolls_signs_rotates_and_deletes_and_refuses_as_a_composite_handle() {
    let dir = scratch("root");
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([8; 32]);
    let id = KeyId::random(&mut random);
    let root = ready(custody.enroll(id, Algorithm::SlhDsaSha2_128s, &mut random)).unwrap();
    // The key file holds the PKCS #8 form of RFC 9909, and the handle holds PK.seed and PK.root.
    assert_eq!(fs::metadata(key_file(&dir, id)).unwrap().len(), 84);
    let stored = Handle::new(id, Algorithm::SlhDsaSha2_128s, &root.public_key()).unwrap();
    let signature = ready(custody.sign(&stored, Algorithm::SlhDsaSha2_128s, b"issuer key", &mut random)).unwrap();
    assert!(verifies(&root, b"issuer key", &signature));
    assert!(!verifies(&root, b"another key", &signature));

    // A request for another algorithm refuses before storage work, and so does a root handle whose ID names a
    // composite key.
    assert_eq!(
        ready(custody.sign(&root, Algorithm::MlDsa65Ed25519, b"issuer key", &mut random)),
        Err(Error::Algorithm)
    );
    let other = KeyId::random(&mut random);
    ready(custody.enroll(other, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let wrong = Handle::new(other, Algorithm::SlhDsaSha2_128s, &root.public_key()).unwrap();
    assert_eq!(
        ready(custody.sign(&wrong, Algorithm::SlhDsaSha2_128s, b"issuer key", &mut random)),
        Err(Error::Mismatch)
    );

    let next = ready(custody.rotate(&root, KeyId::random(&mut random), &mut random)).unwrap();
    assert_eq!(next.algorithm(), Algorithm::SlhDsaSha2_128s);
    assert_ne!(next.public_key(), root.public_key());
    ready(custody.delete(id)).unwrap();
    assert_eq!(
        ready(custody.sign(&root, Algorithm::SlhDsaSha2_128s, b"issuer key", &mut random)),
        Err(Error::Unknown)
    );
}

#[test]
fn a_secret_is_made_once_and_each_repeat_and_each_racing_maker_opens_it() {
    let dir = scratch("secret");
    let id = KeyId::random(&mut ChaCha20Rng::from_seed([1; 32]));
    // Two custodies of the directory make the secret at one time, each with its own generator.
    let made = std::thread::scope(|scope| {
        let makers = [2, 3].map(|seed| {
            let dir = &*dir;
            scope.spawn(move || {
                let custody = FileCustody::open(dir, Isolation::User).unwrap();
                ready(custody.secret(id, &mut ChaCha20Rng::from_seed([seed; 32])))
                    .unwrap()
                    .expose()
            })
        });
        makers.map(|maker| maker.join().unwrap())
    });
    assert_eq!(made[0], made[1]);
    // A repeat, as after a lost response, opens the same secret.
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let again = ready(custody.secret(id, &mut ChaCha20Rng::from_seed([4; 32]))).unwrap();
    assert_eq!(again.expose(), made[0]);
    // Only the file of the secret stays: no draft.
    let names: Vec<String> = fs::read_dir(&*dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, [format!("{id}.secret")]);

    // A file of another length is no secret of the custody.
    fs::write(dir.join(format!("{id}.secret")), [0; 31]).unwrap();
    assert_eq!(
        ready(custody.secret(id, &mut ChaCha20Rng::from_seed([5; 32]))).err(),
        Some(Error::Mismatch)
    );
}

/// Contract: a key is made once. Two custodies that make it at one time get one key, a repeat, as after a lost response,
/// opens it, and no draft stays. A key file of another algorithm is no key of that algorithm.
#[test]
fn a_key_is_made_once_and_each_repeat_and_each_racing_maker_opens_it() {
    let dir = scratch("issuer");
    let id = KeyId::random(&mut ChaCha20Rng::from_seed([1; 32]));
    let made = std::thread::scope(|scope| {
        let makers = [2, 3].map(|seed| {
            let dir = &*dir;
            scope.spawn(move || {
                let custody = FileCustody::open(dir, Isolation::User).unwrap();
                let mut random = ChaCha20Rng::from_seed([seed; 32]);
                ready(custody.key(id, Algorithm::MlDsa65Ed25519, &mut random)).unwrap()
            })
        });
        makers.map(|maker| maker.join().unwrap())
    });
    assert_eq!(made[0], made[1]);
    let custody = FileCustody::open(&*dir, Isolation::User).unwrap();
    let again = ready(custody.key(id, Algorithm::MlDsa65Ed25519, &mut ChaCha20Rng::from_seed([4; 32])));
    assert_eq!(again.unwrap(), made[0]);
    let names: Vec<String> = fs::read_dir(&*dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, [format!("{id}.key")]);
    let other = ready(custody.key(id, Algorithm::MlDsa65EcdsaP256, &mut ChaCha20Rng::from_seed([5; 32])));
    assert_eq!(other.err(), Some(Error::Mismatch));
}

#[test]
fn a_sealed_key_and_secret_open_only_in_the_custody_of_their_recipient() {
    let (source_dir, destination_dir, other_dir) = (
        scratch("seal-source"),
        scratch("seal-destination"),
        scratch("seal-other"),
    );
    let source = FileCustody::open(&*source_dir, Isolation::User).unwrap();
    let destination = FileCustody::open(&*destination_dir, Isolation::User).unwrap();
    let other = FileCustody::open(&*other_dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([9; 32]);
    let (key, secret, with) = (
        KeyId::random(&mut random),
        KeyId::random(&mut random),
        KeyId::random(&mut random),
    );
    let handle = ready(source.enroll(key, Algorithm::MlDsa65Ed25519, &mut random)).unwrap();
    let kept = ready(source.secret(secret, &mut random)).unwrap();
    let recipient = ready(destination.recipient(with, &mut random)).unwrap();
    let sealed = [
        ready(source.seal(key, Item::Key(Algorithm::MlDsa65Ed25519), &recipient, &mut random)).unwrap(),
        ready(source.seal(secret, Item::Secret, &recipient, &mut random)).unwrap(),
    ];
    // Another custody has its own secret under the recipient ID, so it opens neither.
    ready(other.recipient(with, &mut random)).unwrap();
    for sealed in &sealed {
        assert_eq!(ready(other.open(sealed, with, &mut random)), Err(Error::Recipient));
        ready(destination.open(sealed, with, &mut random)).unwrap();
        // A repeat after a lost response opens it again with no change.
        ready(destination.open(sealed, with, &mut random)).unwrap();
    }
    let signature = ready(destination.sign(&handle, Algorithm::MlDsa65Ed25519, b"message", &mut random)).unwrap();
    assert!(verifies(&handle, b"message", &signature));
    assert_eq!(
        ready(destination.secret(secret, &mut random)).unwrap().as_bytes(),
        kept.as_bytes()
    );
}

#[test]
fn an_open_keeps_no_key_under_an_id_that_holds_another_one() {
    let (source_dir, destination_dir) = (scratch("open-source"), scratch("open-destination"));
    let source = FileCustody::open(&*source_dir, Isolation::User).unwrap();
    let destination = FileCustody::open(&*destination_dir, Isolation::User).unwrap();
    let mut random = ChaCha20Rng::from_seed([10; 32]);
    let (key, secret, with) = (
        KeyId::random(&mut random),
        KeyId::random(&mut random),
        KeyId::random(&mut random),
    );
    ready(source.enroll(key, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    ready(source.secret(secret, &mut random)).unwrap();
    // The destination made its own key and secret under the same IDs, such as a start before the import.
    let own = ready(destination.enroll(key, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    let own_secret = ready(destination.secret(secret, &mut random)).unwrap();
    let recipient = ready(destination.recipient(with, &mut random)).unwrap();
    let item = Item::Key(Algorithm::MlDsa65EcdsaP256);
    let sealed = ready(source.seal(key, item, &recipient, &mut random)).unwrap();
    assert_eq!(ready(destination.open(&sealed, with, &mut random)), Err(Error::Exists));
    let sealed = ready(source.seal(secret, Item::Secret, &recipient, &mut random)).unwrap();
    assert_eq!(ready(destination.open(&sealed, with, &mut random)), Err(Error::Exists));
    let signature = ready(destination.sign(&own, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)).unwrap();
    assert!(verifies(&own, b"message", &signature));
    assert_eq!(
        ready(destination.secret(secret, &mut random)).unwrap().as_bytes(),
        own_secret.as_bytes()
    );
}

/// The output of the PowerShell script `script`, after a check that it ran.
#[cfg(windows)]
pub(super) fn powershell(script: &str) -> String {
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap().trim().into()
}

/// The state of the key `name` of the provider `provider`, through the `CngKey` of .NET and not through the custody:
/// `absent`, or its export policy and the result of an export of its private key in the blob `blob`, `kept` or
/// `exported`.
#[cfg(windows)]
pub(super) fn provider_key(provider: &str, name: &str, blob: &str) -> String {
    powershell(&format!(
        "$p = [Security.Cryptography.CngProvider]::new('{provider}')
        if (-not [Security.Cryptography.CngKey]::Exists('{name}', $p)) {{ 'absent'; exit }}
        $k = [Security.Cryptography.CngKey]::Open('{name}', $p)
        try {{ [void]$k.Export([Security.Cryptography.CngKeyBlobFormat]::new('{blob}')); $r = 'exported' }}
        catch {{ $r = 'kept' }}
        \"$($k.ExportPolicy) $r\""
    ))
}
