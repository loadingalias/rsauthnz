//! The contracts of the TPM custody: a composite that verifies, a P-256 half that never leaves the TPM, the report of a
//! virtual TPM, and a typed refusal of a host that gives no TPM, with no software key in its place. The oracles are the
//! OS and the TPM: on Windows, PowerShell, WMI, and the `CngKey` of .NET; on Linux, the device, DMI, and TPM commands.

use alloc::format;
use core::mem::DropGuard;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::fs;
use std::path::PathBuf;

use rscrypto::ChaCha20Rng;

#[cfg(windows)]
use super::super::tests::{powershell, provider_key};
use super::TpmCustody;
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
    let dir = std::env::temp_dir().join(format!("rsauthnz-tpm-{}-{name}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    DropGuard::new(dir, |dir| fs::remove_dir_all(dir).unwrap_or_default())
}

fn verifies(handle: &Handle, message: &[u8], signature: &[u8]) -> bool {
    handle.verify(message, signature, &mut SignatureBudget::new(&Limits::default())) == Ok(true)
}

/// Whether the OS gives a TPM to the process: Plug and Play has a security device, the TPM, with the status OK.
#[cfg(windows)]
fn given() -> bool {
    let given = powershell("[bool](Get-PnpDevice -Class SecurityDevices -Status OK -ErrorAction SilentlyContinue)");
    assert!(given == "True" || given == "False", "{given}");
    given == "True"
}

/// Whether the OS gives a TPM to the process: the process can open the resource manager to read and write.
#[cfg(target_os = "linux")]
fn given() -> bool {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tpmrm0")
        .is_ok()
}

/// Whether the host is an EC2 instance, from WMI.
#[cfg(windows)]
fn on_ec2() -> bool {
    powershell("(Get-CimInstance Win32_ComputerSystem).Manufacturer") == "Amazon EC2"
}

/// Whether the host is an EC2 instance, from DMI.
#[cfg(target_os = "linux")]
fn on_ec2() -> bool {
    fs::read_to_string("/sys/class/dmi/id/sys_vendor").is_ok_and(|vendor| vendor.trim() == "Amazon EC2")
}

/// The state of the P-256 half of the key file `file` in the provider of the TPM, from the tag at the end of the file.
#[cfg(windows)]
fn p256_half(file: &[u8]) -> String {
    let tag: String = file[file.len() - 16..]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("rsauthnz-{tag}-p-256");
    provider_key("Microsoft Platform Crypto Provider", &name, "ECCPRIVATEBLOB")
}

/// Whether the TPM holds the P-256 half of the key file `file` and refuses its export: the provider gives the export
/// policy `None`, and it refuses an export of the private key.
#[cfg(windows)]
fn kept(file: &[u8]) -> bool {
    p256_half(file) == "None kept"
}

/// Whether the TPM holds the P-256 half of the key file `file` and refuses its export: the TPM loads the wrapped form,
/// gives the attributes `fixedTPM` and `fixedParent` for it, and refuses `TPM2_Duplicate` of it.
#[cfg(target_os = "linux")]
fn kept(file: &[u8]) -> bool {
    use super::sys::{Command, NO_SESSIONS, Reader, SESSIONS, Tpm};
    let part = &file[Algorithm::MlDsa65.pkcs8_len().unwrap()..];
    let private = Reader(part).sized().unwrap();
    let mut tpm = Tpm::open().unwrap();
    let key = tpm.load(private, &part[private.len()..]).unwrap();
    // TPM2_ReadPublic: the public area that the TPM holds, after the type and the name algorithm.
    let mut command = Command::new(NO_SESSIONS, 0x0173);
    command.u32(key);
    let public = tpm.call(command).unwrap();
    let mut area = Reader(&public);
    let attributes = (area.u16(), area.u16(), area.u16(), area.u32());
    let fixed = matches!(attributes, (Some(_), Some(_), Some(_), Some(bits)) if bits & 0x12 == 0x12);
    // TPM2_Duplicate to no new parent, with no inner wrapper.
    let mut command = Command::new(SESSIONS, 0x014b);
    command.u32(key).u32(0x4000_0007).password().bytes(&[0, 0, 0, 0x10]);
    fixed && matches!(tpm.call(command), Err(Error::Vault(_)))
}

/// Contract: where the host gives a TPM, a TPM key signs an ML-DSA-65 + ECDSA P-256 composite that its public key
/// verifies, also after another custody of the directory opens it. The TPM holds its P-256 half and refuses its export,
/// and the key cannot leave the custody. After its delete, the key file is gone, the provider of Windows has no P-256
/// half, and a signature refuses. A host with no TPM has the contract of the next test, so here it only refuses.
#[test]
fn a_tpm_key_signs_a_composite_and_its_p256_half_never_leaves_the_tpm() {
    let dir = scratch("sign");
    if !given() {
        assert_eq!(TpmCustody::open(&*dir, Isolation::User).err(), Some(Error::Hardware));
        return;
    }
    let mut random = ChaCha20Rng::from_seed([1; 32]);
    let custody = TpmCustody::open(&*dir, Isolation::User).unwrap();
    let id = KeyId::random(&mut random);
    let handle = ready(custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    let signature = ready(custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)).unwrap();
    assert!(verifies(&handle, b"message", &signature));

    let again = TpmCustody::open(&*dir, Isolation::User).unwrap();
    let opened = ready(again.key(id, Algorithm::MlDsa65EcdsaP256, &mut random)).unwrap();
    assert_eq!(opened.public_key(), handle.public_key());
    let signature = ready(again.sign(&opened, Algorithm::MlDsa65EcdsaP256, b"other", &mut random)).unwrap();
    assert!(verifies(&handle, b"other", &signature));

    let path = dir.join(format!("{id}.tpm"));
    let file = fs::read(&path).unwrap();
    assert!(kept(&file));
    let recipient = ready(custody.recipient(KeyId::random(&mut random), &mut random)).unwrap();
    let item = Item::Key(Algorithm::MlDsa65EcdsaP256);
    assert_eq!(
        ready(custody.seal(id, item, &recipient, &mut random)).err(),
        Some(Error::Bound)
    );

    let rotated = ready(custody.rotate(&handle, KeyId::random(&mut random), &mut random)).unwrap();
    let signature = ready(custody.sign(&rotated, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)).unwrap();
    assert!(verifies(&rotated, b"message", &signature));
    for key in [id, rotated.id()] {
        ready(custody.delete(key)).unwrap();
    }
    assert!(!path.exists());
    #[cfg(windows)]
    assert_eq!(p256_half(&file), "absent");
    assert_eq!(
        ready(custody.sign(&handle, Algorithm::MlDsa65EcdsaP256, b"message", &mut random)),
        Err(Error::Unknown)
    );
}

/// Contract: the custody opens only where the OS gives a TPM to the process. With no TPM, or with no access to it, it
/// refuses with `Hardware` and makes no software key in its place. On EC2, whose NitroTPM is virtual, the report names
/// the TPM virtual.
#[test]
fn the_custody_opens_only_where_the_os_gives_a_tpm_and_names_a_virtual_tpm_virtual() {
    let dir = scratch("host");
    let opened = TpmCustody::open(&*dir, Isolation::User);
    if !given() {
        assert_eq!(opened.err(), Some(Error::Hardware));
        return;
    }
    let custody = opened.unwrap();
    if on_ec2() {
        assert_eq!(custody.report(), TpmCustody::VIRTUAL_REPORT);
    }
}

/// Contract: the report reads the manufacturer ID of the TCG registry, whose IDs of fewer than four letters end in NUL
/// or space bytes. Pluton and the virtual TPM of Hyper-V share `MSFT`, so it names neither kind.
#[test]
fn the_report_names_the_kind_of_tpm_from_its_manufacturer_id() {
    for (vendor, report) in [
        (*b"AMZN", TpmCustody::VIRTUAL_REPORT),
        (*b"IFX\0", TpmCustody::HARDWARE_REPORT),
        (*b"STM ", TpmCustody::HARDWARE_REPORT),
        (*b"INTC", TpmCustody::HARDWARE_REPORT),
        (*b"MSFT", TpmCustody::UNKNOWN_REPORT),
        (*b"IBM\0", TpmCustody::UNKNOWN_REPORT),
    ] {
        assert_eq!(TpmCustody::report(vendor), report, "{vendor:?}");
    }
}
