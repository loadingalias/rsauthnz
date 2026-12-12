//! The hardware-bound hybrid custody of Linux and Windows: the P-256 half of each composite key in the TPM.

#[cfg_attr(windows, path = "tpm/windows.rs")]
#[cfg_attr(target_os = "linux", path = "tpm/linux.rs")]
mod sys;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

use rscrypto::{ChaCha20Rng, SecretBytes};

use super::{FileCustody, checked};
use crate::clear::cleared;
use crate::crypto::secret::SecretKey;
use crate::crypto::{Algorithm, Verifier};
use crate::custody::{Custody, Error, Handle, Isolation, Item, KeyId, Operation, Recipient, Report, Sealed};

/// The hardware-bound hybrid custody of Linux and Windows: the P-256 half of each ML-DSA-65 + ECDSA P-256 key in the TPM
/// of the host, and the ML-DSA-65 half in a key file. Available with the feature `native-custody`, on Linux and
/// Windows.
///
/// The TPM makes the P-256 half and never gives it. On Linux, the custody sends its own TPM 2.0 commands through the
/// resource manager of the kernel, `/dev/tpmrm0`, and the TPM gives a wrapped form of the key, which only this TPM
/// opens. On Windows, the Microsoft Platform Crypto Provider keeps the key for the OS user account that runs the
/// process, named `rsauthnz-<tag>-p-256`. The tag is 16 random bytes in hexadecimal, so two custodies of one user never
/// share a key. As for `CngCustody`, the provider keeps a key only in a logon that holds the credentials of the user: a
/// session of OpenSSH with a public key refuses an enroll with [`Error::Vault`] `-2146893808` (`NTE_PERM`).
///
/// Each key is one file in the directory, named by the key ID and `.tpm`: the PKCS #8 encoding of the ML-DSA-65 half,
/// then the wrapped form of the P-256 half on Linux, or its tag on Windows. The file has the permissions and the checks
/// of a [`FileCustody`] file, and each secret ([`Custody::secret`]) is a [`FileCustody`] secret in the same directory.
///
/// A signature has two halves over one composite message: the ML-DSA-65 half in process memory, and the P-256 half in
/// the TPM. Then the custody verifies the composite before it gives it. Each operation waits for the TPM on the thread
/// that polls it. A key cannot leave the custody, so a move leaves it behind ([`Error::Bound`]), and the destination
/// makes a new one ([`crate::export`]). A secret moves.
///
/// The report names the kind of the TPM from the manufacturer ID that the TPM gives, which no attestation proves. A
/// virtual TPM, such as NitroTPM of EC2, gives the guarantee of its hypervisor. A host that does not give a TPM to the
/// process refuses at [`Self::open`] with [`Error::Hardware`], and the custody makes no software key in its place.
#[derive(Debug)]
pub struct TpmCustody {
    files: FileCustody,
    report: Report,
}

/// The report of a TPM custody whose P-256 half has the owner `owner`.
const fn report(owner: &'static str) -> Report {
    Report {
        owner,
        plaintext: "The P-256 half: never outside the TPM. The ML-DSA-65 half and each secret: in process memory during \
                    one operation only. Swap space and a core dump can hold them.",
        zeroization: "rscrypto clears the ML-DSA-65 half in memory after each operation. Delete removes the P-256 half \
                      and the key file, but the storage device can keep the blocks of the file.",
        recovery: "None. The P-256 half never leaves the TPM: a move leaves the key behind, and the destination makes a \
                   new one. Enroll a new key, and register it with the authority.",
        isolation: Isolation::User,
    }
}

impl TpmCustody {
    /// The report of a custody on a virtual TPM, such as NitroTPM of EC2.
    pub const VIRTUAL_REPORT: Report = report(
        "The P-256 half: a virtual TPM, which never gives the key and gives the guarantee of its hypervisor. The \
         ML-DSA-65 half and each secret: a file of the OS user account that runs the process. Only that account can \
         read it.",
    );
    /// The report of a custody on the TPM chip or the firmware TPM of the host.
    pub const HARDWARE_REPORT: Report = report(
        "The P-256 half: the TPM chip or the firmware TPM of this host, which never gives the key. The ML-DSA-65 half \
         and each secret: a file of the OS user account that runs the process. Only that account can read it.",
    );
    /// The report of a custody on a TPM that the custody cannot name as hardware or virtual. Pluton and the virtual TPM
    /// of Hyper-V both give the manufacturer ID `MSFT`.
    pub const UNKNOWN_REPORT: Report = report(
        "The P-256 half: a TPM that never gives the key, but that the custody cannot name as hardware or virtual. Its \
         guarantee can be that of a hypervisor. The ML-DSA-65 half and each secret: a file of the OS user account that \
         runs the process. Only that account can read it.",
    );

    /// Opens the custody of the keys in `dir`, which the caller selects, with the TPM of the host.
    ///
    /// Cost class: [`External`](crate::limits::Class::External).
    ///
    /// # Errors
    ///
    /// [`Error::Isolation`] if `required` is stronger than [`Isolation::User`], before the custody reads the storage.
    /// [`Error::Hardware`] if the host gives no TPM: it has none, or the OS does not give it to the process, such as
    /// with no access to `/dev/tpmrm0` on Linux or with the TPM device disabled on Windows. [`Error::Storage`] if `dir`
    /// is not a directory.
    pub fn open(dir: impl Into<PathBuf>, required: Isolation) -> Result<Self, Error> {
        Self::VIRTUAL_REPORT.require(required)?;
        let vendor = sys::vendor().map_err(|_| Error::Hardware)?;
        Ok(Self {
            files: FileCustody::open(dir, required)?,
            report: Self::report(vendor),
        })
    }

    /// The report of a TPM with the manufacturer ID `vendor`, from the vendor IDs of the TCG registry. An ID of fewer
    /// than four letters ends in NUL or space bytes.
    fn report(vendor: [u8; 4]) -> Report {
        let len = vendor
            .iter()
            .rposition(|&byte| byte != 0 && byte != b' ')
            .map_or(0, |at| at + 1);
        match vendor.get(..len) {
            Some(b"AMZN" | b"GOOG" | b"VMW") => Self::VIRTUAL_REPORT,
            Some(
                b"AMD" | b"ATML" | b"BRCM" | b"IFX" | b"INTC" | b"NSM" | b"NTC" | b"NTZ" | b"QCOM" | b"ROCC" | b"SMSC"
                | b"SNS" | b"STM" | b"TXN" | b"WEC",
            ) => Self::HARDWARE_REPORT,
            _ => Self::UNKNOWN_REPORT,
        }
    }

    /// The path of the key file of `id`.
    fn path(&self, id: KeyId) -> PathBuf {
        self.files.dir.join(alloc::format!("{id}.tpm"))
    }

    /// The ML-DSA-65 half and the part that holds the P-256 half in the key file of `id`, after the checks of the file.
    fn read(&self, id: KeyId) -> Result<(SecretKey, Vec<u8>), Error> {
        let mut file = checked(&self.path(id))?;
        let half = Algorithm::MlDsa65.pkcs8_len().ok_or(Error::Algorithm)?;
        let part = usize::try_from(file.metadata()?.len())
            .ok()
            .and_then(|len| len.checked_sub(half))
            .filter(|part| (1..=sys::PART_MAX).contains(part))
            .ok_or(Error::Mismatch)?;
        let key = SecretKey::read(Algorithm::MlDsa65, |out| file.read_exact(out))?;
        let mut bytes = vec![0; part];
        file.read_exact(&mut bytes)?;
        Ok((key, bytes))
    }

    /// The verifier of the composite of the ML-DSA-65 half `key` and the P-256 half `half`.
    fn verifier(key: &SecretKey, half: &sys::Half) -> Result<Verifier, Error> {
        let SecretKey::MlDsa65(key) = key else {
            return Err(Error::Mismatch);
        };
        super::composite_verifier(key.public_key(), &half.public()?)
    }

    /// The verifier of the key in the key file of `id`.
    fn opened(&self, id: KeyId) -> Result<Verifier, Error> {
        cleared(|| {
            let (key, part) = self.read(id)?;
            Self::verifier(&key, &sys::open(&part)?)
        })
    }

    /// A new key: a new P-256 half in the TPM, and a new ML-DSA-65 half. Gives the two parts of its key file and
    /// `random` to `store`. A refusal deletes the P-256 half. Gives the part of the P-256 half and the verifier.
    fn make(
        random: &mut ChaCha20Rng,
        store: impl FnOnce(&[&[u8]], &mut ChaCha20Rng) -> Result<(), Error>,
    ) -> Result<(Vec<u8>, Verifier), Error> {
        let (part, half) = sys::make(random)?;
        let made = cleared(|| {
            let (key, _) = SecretKey::generate(Algorithm::MlDsa65, random)?;
            let verifier = Self::verifier(&key, &half)?;
            store(&[&key.to_pkcs8()?, &part], random)?;
            Ok(verifier)
        });
        match made {
            Ok(verifier) => Ok((part, verifier)),
            // A refusal of the delete comes first: it leaves a P-256 half that no key file names.
            Err(error) => sys::remove(&part).and(Err(error)),
        }
    }
}

impl Custody for TpmCustody {
    fn report(&self) -> Report {
        self.report
    }

    fn enroll<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            (algorithm == Algorithm::MlDsa65EcdsaP256).ok_or(Error::Algorithm)?;
            let (_, key) = Self::make(random, |parts, _| self.files.create(&self.path(id), parts))?;
            Ok(Handle { id, key })
        })
    }

    fn rotate<'a>(&'a self, from: &'a Handle, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            (self.opened(from.id())? == from.key).ok_or(Error::Mismatch)?;
            self.enroll(id, from.algorithm(), random).await
        })
    }

    fn sign<'a>(
        &'a self,
        handle: &'a Handle,
        algorithm: Algorithm,
        message: &'a [u8],
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        Box::pin(async move {
            (algorithm == Algorithm::MlDsa65EcdsaP256 && algorithm == handle.algorithm()).ok_or(Error::Algorithm)?;
            cleared(|| {
                let (key, part) = self.read(handle.id())?;
                let SecretKey::MlDsa65(key) = key else {
                    return Err(Error::Mismatch);
                };
                let half = sys::open(&part)?;
                super::composite(&handle.key, message, |pending| {
                    Ok((super::ml_dsa_half(&key, pending, random)?, half.sign(pending)?))
                })
            })
        })
    }

    /// Deletes the P-256 half, and then the key file. A key file that the custody cannot read names no P-256 half to
    /// trust, so the delete removes only the file.
    fn delete(&self, id: KeyId) -> Operation<'_, ()> {
        Box::pin(async move {
            match cleared(|| self.read(id)) {
                Ok((_, part)) => sys::remove(&part)?,
                Err(Error::Unknown) => return Err(Error::Unknown),
                Err(_) => {}
            }
            fs::remove_file(self.path(id)).map_err(super::unknown)?;
            super::os::sync_dir(&self.files.dir)
        })
    }

    fn secret<'a>(&'a self, id: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        self.files.secret(id, random)
    }

    /// Opens the key file of `id`, or makes a key and links the key file to its file, as [`FileCustody`] makes a key.
    /// Of two processes that make the key at one time, the first link wins, and the other deletes its P-256 half.
    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            (algorithm == Algorithm::MlDsa65EcdsaP256).ok_or(Error::Algorithm)?;
            match self.opened(id) {
                Err(Error::Unknown) => {}
                opened => return opened.map(|key| Handle { id, key }),
            }
            let (part, _) = Self::make(random, |parts, random| {
                self.files.link_new(&self.path(id), random, parts)
            })?;
            let (_, stored) = cleared(|| self.read(id))?;
            if stored != part {
                sys::remove(&part)?;
            }
            Ok(Handle {
                id,
                key: self.opened(id)?,
            })
        })
    }

    /// Seals a secret as [`FileCustody`] does. A key refuses with [`Error::Bound`]: its P-256 half cannot leave the
    /// TPM.
    fn seal<'a>(
        &'a self,
        id: KeyId,
        item: Item,
        to: &'a Recipient,
        random: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Sealed> {
        match item {
            Item::Secret => self.files.seal(id, item, to, random),
            Item::Key(_) => Box::pin(async { Err(Error::Bound) }),
        }
    }

    /// Opens a secret as [`FileCustody`] does. A key refuses with [`Error::Bound`]: the TPM takes no key.
    fn open<'a>(&'a self, sealed: &'a Sealed, with: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, ()> {
        match sealed.item() {
            Item::Secret => self.files.open(sealed, with, random),
            Item::Key(_) => Box::pin(async { Err(Error::Bound) }),
        }
    }
}

#[cfg(test)]
mod tests;
