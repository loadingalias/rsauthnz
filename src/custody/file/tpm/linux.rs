//! The P-256 half of a TPM key on Linux: a key that the TPM wraps under its storage key, through the resource manager of
//! the kernel. The custody encodes each TPM 2.0 command of the TPM 2.0 Library specification itself, so no TSS library
//! and no C enter the closure.

use alloc::vec::Vec;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

use rscrypto::ChaCha20Rng;
use rscrypto::auth::EcdsaP256Signature;
use rscrypto::expert::MlDsa65EcdsaP256PendingSignature;

use crate::custody::Error;

/// The resource manager of the kernel. Each open file is one connection, and its close flushes each object that the
/// connection loaded, so the custody flushes nothing itself.
const DEVICE: &str = "/dev/tpmrm0";
/// The most bytes of a response. `TPM_PT_MAX_RESPONSE_SIZE` of a TPM is at most this value in practice.
const RESPONSE_MAX: usize = 4_096;
/// The most bytes of the part of a key file that holds the P-256 half: its `TPM2B_PRIVATE` and its `TPM2B_PUBLIC`.
pub(super) const PART_MAX: usize = 1_024;

/// `TPM_ST_NO_SESSIONS` and `TPM_ST_SESSIONS`: the tag of a command without and with an authorization area.
pub(super) const NO_SESSIONS: u16 = 0x8001;
pub(super) const SESSIONS: u16 = 0x8002;
/// The command codes.
const CREATE_PRIMARY: u32 = 0x0131;
const CREATE: u32 = 0x0153;
const LOAD: u32 = 0x0157;
const SIGN: u32 = 0x015d;
const GET_CAPABILITY: u32 = 0x017a;
/// `TPM_RH_OWNER`, `TPM_RH_NULL`, and `TPM_RS_PW`: the owner hierarchy, no hierarchy, and the password session.
const OWNER: u32 = 0x4000_0001;
const NULL_HIERARCHY: u32 = 0x4000_0007;
const PASSWORD: u32 = 0x4000_0009;
/// The algorithm IDs.
const ECC: u16 = 0x0023;
const SHA256: u16 = 0x000b;
const ECDSA: u16 = 0x0018;
const AES: u16 = 0x0006;
const CFB: u16 = 0x0043;
const NULL: u16 = 0x0010;
const NIST_P256: u16 = 0x0003;
/// `TPM_ST_HASHCHECK`: the tag of a hash check ticket.
const HASHCHECK: u16 = 0x8024;
/// `TPM_CAP_TPM_PROPERTIES` and `TPM_PT_MANUFACTURER`.
const PROPERTIES: u32 = 0x0006;
const MANUFACTURER: u32 = 0x0105;
/// The attributes of the storage key: `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA`,
/// `restricted`, and `decrypt`.
const STORAGE: u32 = 0x0003_0472;
/// The attributes of the P-256 half: `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA`, and
/// `sign`. With `fixedTPM` and `fixedParent`, the TPM never duplicates the key, so it never leaves the TPM.
pub(super) const SIGNING: u32 = 0x0004_0472;

/// The manufacturer ID of the TPM.
pub(super) fn vendor() -> Result<[u8; 4], Error> {
    let mut command = Command::new(NO_SESSIONS, GET_CAPABILITY);
    command.u32(PROPERTIES).u32(MANUFACTURER).u32(1);
    let response = Tpm::open()?.call(command)?;
    // TPMI_YES_NO moreData, then TPMS_CAPABILITY_DATA with one TPMS_TAGGED_PROPERTY.
    let mut reader = Reader(&response);
    let found = (reader.u8(), reader.u32(), reader.u32(), reader.u32(), reader.u32());
    match found {
        (Some(_), Some(PROPERTIES), Some(1), Some(MANUFACTURER), Some(vendor)) => Ok(vendor.to_be_bytes()),
        _ => Err(Error::Mismatch),
    }
}

/// A new P-256 half: its wrapped form, which the key file holds, and the half.
pub(super) fn make(_: &mut ChaCha20Rng) -> Result<(Vec<u8>, Half), Error> {
    let mut tpm = Tpm::open()?;
    let parent = tpm.primary()?;
    let mut command = Command::new(SESSIONS, CREATE);
    command.u32(parent).password().template(SIGNING);
    let response = tpm.call(command)?;
    // The size of the parameters, then TPM2B_PRIVATE, then TPM2B_PUBLIC, each with its size.
    let mut reader = Reader(&response);
    let (Some(_), Some(private), Some(public)) = (reader.u32(), reader.sized(), reader.sized()) else {
        return Err(Error::Mismatch);
    };
    let part = [private, public].concat();
    let half = open(&part)?;
    Ok((part, half))
}

/// The P-256 half in the part `part` of a key file: its wrapped form, after a check that its public area is that of a
/// P-256 half.
pub(super) fn open(part: &[u8]) -> Result<Half, Error> {
    let private = Reader(part).sized().ok_or(Error::Mismatch)?;
    let public = part.get(private.len()..).ok_or(Error::Mismatch)?;
    let point = point(public).ok_or(Error::Mismatch)?;
    Ok(Half {
        private: private.to_vec(),
        public: public.to_vec(),
        point,
    })
}

/// Deletes nothing: the key file holds the one wrapped form of the P-256 half, and the delete of the file removes it.
pub(super) const fn remove(_: &[u8]) -> Result<(), Error> {
    Ok(())
}

/// The uncompressed SEC 1 point of the `TPM2B_PUBLIC` `public`, if it is the public area of a P-256 half and nothing
/// follows it.
fn point(public: &[u8]) -> Option<Vec<u8>> {
    let mut outer = Reader(public);
    let mut area = Reader(outer.sized()?.get(2..)?);
    // TPMT_PUBLIC: the type, the name algorithm, the attributes, and the policy.
    let head = (area.u16()?, area.u16()?, area.u32()?, area.sized()?.len());
    // TPMS_ECC_PARMS: no symmetric algorithm, ECDSA with SHA-256, P-256, and no KDF.
    let parameters = [area.u16()?, area.u16()?, area.u16()?, area.u16()?, area.u16()?];
    let (x, y) = (area.sized()?.get(2..)?, area.sized()?.get(2..)?);
    let expected = head == (ECC, SHA256, SIGNING, 2) && parameters == [NULL, ECDSA, SHA256, NIST_P256, NULL];
    let whole = outer.0.is_empty() && area.0.is_empty() && x.len() == 32 && y.len() == 32;
    (expected && whole).then(|| [&[4], x, y].concat())
}

/// The P-256 half of a key: its wrapped form, which only this TPM loads.
#[derive(Debug)]
pub(super) struct Half {
    /// The `TPM2B_PRIVATE`, with its size.
    private: Vec<u8>,
    /// The `TPM2B_PUBLIC`, with its size.
    public: Vec<u8>,
    /// The public key, in the uncompressed SEC 1 form.
    point: Vec<u8>,
}

impl Half {
    /// The public key, in the uncompressed SEC 1 form.
    pub(super) fn public(&self) -> Result<Vec<u8>, Error> {
        Ok(self.point.clone())
    }

    /// The P-256 half of the composite of `pending`, which the TPM signs.
    pub(super) fn sign(&self, pending: &MlDsa65EcdsaP256PendingSignature) -> Result<EcdsaP256Signature, Error> {
        let mut tpm = Tpm::open()?;
        let key = tpm.load(&self.private, &self.public)?;
        let mut command = Command::new(SESSIONS, SIGN);
        command.u32(key).password().sized(&pending.ecdsa_digest());
        command.u16(ECDSA).u16(SHA256).u16(HASHCHECK).u32(NULL_HIERARCHY).u16(0);
        let response = tpm.call(command)?;
        // The size of the parameters, then TPMT_SIGNATURE: ECDSA, SHA-256, r, and s.
        let mut reader = Reader(&response);
        let (size, algorithm, hash) = (reader.u32(), reader.u16(), reader.u16());
        let (r, s) = (reader.sized(), reader.sized());
        let (Some(_), Some(ECDSA), Some(SHA256), Some(r), Some(s)) = (size, algorithm, hash, r, s) else {
            return Err(Error::Mismatch);
        };
        let mut raw = [0; 64];
        for (scalar, out) in [r, s].into_iter().zip(raw.as_chunks_mut::<32>().0) {
            // A TPM can give a scalar with fewer than 32 bytes, so it fills the field from its end.
            let bytes = scalar
                .get(2..)
                .filter(|bytes| bytes.len() <= 32)
                .ok_or(Error::Mismatch)?;
            out.get_mut(32 - bytes.len()..)
                .ok_or(Error::Mismatch)?
                .copy_from_slice(bytes);
        }
        EcdsaP256Signature::from_bytes(raw).map_err(|_| Error::Mismatch)
    }
}

/// A connection to the TPM through the resource manager.
#[derive(Debug)]
pub(super) struct Tpm(File);

impl Tpm {
    /// Opens a connection.
    pub(super) fn open() -> Result<Self, Error> {
        Ok(Self(OpenOptions::new().read(true).write(true).open(DEVICE)?))
    }

    /// The rest of the response to `command` after its header: its handles, then its parameters. A response code
    /// other than `TPM_RC_SUCCESS` refuses with [`Error::Vault`].
    pub(super) fn call(&mut self, command: Command) -> Result<Vec<u8>, Error> {
        let mut bytes = command.0;
        let size = u32::try_from(bytes.len()).map_err(|_| Error::Mismatch)?;
        bytes
            .get_mut(2..6)
            .ok_or(Error::Mismatch)?
            .copy_from_slice(&size.to_be_bytes());
        self.0.write_all(&bytes)?;
        let mut response = [0; RESPONSE_MAX];
        let len = self.0.read(&mut response)?;
        let response = response.get(..len).ok_or(Error::Mismatch)?;
        let mut reader = Reader(response);
        let (_, size, code) = (reader.u16(), reader.u32(), reader.u32());
        (size.and_then(|size| usize::try_from(size).ok()) == Some(len)).ok_or(Error::Mismatch)?;
        match code.ok_or(Error::Mismatch)? {
            0 => Ok(reader.0.to_vec()),
            code => Err(Error::Vault(code.cast_signed())),
        }
    }

    /// The handle of the storage key of the owner hierarchy, which the TPM derives from its seed and the template, so
    /// each connection gets the same key.
    pub(super) fn primary(&mut self) -> Result<u32, Error> {
        let mut command = Command::new(SESSIONS, CREATE_PRIMARY);
        command.u32(OWNER).password().template(STORAGE);
        Reader(&self.call(command)?).u32().ok_or(Error::Mismatch)
    }

    /// The handle of the key of `private` and `public` under the storage key, which the TPM loads after a check of
    /// the integrity of the pair.
    pub(super) fn load(&mut self, private: &[u8], public: &[u8]) -> Result<u32, Error> {
        let parent = self.primary()?;
        let mut command = Command::new(SESSIONS, LOAD);
        command.u32(parent).password().bytes(private).bytes(public);
        Reader(&self.call(command)?).u32().ok_or(Error::Mismatch)
    }
}

/// A TPM 2.0 command: big-endian fields after a header whose size [`Tpm::call`] sets.
#[derive(Debug)]
pub(super) struct Command(Vec<u8>);

impl Command {
    /// The header of a command with the tag `tag` and the code `code`.
    pub(super) fn new(tag: u16, code: u32) -> Self {
        let mut command = Self(Vec::with_capacity(256));
        command.u16(tag).u32(0).u32(code);
        command
    }

    fn u16(&mut self, value: u16) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    pub(super) fn u32(&mut self, value: u32) -> &mut Self {
        self.bytes(&value.to_be_bytes())
    }

    pub(super) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    /// A `TPM2B` of `bytes`: its size, then the bytes. Each `TPM2B` of the custody has fewer than 100 bytes.
    fn sized(&mut self, bytes: &[u8]) -> &mut Self {
        let len = u16::try_from(bytes.len());
        assert!(len.is_ok(), "a TPM2B of the custody has fewer than 64 KiB");
        self.u16(len.unwrap_or_default()).bytes(bytes)
    }

    /// The authorization area of one password session with the empty password.
    pub(super) fn password(&mut self) -> &mut Self {
        // The size of the area, the session, the empty nonce, no attributes, and the empty password.
        self.u32(9).u32(PASSWORD).u16(0).bytes(&[0]).u16(0)
    }

    /// The parameters of a create of a P-256 key with the attributes `attributes`, with the empty authorization: the
    /// sensitive area, the public area, no outside information, and no PCR.
    fn template(&mut self, attributes: u32) -> &mut Self {
        let mut area = Self(Vec::with_capacity(32));
        area.u16(ECC).u16(SHA256).u32(attributes).u16(0);
        if attributes == STORAGE {
            area.u16(AES).u16(128).u16(CFB).u16(NULL);
        } else {
            area.u16(NULL).u16(ECDSA).u16(SHA256);
        }
        area.u16(NIST_P256).u16(NULL).u16(0).u16(0);
        self.u16(4).u16(0).u16(0).sized(&area.0).u16(0).u32(0)
    }
}

/// A reader of the big-endian fields of a response.
#[derive(Debug)]
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take::<1>().map(|[byte]| byte)
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_be_bytes)
    }

    pub(super) fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_be_bytes)
    }

    /// A `TPM2B` with its size.
    pub(super) fn sized(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(u16::from_be_bytes(*self.0.first_chunk::<2>()?));
        let (whole, rest) = self.0.split_at_checked(len.checked_add(2)?)?;
        self.0 = rest;
        Some(whole)
    }
}
