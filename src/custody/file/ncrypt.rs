//! The persisted keys of a CNG key storage provider, which sign and never leave it. The declarations are the system
//! ABI of `ncrypt`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::ManuallyDrop;
use core::ptr;

use rscrypto::auth::{EcdsaP256Signature, MlDsa65EcdsaP256, MlDsa65PublicKey, MlDsa65Signature};
use rscrypto::expert::MlDsa65EcdsaP256PendingSignature;

use crate::crypto::Verifier;
use crate::custody::{Error, KeyId};

/// `NCRYPT_PROV_HANDLE` and `NCRYPT_KEY_HANDLE`.
type Object = usize;

/// `MS_KEY_STORAGE_PROVIDER`: the software provider, whose key isolation process holds each key.
pub(super) const SOFTWARE: &str = "Microsoft Software Key Storage Provider";
/// `MS_PLATFORM_CRYPTO_PROVIDER`: the provider of the TPM.
pub(super) const PLATFORM: &str = "Microsoft Platform Crypto Provider";
/// `NCRYPT_PREFER_VBS_FLAG`: the provider isolates the key with VBS where the host runs VBS.
pub(super) const PREFER_VBS: u32 = 0x0001_0000;
/// `NCRYPT_REQUIRE_VBS_FLAG`: the provider isolates the key with VBS, or refuses to make it.
pub(super) const REQUIRE_VBS: u32 = 0x0002_0000;
/// `NCRYPT_SILENT_FLAG`: the call shows no dialog, and refuses an operation that needs one.
const SILENT: u32 = 0x40;
/// `NCRYPT_PAD_PQDSA_FLAG`: the padding information is a `BCRYPT_PQDSA_PADDING_INFO`.
const PAD_PQDSA: u32 = 0x20;
/// `NCRYPT_ALLOW_SIGNING_FLAG`, the value of the key usage.
const SIGNING: u32 = 2;
/// `NCRYPT_IMPL_VIRTUAL_ISOLATION_FLAG`: VBS isolates the key.
const VIRTUAL_ISOLATION: u32 = 0x20;
/// `NTE_BAD_KEYSET`: the provider has no key of the name.
const BAD_KEYSET: i32 = 0x8009_0016_u32.cast_signed();
/// `NTE_EXISTS`: the provider has a key of the name.
const EXISTS: i32 = 0x8009_000f_u32.cast_signed();
/// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` of a `BCRYPT_ECCKEY_BLOB`.
const ECDSA_P256_MAGIC: u32 = 0x3153_4345;
/// `BCRYPT_MLDSA_PUBLIC_MAGIC` of a `BCRYPT_PQDSA_KEY_BLOB`.
const MLDSA_MAGIC: u32 = 0x4b50_5344;

/// `BCRYPT_PQDSA_PADDING_INFO`: the context of a pure ML-DSA signature.
#[repr(C)]
struct PqDsaPadding {
    context: *const u8,
    context_len: u32,
    prehash: *const u16,
}

#[link(name = "ncrypt", kind = "raw-dylib")]
#[expect(unsafe_code, reason = "the system ABI of the CNG key storage functions")]
unsafe extern "system" {
    fn NCryptOpenStorageProvider(provider: *mut Object, name: *const u16, flags: u32) -> i32;
    fn NCryptCreatePersistedKey(
        provider: Object,
        key: *mut Object,
        algorithm: *const u16,
        name: *const u16,
        legacy: u32,
        flags: u32,
    ) -> i32;
    fn NCryptOpenKey(provider: Object, key: *mut Object, name: *const u16, legacy: u32, flags: u32) -> i32;
    fn NCryptSetProperty(object: Object, property: *const u16, input: *const u8, len: u32, flags: u32) -> i32;
    fn NCryptGetProperty(
        object: Object,
        property: *const u16,
        output: *mut u8,
        len: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn NCryptFinalizeKey(key: Object, flags: u32) -> i32;
    fn NCryptExportKey(
        key: Object,
        export: Object,
        blob: *const u16,
        parameters: *const c_void,
        output: *mut u8,
        len: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn NCryptSignHash(
        key: Object,
        padding: *const c_void,
        input: *const u8,
        input_len: u32,
        signature: *mut u8,
        len: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn NCryptDeleteKey(key: Object, flags: u32) -> i32;
    fn NCryptFreeObject(object: Object) -> i32;
}

/// The algorithm of a key of a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// ML-DSA-65, the ML-DSA-65 half of a composite.
    MlDsa65,
    /// ECDSA P-256, the P-256 half of a composite.
    EcdsaP256,
}

/// An object of `ncrypt` that frees itself when it drops.
#[derive(Debug)]
struct Owned(Object);

impl Drop for Owned {
    #[expect(unsafe_code, reason = "the value owns the handle, and this is its last use")]
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful open or create, and no other value frees it.
        unsafe { NCryptFreeObject(self.0) };
    }
}

impl Owned {
    /// Sets the property `name` to the bytes `value`.
    #[expect(unsafe_code, reason = "NCryptSetProperty reads `value`")]
    fn set(&self, name: &str, value: &[u8]) -> Result<(), Error> {
        let len = u32::try_from(value.len()).map_err(|_| Error::Mismatch)?;
        // SAFETY: the handle is valid, `name` is a NUL-terminated UTF-16 string, and `value` has `len` bytes.
        status(unsafe { NCryptSetProperty(self.0, wide(name).as_ptr(), value.as_ptr(), len, SILENT) })
    }

    /// The value of the property `name` in `out`: the bytes that the provider wrote.
    #[expect(unsafe_code, reason = "NCryptGetProperty writes at most the length of the buffer")]
    fn get<'a>(&self, name: &str, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let len = u32::try_from(out.len()).map_err(|_| Error::Mismatch)?;
        let mut written = 0;
        // SAFETY: the handle is valid, `name` is a NUL-terminated UTF-16 string, and `out` has `len` bytes.
        status(unsafe {
            NCryptGetProperty(
                self.0,
                wide(name).as_ptr(),
                out.as_mut_ptr(),
                len,
                &raw mut written,
                SILENT,
            )
        })?;
        out.get(..usize::try_from(written).map_err(|_| Error::Mismatch)?)
            .ok_or(Error::Mismatch)
    }

    /// The `DWORD` property `name`.
    fn word(&self, name: &str) -> Result<u32, Error> {
        let bytes = self.get(name, &mut [0; 4])?.try_into().map_err(|_| Error::Mismatch)?;
        Ok(u32::from_le_bytes(bytes))
    }
}

/// An open key storage provider.
#[derive(Debug)]
pub(super) struct Provider(Owned);

impl Provider {
    /// Opens the provider `name`.
    #[expect(unsafe_code, reason = "NCryptOpenStorageProvider gives a handle that `Owned` frees")]
    pub(super) fn open(name: &str) -> Result<Self, Error> {
        let mut handle = 0;
        // SAFETY: `name` is a NUL-terminated UTF-16 string, and `handle` is a valid place for the result.
        status(unsafe { NCryptOpenStorageProvider(&raw mut handle, wide(name).as_ptr(), 0) })?;
        Ok(Self(Owned(handle)))
    }

    /// The UTF-16 string property `name` of the provider, of at most 32 characters, up to its NUL.
    pub(super) fn text(&self, name: &str) -> Result<String, Error> {
        let mut out = [0; 64];
        let units: Vec<u16> = self
            .0
            .get(name, &mut out)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect();
        let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
        String::from_utf16(units.get(..end).ok_or(Error::Mismatch)?).map_err(|_| Error::Mismatch)
    }

    /// Makes a key of `kind` that only signs, with the flags `flags`. The provider keeps a key with the name `name`,
    /// and with no name the key is ephemeral. The default export policy of a key gives no private key.
    ///
    /// # Errors
    ///
    /// [`Error::Exists`] if the provider has a key of the name, and [`Error::Vault`] for each other refusal.
    #[expect(unsafe_code, reason = "NCryptCreatePersistedKey gives a handle that `Owned` frees")]
    pub(super) fn create(&self, kind: Kind, name: Option<&str>, flags: u32) -> Result<Key, Error> {
        let algorithm = wide(match kind {
            Kind::MlDsa65 => "ML-DSA",
            Kind::EcdsaP256 => "ECDSA_P256",
        });
        let name = name.map(wide);
        let mut handle = 0;
        // SAFETY: the provider handle is valid, each string is NUL-terminated UTF-16 or null, and `handle` is a valid
        // place for the result.
        status(unsafe {
            NCryptCreatePersistedKey(
                (self.0).0,
                &raw mut handle,
                algorithm.as_ptr(),
                name.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
                0,
                flags,
            )
        })?;
        let key = Owned(handle);
        if kind == Kind::MlDsa65 {
            let set: Vec<u8> = wide("65").iter().flat_map(|unit| unit.to_le_bytes()).collect();
            key.set("ParameterSetName", &set)?;
        }
        key.set("Key Usage", &SIGNING.to_le_bytes())?;
        // SAFETY: the key handle is valid and not finalized.
        status(unsafe { NCryptFinalizeKey(key.0, SILENT) })?;
        Ok(Key { key, kind })
    }

    /// Makes the key of `kind` of the provider ID `tag`, as [`Self::create`] makes a key.
    pub(super) fn make(&self, kind: Kind, tag: KeyId, flags: u32) -> Result<Key, Error> {
        self.create(kind, Some(&name(tag, kind)), flags)
    }

    /// The key of `kind` of the provider ID `tag`.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] if the provider has no key of the name, and [`Error::Vault`] for each other refusal.
    #[expect(unsafe_code, reason = "NCryptOpenKey gives a handle that `Owned` frees")]
    pub(super) fn key(&self, kind: Kind, tag: KeyId) -> Result<Key, Error> {
        let mut handle = 0;
        // SAFETY: the provider handle is valid, the name is a NUL-terminated UTF-16 string, and `handle` is a valid
        // place for the result.
        let code = unsafe { NCryptOpenKey((self.0).0, &raw mut handle, wide(&name(tag, kind)).as_ptr(), 0, SILENT) };
        match code {
            BAD_KEYSET => Err(Error::Unknown),
            code => status(code).map(|()| Key {
                key: Owned(handle),
                kind,
            }),
        }
    }

    /// Deletes the key of each of `kinds` of the provider ID `tag`. A key that the provider does not have is deleted.
    pub(super) fn remove(&self, kinds: &[Kind], tag: KeyId) -> Result<(), Error> {
        kinds.iter().try_for_each(|&kind| match self.key(kind, tag) {
            Ok(key) => key.delete(),
            Err(Error::Unknown) => Ok(()),
            Err(error) => Err(error),
        })
    }
}

/// The name of the key of `kind` of the provider ID `tag` in its provider: `rsauthnz-<tag>-ml-dsa-65` or
/// `rsauthnz-<tag>-p-256`.
pub(super) fn name(tag: KeyId, kind: Kind) -> String {
    match kind {
        Kind::MlDsa65 => format!("rsauthnz-{tag}-ml-dsa-65"),
        Kind::EcdsaP256 => format!("rsauthnz-{tag}-p-256"),
    }
}

/// A key of a provider.
#[derive(Debug)]
pub(super) struct Key {
    key: Owned,
    kind: Kind,
}

impl Key {
    /// The public key: the FIPS 204 encoding for ML-DSA-65, and the uncompressed SEC 1 point for P-256.
    #[expect(unsafe_code, reason = "NCryptExportKey writes at most the length of the buffer")]
    pub(super) fn public(&self) -> Result<Vec<u8>, Error> {
        let (blob, mut out) = match self.kind {
            Kind::MlDsa65 => ("PQDSAPUBLICBLOB", vec![0; 2_048]),
            Kind::EcdsaP256 => ("ECCPUBLICBLOB", vec![0; 72]),
        };
        let len = u32::try_from(out.len()).map_err(|_| Error::Mismatch)?;
        let mut written = 0;
        // SAFETY: the key handle is valid, the blob type is a NUL-terminated UTF-16 string, and `out` has `len` bytes.
        status(unsafe {
            NCryptExportKey(
                self.key.0,
                0,
                wide(blob).as_ptr(),
                ptr::null(),
                out.as_mut_ptr(),
                len,
                &raw mut written,
                SILENT,
            )
        })?;
        out.truncate(usize::try_from(written).map_err(|_| Error::Mismatch)?);
        public(self.kind, &out).ok_or(Error::Mismatch)
    }

    /// The ML-DSA-65 half of the composite of `pending`: pure ML-DSA-65 of `M'` with the context of the composite.
    pub(super) fn ml_dsa_half(&self, pending: &MlDsa65EcdsaP256PendingSignature) -> Result<MlDsa65Signature, Error> {
        let context = MlDsa65EcdsaP256::LABEL;
        let padding = PqDsaPadding {
            context: context.as_ptr(),
            context_len: u32::try_from(context.len()).map_err(|_| Error::Mismatch)?,
            prehash: ptr::null(),
        };
        let signature = self.sign(
            pending.representative(),
            (&raw const padding).cast(),
            PAD_PQDSA,
            MlDsa65Signature::LENGTH,
        )?;
        MlDsa65Signature::try_from_slice(&signature).map_err(|_| Error::Mismatch)
    }

    /// The P-256 half of the composite of `pending`: ECDSA of the SHA-256 digest of `M'`.
    pub(super) fn ecdsa_half(&self, pending: &MlDsa65EcdsaP256PendingSignature) -> Result<EcdsaP256Signature, Error> {
        let signature = self.sign(&pending.ecdsa_digest(), ptr::null(), 0, EcdsaP256Signature::LENGTH)?;
        let raw = signature.try_into().map_err(|_| Error::Mismatch)?;
        EcdsaP256Signature::from_bytes(raw).map_err(|_| Error::Mismatch)
    }

    /// The signature of `len` bytes of `input`, with the padding information `padding` of the flag `flags`.
    #[expect(unsafe_code, reason = "NCryptSignHash writes at most the length of the buffer")]
    fn sign(&self, input: &[u8], padding: *const c_void, flags: u32, len: usize) -> Result<Vec<u8>, Error> {
        let input_len = u32::try_from(input.len()).map_err(|_| Error::Mismatch)?;
        let mut out = vec![0; len];
        let len = u32::try_from(len).map_err(|_| Error::Mismatch)?;
        let mut written = 0;
        // SAFETY: the key handle is valid, `padding` is null or the padding information of `flags`, which lives for
        // the call, `input` has `input_len` bytes, and `out` has `len` bytes.
        status(unsafe {
            NCryptSignHash(
                self.key.0,
                padding,
                input.as_ptr(),
                input_len,
                out.as_mut_ptr(),
                len,
                &raw mut written,
                flags | SILENT,
            )
        })?;
        (written == len).ok_or(Error::Mismatch)?;
        Ok(out)
    }

    /// Whether VBS isolates the key, from its implementation type.
    pub(super) fn isolated(&self) -> Result<bool, Error> {
        Ok(self.key.word("Impl Type")? & VIRTUAL_ISOLATION != 0)
    }

    /// Deletes the key from the provider.
    #[expect(unsafe_code, reason = "NCryptDeleteKey frees the handle when it deletes the key")]
    pub(super) fn delete(self) -> Result<(), Error> {
        let key = ManuallyDrop::new(self);
        // SAFETY: the key handle is valid. A delete frees it, so only a refusal leaves it to free. The provider of the
        // TPM refuses the silent flag here with `NTE_BAD_FLAGS`, and a key of the custody has no dialog to show.
        let code = unsafe { NCryptDeleteKey(key.key.0, 0) };
        if code != 0 {
            drop(ManuallyDrop::into_inner(key));
        }
        status(code)
    }
}

/// The verifier of the composite of the ML-DSA-65 key `ml_dsa` and the P-256 key `ecdsa` of a provider.
pub(super) fn verifier(ml_dsa: &Key, ecdsa: &Key) -> Result<Verifier, Error> {
    let ml_dsa = MlDsa65PublicKey::try_from_slice(&ml_dsa.public()?).map_err(|_| Error::Mismatch)?;
    super::composite_verifier(&ml_dsa, &ecdsa.public()?)
}

/// The public key in the export blob `blob` of a key of `kind`.
fn public(kind: Kind, blob: &[u8]) -> Option<Vec<u8>> {
    let word = |bytes: &[u8; 4]| usize::try_from(u32::from_le_bytes(*bytes)).ok();
    let (magic, rest) = blob.split_first_chunk::<4>()?;
    let (len, rest) = rest.split_first_chunk::<4>()?;
    let (magic, len) = (u32::from_le_bytes(*magic), word(len)?);
    match kind {
        // BCRYPT_ECCKEY_BLOB: the magic, the length of a coordinate, then X and Y.
        Kind::EcdsaP256 => (magic == ECDSA_P256_MAGIC && len == 32 && rest.len() == 64).then(|| [&[4], rest].concat()),
        // BCRYPT_PQDSA_KEY_BLOB: the magic, the length of the parameter set, the length of the key, the parameter
        // set, then the key.
        Kind::MlDsa65 => {
            let (key_len, rest) = rest.split_first_chunk::<4>()?;
            let key = rest.get(len..)?;
            let expected = MlDsa65PublicKey::LENGTH;
            (magic == MLDSA_MAGIC && word(key_len)? == expected && key.len() == expected).then(|| key.to_vec())
        }
    }
}

/// The result of a call with the status `code`: [`Error::Exists`] for a key of the name, and [`Error::Vault`] for each
/// other refusal.
const fn status(code: i32) -> Result<(), Error> {
    match code {
        0 => Ok(()),
        EXISTS => Err(Error::Exists),
        code => Err(Error::Vault(code)),
    }
}

/// `text` as a NUL-terminated UTF-16 string.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
