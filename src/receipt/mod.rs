//! Receipts: the proof, with a public key alone, that a record is in the audit log of a site and that the log only
//! grows.
//!
//! Each record of the audit log ([`Kind::Audit`](crate::store::Kind::Audit)) is a leaf of one Merkle tree, in the order
//! of the log. Its hashes and its proofs are those of [RFC 9162] with SHA-256, in the form of COSE Receipts
//! ([RFC 9942]).
//!
//! - **Checkpoint.** A [`Checkpoint`] gives the number of records in the log and the root of the tree, and the issuer
//!   key of the site signs it. One signature covers each record of the log, so a commit calls no signer. The host
//!   appends the records and signs after their commits ([`Auth::append_log`](crate::auth::Auth::append_log)).
//! - **Receipt.** A [`Receipt`] is one audit record with its inclusion proof and a checkpoint. It stays valid after the
//!   retention of the record.
//! - **Growth.** A checkpoint and a receipt can have a consistency proof from an earlier checkpoint. It shows that the
//!   log still has each record of the earlier one, with no change and at its place. A receipt with no such proof can be
//!   of a second log that the site shows to nobody else.
//! - **Name.** The log gets a new name ([`Checkpoint::log`]) when the site lost records: after a restore of its store,
//!   and when the retention of a record ended before its append. Thus a verifier sees each loss.
//!
//! A receipt shows the origin and the order of a record. It does not show that the application ran the operation. A
//! check that commits nothing has no record.
//!
//! A person proves their own decision with a [`Proof`], also of a site that makes no receipts.
//!
//! ```
//! use core::num::NonZeroUsize;
//! use core::time::Duration;
//!
//! use rsauthnz::auth::Auth;
//! use rsauthnz::custody::{FileCustody, Isolation};
//! use rsauthnz::limits::Limits;
//! use rsauthnz::receipt::{self, Verifier};
//! use rsauthnz::store;
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//!
//! # fn ready<T>(future: impl Future<Output = T>) -> T {
//! #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
//! #     output
//! # }
//! # let dir = std::env::temp_dir().join(format!("rsauthnz-receipt-example-{}", std::process::id()));
//! # std::fs::create_dir(&dir)?;
//! // The clock of the host. A real host reads its system clock.
//! let clock = || Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let custody = FileCustody::open(&dir, Isolation::User)?;
//! let site = Auth::builder("https://app.example", "Example").issuer(FileCustody::open(&dir, Isolation::User)?);
//! let site = site.receipts(Duration::from_secs(60), Vec::new());
//! let auth = ready(site.build(Memory::new(Schedule::None), &custody, clock))?;
//!
//! // The host appends the audit log and signs a checkpoint. Then the first commit of the site has its receipt.
//! while ready(auth.append_log())? {}
//! let log = ready(store::settled(&mut auth.store(), None, NonZeroUsize::MIN))?;
//! let commit = receipt::commit(&log.records[0].0);
//! let (keys, receipt) = (ready(auth.receipt_keys())?, ready(auth.receipt(&commit, None))?);
//!
//! // An auditor needs the keys and no store. It has no earlier checkpoint yet, and it keeps `receipt.checkpoint`.
//! let verifier = Verifier::new("https://app.example", &keys, Limits::default())?;
//! let receipt = verifier.receipt(&receipt, None)?;
//! assert_eq!((receipt.commit, receipt.index), (commit.as_str(), 0));
//! assert_eq!(receipt.record, &*log.records[0].1.data);
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [RFC 9162]: https://www.rfc-editor.org/rfc/rfc9162
//! [RFC 9942]: https://www.rfc-editor.org/rfc/rfc9942

mod log;
mod proof;
pub(crate) mod tree;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

pub(crate) use log::{Head, Tile, Tiles};
pub use proof::Proof;
use tree::Hash;

use crate::cbor::{self, Value};
use crate::cose::{self, Key as CoseKey, Sign1, TrustedKey};
use crate::crypto::{self, Algorithm};
use crate::limits::{Limits, SignatureBudget};
use crate::transition::{Key, Recover, Recovery};

/// The name of the form of the input of a leaf.
const ENTRY: &str = "rsauthnz.receipt.entry.1";

/// The type of a checkpoint in its protected header (`typ`, 16). Its number changes with the form.
const TYPE: &str = "application/vnd.rsauthnz.checkpoint.1";

/// The tag of a `COSE_Sign1`.
const SIGN1: u64 = 18;

/// The header `vds` of RFC 9942: the structure of the log. The value 1 is `RFC9162_SHA256`.
const STRUCTURE: u64 = 395;

/// The header `vdp` of RFC 9942: the proofs of the structure.
const PROOFS: u64 = 396;

/// The key of the inclusion proofs in [`PROOFS`], in its CBOR form: -1.
const INCLUSION: u64 = 0;

/// The key of the consistency proofs in [`PROOFS`], in its CBOR form: -2.
const CONSISTENCY: u64 = 1;

/// The private claim of the number of records, in its CBOR form: -65543. RFC 9942 signs only the root, and one root
/// alone does not fix the size of its tree ([erratum 9316](https://www.rfc-editor.org/errata/eid9316)).
const SIZE: u64 = 65_542;

/// The name of the commit of the audit record at `key`: the `txn` of each of its security events ([`crate::event`]), and
/// the name of its receipt. Its order is the order of the log, and it shows no operation identity.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
#[must_use]
pub fn commit(key: &Key) -> String {
    let key = key.as_bytes();
    let position = key.get(1..17).and_then(|position| position.try_into().ok());
    let digest = crypto::sha256(key);
    let tail = digest.first_chunk().expect("a digest has 32 bytes");
    let position = position.map_or(0, u128::from_be_bytes);
    format!("{position:032x}{:016x}", u64::from_be_bytes(*tail))
}

/// The input of the leaf of the audit record `data` at `key`: `["rsauthnz.receipt.entry.1", commit, data]`.
fn entry(key: &Key, data: &[u8]) -> Box<[u8]> {
    cbor::form([Value::Text(ENTRY), Value::Text(&commit(key)), Value::Bytes(data)])
}

/// The protected header of a message of the type `kind` with the claims `claims`, which `key` signs.
fn header<'a>(key: &'a TrustedKey, claims: Vec<(Value<'a>, Value<'a>)>, kind: &'a str) -> Vec<(Value<'a>, Value<'a>)> {
    let alg = cose::alg(key.algorithm()).expect("an issuer key has a COSE algorithm");
    vec![
        (Value::Unsigned(1), alg),
        (Value::Unsigned(4), Value::Bytes(key.kid())),
        (Value::Unsigned(15), Value::Map(claims)),
        (Value::Unsigned(16), Value::Text(kind)),
    ]
}

/// A state of the log that the site signed. Keep the last one, to check that the next one extends it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The name of the log: the commit of its first record, or of the first record after the site lost records.
    pub log: String,
    /// The number of records in the log.
    pub size: u64,
    /// The root of the tree of these records.
    pub root: [u8; 32],
    /// The time of the signature from the clock of the site, as the time since the Unix epoch in whole seconds.
    pub time: Duration,
}

impl Checkpoint {
    /// The protected header of the checkpoint of the site at `origin` with the key `key`.
    pub(crate) fn header(&self, origin: &str, key: &TrustedKey) -> Box<[u8]> {
        let claims = vec![
            (Value::Unsigned(1), Value::Text(origin)),
            (Value::Unsigned(2), Value::Text(&self.log)),
            (Value::Unsigned(6), Value::Unsigned(self.time.as_secs())),
            (Value::Negative(SIZE), Value::Unsigned(self.size)),
        ];
        let mut header = header(key, claims, TYPE);
        header.push((Value::Unsigned(STRUCTURE), Value::Unsigned(1)));
        cbor::encoded(&Value::Map(header))
    }

    /// The checkpoint with the protected header `header` and the root `root`, with its origin and its `kid`, or `None`
    /// for another header.
    fn read<'a>(header: &[(Value<'a>, Value<'a>)], root: &[u8]) -> Option<(Self, &'a str, &'a [u8])> {
        let [
            (Value::Unsigned(1), _),
            (Value::Unsigned(4), Value::Bytes(kid)),
            (Value::Unsigned(15), Value::Map(claims)),
            (Value::Unsigned(16), Value::Text(TYPE)),
            (Value::Unsigned(STRUCTURE), Value::Unsigned(1)),
        ] = header
        else {
            return None;
        };
        let [
            (Value::Unsigned(1), Value::Text(origin)),
            (Value::Unsigned(2), Value::Text(log)),
            (Value::Unsigned(6), Value::Unsigned(time)),
            (Value::Negative(SIZE), Value::Unsigned(size)),
        ] = claims.as_slice()
        else {
            return None;
        };
        let checkpoint = Self {
            log: (*log).into(),
            size: *size,
            root: root.try_into().ok()?,
            time: Duration::from_secs(*time),
        };
        Some((checkpoint, origin, kid))
    }
}

/// A signed checkpoint of the site.
#[derive(Debug)]
pub(crate) struct Signed {
    pub(crate) checkpoint: Checkpoint,
    /// The protected header ([`Checkpoint::header`]).
    pub(crate) header: Box<[u8]>,
    pub(crate) signature: Box<[u8]>,
}

impl Signed {
    /// The receipt of the leaf with the input `entry`: the array of `entry` and the checkpoint with `proofs`, the inclusion
    /// proof first. The root is not in it, so each verifier computes the root.
    fn receipt(&self, entry: &[u8], proofs: &[TreeProof]) -> Vec<u8> {
        cbor::form([Value::Bytes(entry), self.sign1(Value::Null, proofs)]).into_vec()
    }

    /// The checkpoint with its root and with `proofs`: one consistency proof, or none.
    fn extending(&self, proofs: &[TreeProof]) -> Vec<u8> {
        cbor::encoded(&self.sign1(Value::Bytes(&self.checkpoint.root), proofs)).into_vec()
    }

    /// The `COSE_Sign1` with the payload `payload` and one proof of each kind of `proofs`.
    fn sign1<'a>(&'a self, payload: Value<'a>, proofs: &'a [TreeProof]) -> Value<'a> {
        let kinds = proofs.iter().map(|(kind, proof)| {
            let proofs = Value::Array(vec![Value::Bytes(proof)]);
            (Value::Negative(*kind), proofs)
        });
        let header = (Value::Unsigned(PROOFS), Value::Map(kinds.collect()));
        let items = vec![
            Value::Bytes(&self.header),
            Value::Map((!proofs.is_empty()).then_some(header).into_iter().collect()),
            payload,
            Value::Bytes(&self.signature),
        ];
        Value::Tag(SIGN1, Box::new(Value::Array(items)))
    }
}

/// A proof in its CBOR form with its kind: [`INCLUSION`] or [`CONSISTENCY`].
type TreeProof = (u64, Box<[u8]>);

/// The proof of the kind `kind` with the path `path` and its two numbers: the size of the tree and the index of the leaf,
/// or the sizes of the two trees.
fn tree_proof(kind: u64, [first, second]: [u64; 2], path: &[Hash]) -> TreeProof {
    let path = path.iter().map(|hash| Value::Bytes(hash)).collect();
    let form = cbor::form([Value::Unsigned(first), Value::Unsigned(second), Value::Array(path)]);
    (kind, form)
}

/// The two numbers and the path of a proof.
type Path = ([u64; 2], Vec<Hash>);

/// The one proof of the kind `kind` in the unprotected header `header`, or `None` for a header without it.
fn read_proof(header: &[(Value<'_>, Value<'_>)], kind: u64, limits: Limits) -> Result<Option<Path>, Error> {
    let [(Value::Unsigned(PROOFS), Value::Map(kinds))] = header else {
        return Ok(None);
    };
    let held = kinds.iter().find(|(held, _)| *held == Value::Negative(kind));
    let Some((_, Value::Array(proofs))) = held else {
        return Ok(None);
    };
    let [Value::Bytes(proof)] = proofs.as_slice() else {
        return Ok(None);
    };
    let form = cbor::decode(proof, limits).map_err(cose::Error::from)?;
    let read = || {
        let Value::Array(items) = &form else { return None };
        let [Value::Unsigned(first), Value::Unsigned(second), Value::Array(path)] = items.as_slice() else {
            return None;
        };
        let path = path.iter().map(|hash| match hash {
            Value::Bytes(hash) => Hash::try_from(*hash).ok(),
            _ => None,
        });
        Some(([*first, *second], path.collect::<Option<_>>()?))
    };
    read().map(Some).ok_or(Error::Cose(cose::Error::Malformed))
}

/// A verified receipt: the record is in the log of the checkpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct Receipt<'a> {
    /// The name of the commit ([`commit`]).
    pub commit: &'a str,
    /// The audit record ([`store::audit_record`](crate::store::audit_record)).
    pub record: &'a [u8],
    /// The place of the record in the log: 0 for the first one.
    pub index: u64,
    /// The checkpoint that covers the record.
    pub checkpoint: Checkpoint,
}

// An audit record names persons, so the output shows only its length.
impl fmt::Debug for Receipt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receipt")
            .field("commit", &self.commit)
            .field("record_len", &self.record.len())
            .field("index", &self.index)
            .field("checkpoint", &self.checkpoint)
            .finish()
    }
}

/// The verifier of the receipts, the checkpoints, and the proofs of one site. It needs no store.
#[derive(Clone, Debug)]
pub struct Verifier {
    origin: String,
    keys: Vec<TrustedKey>,
    limits: Limits,
}

impl Verifier {
    /// The verifier of the site at `origin`, such as `https://app.example`, that trusts the keys `keys`: a
    /// `COSE_KeySet` ([`Auth::receipt_keys`](crate::auth::Auth::receipt_keys)). Get the keys over a channel that you
    /// trust. The site rotates its key, so keep each receipt with the keys that verified it. A key of another algorithm
    /// than the default composite has no effect. [`Limits::bytes`] bounds a receipt with its audit record.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One check of a point and one SHA-256 digest for each key.
    ///
    /// # Errors
    ///
    /// [`Error::Cose`] with [`cose::Error::Limit`] for more than [`Limits::keys`] keys, with [`cose::Error::KeyId`] for
    /// no key of the default composite, and with the refusal of the CBOR decoder or of a key.
    pub fn new(origin: &str, keys: &[u8], limits: Limits) -> Result<Self, Error> {
        let limits = Limits {
            string_bytes: limits.bytes,
            ..limits
        };
        let Value::Array(set) = cbor::decode(keys, limits).map_err(cose::Error::from)? else {
            return Err(cose::Error::Malformed.into());
        };
        (set.len() <= limits.keys).ok_or(cose::Error::Limit(crate::limits::Limit::Keys))?;
        let mut keys = Vec::with_capacity(set.len());
        // A key set can hold keys that a reader does not know (RFC 9052, section 7).
        for key in set.iter().filter_map(|key| CoseKey::from_value(key).ok()) {
            if key.alg == Some(Algorithm::default()) {
                keys.push(TrustedKey::new(Algorithm::default(), &key)?);
            }
        }
        (!keys.is_empty()).ok_or(cose::Error::KeyId)?;
        Ok(Self {
            origin: origin.into(),
            keys,
            limits,
        })
    }

    /// The receipt `bytes` of one audit record ([`Auth::receipt`](crate::auth::Auth::receipt)). With `earlier`, the last
    /// checkpoint that you accepted, the record is in the log that you follow: ask for the receipt with
    /// [`Checkpoint::size`] of `earlier`, and keep [`Receipt::checkpoint`] as the next last one. With `None`, the record
    /// can be in another log of the site.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// [`Error::Cose`] with [`cose::Error::Signature`] for a changed record, proof, or checkpoint. [`Error::Proof`] for a
    /// proof of another tree. The other errors of [`Verifier::checkpoint`].
    pub fn receipt<'a>(&self, bytes: &'a [u8], earlier: Option<&Checkpoint>) -> Result<Receipt<'a>, Error> {
        let malformed = || Error::Cose(cose::Error::Malformed);
        let Value::Array(items) = cbor::decode(bytes, self.limits).map_err(cose::Error::from)? else {
            return Err(malformed());
        };
        let Ok([Value::Bytes(entry), Value::Tag(SIGN1, sign1)]) = <[Value<'_>; 2]>::try_from(items) else {
            return Err(malformed());
        };
        let Value::Array(mut sign1) = *sign1 else {
            return Err(malformed());
        };
        let [_, Value::Map(header), payload @ Value::Null, _] = sign1.as_mut_slice() else {
            return Err(malformed());
        };
        let ([size, index], path) = read_proof(header, INCLUSION, self.limits)?.ok_or(Error::Proof)?;
        let root = tree::included(&tree::leaf(entry), index, size, &path).ok_or(Error::Proof)?;
        *payload = Value::Bytes(&root);
        let checkpoint = self.follow(&Sign1::from_value(Value::Array(sign1), self.limits)?, earlier)?;
        (checkpoint.size == size).ok_or(Error::Proof)?;
        let Value::Array(items) = cbor::decode(entry, self.limits).map_err(cose::Error::from)? else {
            return Err(malformed());
        };
        let [Value::Text(ENTRY), Value::Text(commit), Value::Bytes(record)] = *items.as_slice() else {
            return Err(malformed());
        };
        Ok(Receipt {
            commit,
            record,
            index,
            checkpoint,
        })
    }

    /// The checkpoint `bytes` ([`Auth::checkpoint`](crate::auth::Auth::checkpoint)). With `earlier`, a checkpoint that
    /// this verifier gave before, the log must be the same one and extend it: ask for the checkpoint with
    /// [`Checkpoint::size`] of `earlier`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// [`Error::Log`] for a log with another name than `earlier`: the site lost records. Check the bytes again with no
    /// `earlier` to follow the log from there. [`Error::Proof`] for a log that does not show that it extends `earlier`,
    /// because it changed a record or because the retention of the hashes ended. [`Error::Cose`] for each refusal of the
    /// form, of the origin, of the key, and of the signature.
    pub fn checkpoint(&self, bytes: &[u8], earlier: Option<&Checkpoint>) -> Result<Checkpoint, Error> {
        self.follow(&Sign1::decode(bytes, self.limits)?, earlier)
    }

    /// Checks that the site signed `sign1`, whose protected header names `origin` and the key `kid`.
    fn signed(&self, sign1: &Sign1<'_>, origin: &str, kid: &[u8]) -> Result<(), Error> {
        (origin == self.origin).ok_or(cose::Error::Issuer)?;
        let key = self.keys.iter().find(|key| key.kid() == kid);
        sign1.verify(key.ok_or(cose::Error::KeyId)?, &mut SignatureBudget::new(&self.limits))?;
        Ok(())
    }

    /// The checkpoint that `sign1` signs with a key of the verifier, and that extends `earlier`.
    fn follow(&self, sign1: &Sign1<'_>, earlier: Option<&Checkpoint>) -> Result<Checkpoint, Error> {
        let read = Checkpoint::read(sign1.protected().entries(), sign1.payload());
        let (checkpoint, origin, kid) = read.ok_or(cose::Error::Malformed)?;
        self.signed(sign1, origin, kid)?;
        let Some(earlier) = earlier else {
            return Ok(checkpoint);
        };
        (checkpoint.log == earlier.log).ok_or(Error::Log)?;
        let sizes = [earlier.size, checkpoint.size];
        let proof = read_proof(sign1.unprotected().entries(), CONSISTENCY, self.limits)?;
        // Two checkpoints of one size need no proof.
        let (shown, path) = proof.unwrap_or_else(|| (sizes, Vec::new()));
        let (first, later) = ((earlier.size, &earlier.root), (checkpoint.size, &checkpoint.root));
        (shown == sizes && tree::extends(first, later, &path)).ok_or(Error::Proof)?;
        Ok(checkpoint)
    }
}

/// The cause of a refusal of a receipt, a checkpoint, or a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The site makes no receipts ([`Builder::receipts`](crate::auth::Builder::receipts)).
    Off,
    /// The audit log has no record of the commit, or the activity of the account has no such change: another name or key, or
    /// a record whose retention ended.
    Unknown,
    /// No checkpoint covers the record yet. The next one does.
    Early,
    /// A record of the log in the store has another form, or the store changed an audit record after its append.
    Record,
    /// The bytes are no receipt, checkpoint, or proof of the site, or the signature does not verify.
    Cose(cose::Error),
    /// The log does not show that it has the record, or that it extends the earlier checkpoint. Or the passkey of a
    /// [`Proof`] signed no approval of its operation.
    Proof,
    /// The log has another name than the log of the earlier checkpoint: the site lost records.
    Log,
}

crate::store::converts!(Error: Cose(cose::Error));

impl Recover for Error {
    fn recovery(&self) -> Recovery {
        match self {
            Self::Early => Recovery::Wait,
            _ => Recovery::Refuse,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Off => "the site makes no receipts",
            Self::Unknown => "the site has no such record",
            Self::Early => "no checkpoint covers the record yet",
            Self::Record => "a record of the log has no valid form",
            Self::Cose(error) => return write!(f, "the receipt, the checkpoint, or the proof is not valid: {error}"),
            Self::Proof => "the proof does not hold",
            Self::Log => "the log has another name, so the site lost records",
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests;
