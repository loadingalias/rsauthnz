//! Build attestations: the proof of which workflow of which repository built a file.
//!
//! A GitHub Actions workflow with `actions/attest` signs a statement that names the SHA-256 digest of each file that it
//! built. The [Sigstore bundle] has the statement, the certificate of the workflow, and the entry of a public log.
//! [`TrustedRoot::verify`] checks the bundle for one file, with no request:
//!
//! 1. The statement is build provenance ([SLSA] v1), and it names the digest of the file.
//! 2. The key of the certificate signed the statement.
//! 3. A log of the trusted root (Rekor v1) has an entry, and it signed the time of the entry.
//! 4. At this time an authority of the trusted root (Fulcio) issued the certificate, and a Certificate Transparency log
//!    of the trusted root saw it.
//! 5. The entry is the one of this statement, this signature, and this certificate.
//! 6. The policy of the host accepts the [claims](Fulcio) of the certificate. Each repository can attest each file, so
//!    a check of the signatures alone proves nothing about the origin.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::sigstore::TrustedRoot;
//!
//! # let root = include_bytes!("../tests/sigstore/trusted_root.json");
//! # let bundle = include_bytes!("../tests/sigstore/ripgrep-16.0.0-aarch64-apple-darwin.json");
//! # let mut digest = [0; 32];
//! # rscodec::hex::decode(b"5a145656d5067144001bfce6648767fd3254599aa736f1ffdb7fb907760b8ca1", &mut digest).unwrap();
//! let time = TrustedRoot::parse(root)?.verify(bundle, &digest, |claims| {
//!     claims.issuer == Some("https://token.actions.githubusercontent.com")
//!         && claims.source_repository_uri == Some("https://github.com/BurntSushi/ripgrep")
//!         && claims.source_repository_ref == Some("refs/tags/16.0.0")
//!         && claims.build_signer_uri
//!             == Some("https://github.com/BurntSushi/ripgrep/.github/workflows/release.yml@refs/tags/16.0.0")
//! })?;
//! assert_eq!(time, Duration::from_secs(1_795_388_209));
//! # Ok::<(), rsauthnz::sigstore::Error>(())
//! ```
//!
//! [Sigstore bundle]: https://docs.sigstore.dev/about/bundle/
//! [SLSA]: https://slsa.dev/spec/v1.2/build-provenance

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use core::{fmt, slice};

use rscodec::base64::Profile::Standard;
use rscodec::hex;
use rscodec::json::{self, Kind, Profile::IJson, Slot, Str, Value};

use crate::agent::text;
use crate::crypto::{self, Algorithm};
use crate::limits::{Limits, SignatureBudget};
use crate::receipt::tree;
use crate::x509::{self, Certificate, Fulcio, PublicKey, Purpose};

const LIMITS: json::Limits = json::Limits {
    input_bytes_max: 1024 * 1024,
    depth_max: 16,
    string_bytes_max: 1024 * 1024,
    members_max: 64,
    elements_max: 4096,
    number_digits_max: 20,
};

/// One slot for each open container and for each member of each open object.
const SLOTS: usize = LIMITS.depth_max as usize * (LIMITS.members_max as usize + 1);

/// The most bytes of a trusted root, and of a bundle.
pub const BYTES_MAX: usize = LIMITS.input_bytes_max as usize;

/// Three signatures of the bundle, a path of [`x509::PATH_ISSUERS_MAX`] issuers, and [`x509::TIMESTAMPS_MAX`] timestamps.
const SIGNATURE_CHECKS_MAX: usize = 3 + 1 + x509::PATH_ISSUERS_MAX + x509::TIMESTAMPS_MAX;

const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const IN_TOTO: &str = "application/vnd.in-toto+json";
const STATEMENT: &str = "https://in-toto.io/Statement/v1";
const PROVENANCE: &str = "https://slsa.dev/provenance/v1";

/// The authorities and the logs that a host trusts for build attestations: the [`trusted_root.json`] of Sigstore. Get it
/// over a channel that you trust. It changes when Sigstore rotates a key.
///
/// [`trusted_root.json`]: https://github.com/sigstore/root-signing/blob/main/targets/trusted_root.json
#[derive(Clone, Debug)]
pub struct TrustedRoot {
    authorities: Vec<Authority>,
    logs: Vec<Log>,
    certificate_logs: Vec<Log>,
}

#[derive(Clone, Debug)]
struct Authority {
    /// The DER certificates: the issuer of the leaf first, and the anchor last.
    chain: Vec<Vec<u8>>,
    window: Window,
}

#[derive(Clone, Debug)]
struct Log {
    /// The SHA-256 digest of the DER `SubjectPublicKeyInfo` of the key.
    id: [u8; 32],
    key: PublicKey,
    window: Window,
}

/// The time in which a host trusts a key. Each time is the text `YYYY-MM-DDTHH:MM:SS` in UTC, and the order of these
/// texts is the order of their times (RFC 3339, section 5.1).
#[derive(Clone, Debug)]
struct Window {
    start: String,
    end: Option<String>,
}

impl TrustedRoot {
    /// Reads the trusted root `json`. A log with a key of another algorithm than ES256, such as a log of Rekor v2, has no
    /// effect.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Each key of a log checks its point.
    ///
    /// # Errors
    ///
    /// [`Error::Bytes`], [`Error::Malformed`], and [`Error::Unsupported`] for another document.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        let root = Json::parse(json)?;
        root.text("mediaType")?
            .starts_with("application/vnd.dev.sigstore.trustedroot")
            .ok_or(Error::Unsupported)?;
        let logs = |name| {
            let mut logs = Vec::new();
            for log in root.items(name) {
                let key = log.bytes("publicKey.rawBytes")?;
                let (id, window) = (crypto::sha256(&key), Window::read(log.at("publicKey.validFor"))?);
                if let Ok(key) = PublicKey::from_spki(Algorithm::Es256, &key) {
                    logs.push(Log { id, key, window });
                }
            }
            Ok::<_, Error>(logs)
        };
        let mut authorities = Vec::new();
        for authority in root.items("certificateAuthorities") {
            let chain = authority.items("certChain.certificates").iter();
            authorities.push(Authority {
                chain: chain
                    .map(|certificate| certificate.bytes("rawBytes"))
                    .collect::<Result<_, _>>()?,
                window: Window::read(authority.at("validFor"))?,
            });
        }
        Ok(Self {
            authorities,
            logs: logs("tlogs")?,
            certificate_logs: logs("ctlogs")?,
        })
    }

    /// Checks that a build that `policy` accepts made the file with the SHA-256 digest `digest`. Gives the time of its log
    /// entry, since the Unix epoch. `bundle` is the Sigstore bundle of the build: the file at the output `bundle-path` of
    /// `actions/attest`, or one line of `gh attestation download`. `policy` gets the claims only after each other check
    /// passes.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify): at most 16 signature checks. The bundle of a GitHub Actions
    /// build needs 6.
    ///
    /// # Errors
    ///
    /// The first check that fails gives its [`Error`].
    pub fn verify(
        &self,
        bundle: &[u8],
        digest: &[u8; 32],
        policy: impl FnOnce(&Fulcio<'_>) -> bool,
    ) -> Result<Duration, Error> {
        let bundle = Json::parse(bundle)?;
        let entries = bundle.items("verificationMaterial.tlogEntries");
        let ([entry], [signed]) = (entries, bundle.items("dsseEnvelope.signatures")) else {
            return Err(Error::Unsupported);
        };
        let payload = bundle.bytes("dsseEnvelope.payload")?;
        let statement = Json::parse(&payload)?;
        let body = entry.bytes("canonicalizedBody")?;
        let logged = Json::parse(&body)?;
        (bundle.is("mediaType", BUNDLE)
            && bundle.is("dsseEnvelope.payloadType", IN_TOTO)
            && statement.is("_type", STATEMENT)
            && statement.is("predicateType", PROVENANCE)
            && logged.is("kind", "dsse")
            && logged.is("apiVersion", "0.0.1"))
        .ok_or(Error::Unsupported)?;
        let file = digits(digest);
        let mut subjects = statement.items("subject").iter();
        subjects
            .any(|subject| subject.is("digest.sha256", &file))
            .ok_or(Error::Digest)?;

        // The key of the certificate signed the pre-authentication encoding of DSSE.
        let mut budget = SignatureBudget::new(&Limits {
            signature_checks: SIGNATURE_CHECKS_MAX,
            ..Limits::default()
        });
        let certificate = bundle.text("verificationMaterial.certificate.rawBytes")?;
        let der = base64(&certificate)?;
        let leaf = Certificate::parse(&der)?;
        let head = format!("DSSEv1 {} {IN_TOTO} {} ", IN_TOTO.len(), payload.len());
        let message = [head.as_bytes(), &payload].concat();
        verify(
            leaf.key(),
            &message,
            &signed.bytes("sig")?,
            Error::Signature,
            &mut budget,
        )?;

        // A log signed the entry and its time, and the certificate is valid at this time.
        let (id, time) = (entry.bytes("logId.keyId")?, entry.number("integratedTime")?);
        let mut logs = self.logs.iter();
        let log = logs.find(|log| log.id == *id && log.window.holds(time));
        log.ok_or(Error::Untrusted)?.check(entry, &body, time, &mut budget)?;
        let mut issued = Err(Error::Untrusted);
        for authority in self.authorities.iter().filter(|authority| authority.window.holds(time)) {
            issued = issued.or_else(|_| self.issued(&leaf, authority, time, &mut budget));
        }
        issued?;

        // The entry of another file proves nothing about this one. The entry has the certificate as base64 of its PEM.
        let [signer] = logged.items("spec.signatures") else {
            return Err(Error::Entry);
        };
        let pem = signer.bytes("verifier")?;
        let lines = pem.split(|&byte| byte == b'\n').filter(|line| !line.starts_with(b"-"));
        (logged.is("spec.payloadHash.value", &digits(&crypto::sha256(&payload)))
            && signer.is("signature", &signed.text("sig")?)
            && lines.flatten().eq(certificate.as_bytes()))
        .ok_or(Error::Entry)?;

        policy(leaf.fulcio().ok_or(Error::Unsupported)?).ok_or(Error::Policy)?;
        Ok(Duration::from_secs(time))
    }

    /// Checks that `authority` issued `leaf` at `time`, and that a trusted Certificate Transparency log saw it.
    fn issued(
        &self,
        leaf: &Certificate<'_>,
        authority: &Authority,
        time: u64,
        budget: &mut SignatureBudget,
    ) -> Result<(), Error> {
        let chain = authority.chain.iter().map(|der| Certificate::parse(der));
        let chain = chain.collect::<Result<Vec<_>, _>>()?;
        let (anchor, issuers) = chain.split_last().ok_or(Error::Untrusted)?;
        leaf.verify_path(issuers, anchor, Duration::from_secs(time), Purpose::CodeSigning, budget)?;
        for log in &self.certificate_logs {
            let seen = leaf.timestamps(&chain[0], slice::from_ref(&log.key), budget)?;
            if seen.iter().any(|seen| log.window.holds(seen.time.as_secs())) {
                return Ok(());
            }
        }
        Err(Error::Untrusted)
    }
}

impl Log {
    /// Checks that the log has the entry `entry` with the body `body`, and that it signed the time `time` of the entry.
    fn check(&self, entry: &Json<'_>, body: &[u8], time: u64, budget: &mut SignatureBudget) -> Result<(), Error> {
        // A checkpoint is a signed note: the name of the log, the size and the root of its tree, an empty line, and the
        // signatures. The first four bytes of a signature name its key.
        let checkpoint = entry.text("inclusionProof.checkpoint.envelope")?;
        let (note, signatures) = checkpoint.rsplit_once("\n\n").ok_or(Error::Malformed)?;
        let [_, size, root, ..] = *note.split('\n').collect::<Vec<_>>() else {
            return Err(Error::Malformed);
        };
        let size = size.parse().map_err(|_| Error::Malformed)?;
        let index = entry.number("inclusionProof.logIndex")?;
        let hashes = entry.items("inclusionProof.hashes").iter();
        let path: Vec<tree::Hash> = hashes
            .map(|hash| hash.bytes("")?.try_into().map_err(|_| Error::Malformed))
            .collect::<Result<_, _>>()?;
        let proved = tree::included(&tree::leaf(body), index, size, &path).map(Vec::from);
        (proved == Some(base64(root)?)).ok_or(Error::Entry)?;
        let mut signatures = signatures
            .lines()
            .filter_map(|line| base64(line.rsplit_once(' ')?.1).ok());
        let signature = signatures.find(|signature| signature.starts_with(&self.id[..4]));
        let signature = signature.ok_or(Error::Entry)?;
        let note = format!("{note}\n");
        verify(&self.key, note.as_bytes(), &signature[4..], Error::Entry, budget)?;

        let promise = format!(
            r#"{{"body":"{}","integratedTime":{time},"logID":"{}","logIndex":{}}}"#,
            entry.text("canonicalizedBody")?,
            digits(&self.id),
            entry.number("logIndex")?
        );
        let signature = entry.bytes("inclusionPromise.signedEntryTimestamp")?;
        verify(&self.key, promise.as_bytes(), &signature, Error::Time, budget)
    }
}

impl Window {
    /// The window of the JSON `value`, whose times are RFC 3339 texts in UTC.
    fn read(value: Option<&Json<'_>>) -> Result<Self, Error> {
        let value = value.ok_or(Error::Malformed)?;
        let time = |name| {
            let text = value.text(name)?;
            let seconds = text.strip_suffix('Z').and_then(|text| text.get(..19));
            seconds.map(String::from).ok_or(Error::Malformed)
        };
        Ok(Self {
            start: time("start")?,
            end: value.at("end").map(|_| time("end")).transpose()?,
        })
    }

    /// Whether the window has the time `seconds` since the Unix epoch.
    fn holds(&self, seconds: u64) -> bool {
        let (year, month, day) = x509::civil(seconds / 86_400);
        let (hour, minute, second) = (seconds % 86_400 / 3_600, seconds % 3_600 / 60, seconds % 60);
        let time = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
        self.start <= time && self.end.as_ref().is_none_or(|end| time <= *end)
    }
}

/// Verifies `signature` over `message` with `key`, or gives `refused` for a signature that does not verify.
fn verify(
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
    refused: Error,
    budget: &mut SignatureBudget,
) -> Result<(), Error> {
    x509::verify(key, message, signature, budget).map_err(|error| match error {
        x509::Error::Signature => refused,
        error => error.into(),
    })
}

/// The bytes of the base64 text `text`.
fn base64(text: &str) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; Standard.decoded_len(text.as_bytes()).map_err(|_| Error::Malformed)?];
    Standard
        .decode(text.as_bytes(), &mut bytes)
        .map_err(|_| Error::Malformed)?;
    Ok(bytes)
}

/// The hexadecimal digits of `digest`.
fn digits(digest: &[u8; 32]) -> String {
    let mut text = vec![0; 64];
    hex::encode(digest, &mut text).expect("64 digits hold the text of 32 bytes");
    String::from_utf8(text).expect("hexadecimal digits are ASCII")
}

/// A value of a JSON document. No check reads a number, a Boolean, or a null: Protocol Buffers write a 64-bit number as a
/// string.
enum Json<'a> {
    Object(Vec<(Str<'a>, Self)>),
    Array(Vec<Self>),
    Text(Str<'a>),
    Other,
}

impl<'a> Json<'a> {
    fn parse(document: &'a [u8]) -> Result<Self, Error> {
        (document.len() <= BYTES_MAX).ok_or(Error::Bytes)?;
        let mut scratch = vec![Slot::EMPTY; SLOTS];
        json::read(document, &LIMITS, IJson, &mut scratch, |reader| {
            Self::read(reader.value())
        })
        .map_err(|_| Error::Malformed)
    }

    /// Reads `value`. The reader bounds the depth of the document, and thus of this recursion.
    fn read(mut value: Value<'_, 'a, '_>) -> Result<Self, json::Error> {
        Ok(match value.kind()? {
            Kind::Object => {
                let (mut members, mut object) = (value.members()?, Vec::new());
                while let Some((name, value)) = members.next()? {
                    object.push((name, Self::read(value)?));
                }
                Self::Object(object)
            }
            Kind::Array => {
                let (mut elements, mut array) = (value.elements()?, Vec::new());
                while let Some(value) = elements.next()? {
                    array.push(Self::read(value)?);
                }
                Self::Array(array)
            }
            Kind::String => Self::Text(value.str()?),
            _ => {
                value.skip()?;
                Self::Other
            }
        })
    }

    /// The value at `path`: the names of the members from this value to it, with a dot after each name but the last one.
    fn at(&self, path: &str) -> Option<&Self> {
        path.split_terminator('.').try_fold(self, |value, name| match value {
            Self::Object(members) => members.iter().find(|(known, _)| *known == name).map(|(_, value)| value),
            _ => None,
        })
    }

    /// Whether the value at `path` is the string `text`.
    fn is(&self, path: &str, text: &str) -> bool {
        matches!(self.at(path), Some(Self::Text(found)) if *found == text)
    }

    /// The items of the array at `path`, or no item.
    fn items(&self, path: &str) -> &[Self] {
        match self.at(path) {
            Some(Self::Array(items)) => items,
            _ => &[],
        }
    }

    /// The string at `path`.
    fn text(&self, path: &str) -> Result<String, Error> {
        match self.at(path) {
            Some(Self::Text(found)) => text(*found).map_err(|_| Error::Malformed),
            _ => Err(Error::Malformed),
        }
    }

    /// The bytes of the base64 string at `path`.
    fn bytes(&self, path: &str) -> Result<Vec<u8>, Error> {
        base64(&self.text(path)?)
    }

    /// The number of the decimal string at `path`.
    fn number(&self, path: &str) -> Result<u64, Error> {
        self.text(path)?.parse().map_err(|_| Error::Malformed)
    }
}

/// The cause of a refused trusted root or attestation. For each refusal of an attestation, do not use the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The document has more than [`BYTES_MAX`] bytes.
    Bytes,
    /// The document is not JSON of its form, or a field is not base64, a number, or a time.
    Malformed,
    /// The document has another form. The check takes the build provenance of GitHub Actions for a public repository: a
    /// bundle v0.3 with one entry of Rekor v1. It takes no SBOM, no attestation of an immutable release, and no entry of
    /// Rekor v2.
    Unsupported,
    /// The statement does not name the digest of the file.
    Digest,
    /// The key of the certificate did not sign the statement.
    Signature,
    /// The log does not prove that it has the entry, or the entry is not the one of this attestation.
    Entry,
    /// The log did not sign the time of the entry.
    Time,
    /// The trusted root has no log or no authority for the time of the entry, or none of its Certificate Transparency
    /// logs saw the certificate. Renew the trusted root if Sigstore rotated a key.
    Untrusted,
    /// The certificate is not valid, or no trusted authority issued it for this time.
    Certificate(x509::Error),
    /// The policy refuses the claims: another repository or workflow built the file.
    Policy,
}

crate::store::converts!(Error: Certificate(x509::Error));

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bytes => "the document is too long",
            Self::Malformed => "the document is not in its form",
            Self::Unsupported => "the document has another form",
            Self::Digest => "the attestation does not name the file",
            Self::Signature => "the workflow did not sign the attestation",
            Self::Entry => "the log does not have the attestation",
            Self::Time => "the log did not sign the time of the attestation",
            Self::Untrusted => "the trusted root has no key for the attestation",
            Self::Certificate(error) => return write!(f, "the certificate of the workflow is refused: {error}"),
            Self::Policy => "the policy refuses the build",
        })
    }
}

impl core::error::Error for Error {}
