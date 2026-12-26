//! SCRAM-SHA-256 (RFC 5802, RFC 7677) with the channel binding `tls-server-end-point` (RFC 5929), as PostgreSQL runs
//! it: the client proves that it knows the password, and the server proves that it knows the verifier of it.

use core::fmt;

use rscodec::base64::Profile::Standard;
use rscrypto::{ChaCha20Rng, HmacSha256, HmacSha256Tag, Pbkdf2Sha256, Pbkdf2VerifyPolicy};
use rscrypto::{SecretBytes, SecretString, Sha256, Sha384, Sha512};

use crate::{ChannelBinding, Error, Limits, error::Bound};

/// The most bytes of a password.
pub const PASSWORD_BYTES_MAX: usize = 1024;

/// The fewest iterations that the client accepts from a server (RFC 7677, section 4). Fewer would make the proof
/// cheap to guess from for a false server.
const ITERATIONS_MIN: u32 = 4096;

/// The fewest bytes of salt that the client accepts: the salt of PostgreSQL.
const SALT_BYTES_MIN: usize = 16;

/// The most bytes of decoded salt.
const SALT_BYTES_MAX: usize = 256;

/// The random bytes of the nonce of the client, as libpq sends.
const NONCE_BYTES: usize = 18;

/// The base64 text of the nonce.
const NONCE_TEXT: usize = 24;

const PLUS: &[u8] = b"SCRAM-SHA-256-PLUS";
const PLAIN: &[u8] = b"SCRAM-SHA-256";

/// The password of a role. It clears its bytes when it drops, and its `Debug` shows none.
pub struct Password(SecretString);

impl Password {
    /// Takes `text` as the password. Its bytes clear when the password drops.
    ///
    /// # Errors
    ///
    /// [`Error::Password`] when `text` is empty, longer than [`PASSWORD_BYTES_MAX`], or holds a byte that is not ASCII
    /// or is NUL. PostgreSQL uses an ASCII password as it is, so no SASLprep applies to it.
    pub fn new(text: String) -> Result<Self, Error> {
        let text = SecretString::from_string(text);
        let bytes = text.as_bytes();
        let valid =
            !bytes.is_empty() && bytes.len() <= PASSWORD_BYTES_MAX && bytes.iter().all(|&b| b != 0 && b.is_ascii());
        valid.then_some(Self(text)).ok_or(Error::Password)
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(..)")
    }
}

/// The hash of the certificate of the server for `tls-server-end-point`: the hash of its signature algorithm, and
/// SHA-256 for MD5 and SHA-1 (RFC 5929, section 4.1). `None` for an algorithm with no such hash, such as Ed25519,
/// ML-DSA, and RSASSA-PSS, and for a certificate that is not DER.
fn endpoint_hash(certificate: &[u8]) -> Option<Vec<u8>> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm AlgorithmIdentifier, signatureValue }
    let (body, _) = der(certificate, 0x30)?;
    let (_, rest) = der(body, 0x30)?;
    let (algorithm, _) = der(rest, 0x30)?;
    let (oid, _) = der(algorithm, 0x06)?;
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04];
    let (family, last) = oid.split_last_chunk::<1>()?;
    let hash = match (family, last[0]) {
        // md5WithRSAEncryption, sha1WithRSAEncryption, sha256WithRSAEncryption.
        (RSA, 0x04 | 0x05 | 0x0b) => Sha256::digest(certificate).to_vec(),
        (RSA, 0x0c) => Sha384::digest(certificate).to_vec(),
        (RSA, 0x0d) => Sha512::digest(certificate).to_vec(),
        // ecdsa-with-SHA1 is 1.2.840.10045.4.1, and ecdsa-with-SHA256, -SHA384, and -SHA512 are 1.2.840.10045.4.3.2
        // to .4.
        (ECDSA, 0x01) => Sha256::digest(certificate).to_vec(),
        _ => match oid.strip_prefix(ECDSA)? {
            [0x03, 0x02] => Sha256::digest(certificate).to_vec(),
            [0x03, 0x03] => Sha384::digest(certificate).to_vec(),
            [0x03, 0x04] => Sha512::digest(certificate).to_vec(),
            _ => return None,
        },
    };
    Some(hash)
}

/// The content of the DER element at the start of `input` with the tag `tag`, and the bytes after it.
fn der(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let [found, first, rest @ ..] = input else { return None };
    if *found != tag {
        return None;
    }
    let (length, rest) = match *first {
        short @ 0..=0x7f => (usize::from(short), rest),
        long @ 0x81..=0x84 => {
            let (bytes, rest) = rest.split_at_checked(usize::from(long & 0x7f))?;
            (
                bytes.iter().fold(0_usize, |sum, &byte| (sum << 8) | usize::from(byte)),
                rest,
            )
        }
        _ => return None,
    };
    rest.split_at_checked(length)
}

/// The channel binding that the client sends in its gs2 header.
#[derive(Debug)]
enum Gs2 {
    /// `p=tls-server-end-point`, with the hash of the certificate.
    Plus(Vec<u8>),
    /// `y`: the client binds, and the server did not offer it.
    Unoffered,
    /// `n`: the client cannot bind to this certificate.
    None,
}

impl Gs2 {
    fn header(&self) -> &'static [u8] {
        match self {
            Self::Plus(_) => b"p=tls-server-end-point,,",
            Self::Unoffered => b"y,,",
            Self::None => b"n,,",
        }
    }
}

/// One SCRAM exchange of the client.
pub(crate) struct Scram {
    password: Password,
    binding: ChannelBinding,
    /// The hash of the certificate of the server, or `None` when its algorithm has none.
    certificate: Option<Vec<u8>>,
    nonce: [u8; NONCE_TEXT],
    iterations_max: u32,
    state: State,
}

enum State {
    /// The exchange waits for the mechanisms of the server.
    Start,
    /// The client sent its first message.
    First { gs2: Gs2 },
    /// The client sent its proof, and keeps what checks the signature of the server.
    Final { server_key: SecretBytes<32>, auth: Vec<u8> },
    /// The server proved that it knows the verifier.
    Proven,
    /// The exchange failed.
    Failed,
}

impl fmt::Debug for Scram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scram")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl Scram {
    /// An exchange for `password` on a connection whose server showed `certificate`.
    pub(crate) fn new(
        password: &Password,
        binding: ChannelBinding,
        certificate: Option<&[u8]>,
        random: &mut ChaCha20Rng,
        limits: &Limits,
    ) -> Result<Self, Error> {
        let mut seed = [0; NONCE_BYTES];
        random.fill_bytes(&mut seed);
        let mut nonce = [0; NONCE_TEXT];
        Standard.encode(&seed, &mut nonce).map_err(|_| Error::Protocol)?;
        Ok(Self {
            password: Password(SecretString::from_string(password.0.as_str().to_owned())),
            binding,
            certificate: certificate.and_then(endpoint_hash),
            nonce,
            iterations_max: limits.scram_iterations_max,
            state: State::Start,
        })
    }

    /// Whether the client sent its first message.
    pub(crate) fn begun(&self) -> bool {
        !matches!(self.state, State::Start)
    }

    /// Whether the server proved that it knows the verifier.
    pub(crate) fn proven(&self) -> bool {
        matches!(self.state, State::Proven)
    }

    /// The mechanism and the first message of the client, for the mechanisms that the server offers.
    pub(crate) fn first(&mut self, mechanisms: &[&[u8]]) -> Result<(&'static str, Vec<u8>), Error> {
        let State::Start = self.state else {
            return Err(self.fail(Error::ServerProof));
        };
        let plus = mechanisms.contains(&PLUS);
        let plain = mechanisms.contains(&PLAIN);
        let (mechanism, gs2) = match (plus, self.certificate.take(), self.binding) {
            (true, Some(hash), _) => ("SCRAM-SHA-256-PLUS", Gs2::Plus(hash)),
            (_, _, ChannelBinding::Required) if plus || plain => return Err(self.fail(Error::ChannelBinding)),
            (true, None, ChannelBinding::Offered) if plain => ("SCRAM-SHA-256", Gs2::None),
            (false, _, ChannelBinding::Offered) if plain => ("SCRAM-SHA-256", Gs2::Unoffered),
            _ => return Err(self.fail(Error::Method)),
        };
        let mut message = gs2.header().to_vec();
        message.extend_from_slice(b"n=,r=");
        message.extend_from_slice(&self.nonce);
        self.state = State::First { gs2 };
        Ok((mechanism, message))
    }

    /// The final message of the client, with its proof, for the first message of the server.
    pub(crate) fn proof(&mut self, server_first: &[u8]) -> Result<Vec<u8>, Error> {
        let State::First { gs2 } = core::mem::replace(&mut self.state, State::Failed) else {
            return Err(Error::ServerProof);
        };
        let (nonce, salt, iterations) = parse_first(server_first, &self.nonce)?;
        if iterations > self.iterations_max {
            return Err(Error::Bound(Bound::Iterations));
        }
        let policy = Pbkdf2VerifyPolicy::new(ITERATIONS_MIN, SALT_BYTES_MIN);
        let params = Pbkdf2Sha256::params_with_policy(&salt, iterations, &policy).map_err(|_| Error::ServerProof)?;

        // c=: the base64 of the gs2 header and, for PLUS, the hash of the certificate.
        let mut binding = gs2.header().to_vec();
        if let Gs2::Plus(hash) = &gs2 {
            binding.extend_from_slice(hash);
        }
        let mut without_proof = b"c=".to_vec();
        base64(&mut without_proof, &binding)?;
        without_proof.extend_from_slice(b",r=");
        without_proof.extend_from_slice(nonce);

        // AuthMessage = client-first-bare "," server-first "," client-final-without-proof.
        let mut auth = b"n=,r=".to_vec();
        auth.extend_from_slice(&self.nonce);
        auth.push(b',');
        auth.extend_from_slice(server_first);
        auth.push(b',');
        auth.extend_from_slice(&without_proof);

        let salted = SecretBytes::<32>::try_fill_with(|out| {
            Pbkdf2Sha256::derive_key_with_params(self.password.0.as_bytes(), params, out)
        })
        .map_err(|_| Error::ServerProof)?;
        let client_key = SecretBytes::new(*HmacSha256::mac(salted.as_bytes(), b"Client Key").as_bytes());
        let stored_key = SecretBytes::new(Sha256::digest(client_key.as_bytes()));
        let signature = SecretBytes::new(*HmacSha256::mac(stored_key.as_bytes(), &auth).as_bytes());
        let proof = SecretBytes::<32>::new(core::array::from_fn(|i| {
            client_key.as_bytes()[i] ^ signature.as_bytes()[i]
        }));
        let server_key = SecretBytes::new(*HmacSha256::mac(salted.as_bytes(), b"Server Key").as_bytes());

        let mut message = without_proof;
        message.extend_from_slice(b",p=");
        let mut text = [0; 44];
        rscodec::with_dit(|dit| Standard.encode_secret(dit, proof.as_bytes(), &mut text).map(drop))
            .map_err(|_| Error::Protocol)?
            .map_err(|_| Error::Protocol)?;
        message.extend_from_slice(&text);
        self.state = State::Final { server_key, auth };
        Ok(message)
    }

    /// Checks the final message of the server: its signature proves that it knows the verifier.
    pub(crate) fn verify(&mut self, server_final: &[u8]) -> Result<(), Error> {
        let State::Final { server_key, auth } = core::mem::replace(&mut self.state, State::Failed) else {
            return Err(Error::ServerProof);
        };
        let text = server_final.strip_prefix(b"v=").ok_or(Error::ServerProof)?;
        let mut signature = [0; 32];
        let decoded = Standard.decode(text, &mut signature).map_err(|_| Error::ServerProof)?;
        if decoded.len() != 32 {
            return Err(Error::ServerProof);
        }
        HmacSha256::verify_tag(server_key.as_bytes(), &auth, &HmacSha256Tag::from_bytes(signature))
            .map_err(|_| Error::ServerProof)?;
        self.state = State::Proven;
        Ok(())
    }

    fn fail(&mut self, error: Error) -> Error {
        self.state = State::Failed;
        error
    }
}

/// The full nonce, the salt, and the iterations of the first message of the server:
/// `r=<nonce>,s=<salt>,i=<iterations>`, with no extension. The nonce extends the nonce of the client.
fn parse_first<'a>(message: &'a [u8], client: &[u8]) -> Result<(&'a [u8], Vec<u8>, u32), Error> {
    let mut parts = message.split(|&byte| byte == b',');
    let mut part = |name: &[u8]| {
        parts
            .next()
            .and_then(|part| part.strip_prefix(name))
            .ok_or(Error::ServerProof)
    };
    let nonce = part(b"r=")?;
    let salt = part(b"s=")?;
    let iterations = part(b"i=")?;
    let printable = nonce.iter().all(|&byte| (0x21..=0x7e).contains(&byte));
    if !(nonce.len() > client.len() && nonce.starts_with(client) && printable) || parts.next().is_some() {
        return Err(Error::ServerProof);
    }
    let length = Standard.decoded_len(salt).map_err(|_| Error::ServerProof)?;
    if length > SALT_BYTES_MAX {
        return Err(Error::ServerProof);
    }
    let mut decoded = vec![0; length];
    let written = Standard
        .decode(salt, &mut decoded)
        .map_err(|_| Error::ServerProof)?
        .len();
    decoded.truncate(written);
    let iterations = core::str::from_utf8(iterations).ok().and_then(|text| text.parse().ok());
    Ok((nonce, decoded, iterations.ok_or(Error::ServerProof)?))
}

/// Appends the base64 of `bytes`.
fn base64(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let start = out.len();
    out.resize(start + Standard.encoded_len(bytes.len()).ok_or(Error::Protocol)?, 0);
    Standard.encode(bytes, &mut out[start..]).map_err(|_| Error::Protocol)?;
    Ok(())
}
