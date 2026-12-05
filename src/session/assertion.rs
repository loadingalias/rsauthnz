//! Short-lived evidence of a browser session. A backend checks an assertion with the keys of its own audience.
//! Each authority change still requires the opaque session identifier.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscrypto::{HkdfSha256, SecretBytes, SecretVec, SecretVecConstructionError};

use super::Identifier;
use crate::clear::cleared;
use crate::crypto;
use crate::evidence::Evidence;
use crate::id::{self, Audience, Id, Principal};
use crate::time::{Reading, TimeError};
use crate::transition::Key;

/// The default revocation window.
pub const LIFETIME_DEFAULT: Duration = Duration::from_secs(60);
/// The longest revocation window.
pub const LIFETIME_MAX: Duration = Duration::from_secs(300);
/// A key epoch starts each UTC day. Adjacent days overlap for one assertion lifetime.
const EPOCH_SECS: u64 = 86_400;
/// The time before a UTC midnight from which a key set also holds the key of the next day. A verifier in another
/// process thus gets that key before the authority signs with it, also with a clock ahead of the authority.
pub const NEXT_LEAD: Duration = Duration::from_secs(300);
/// The time after a UTC midnight from which a key set holds the key of the next day.
const NEXT_FROM: Duration = Duration::from_secs(EPOCH_SECS).saturating_sub(NEXT_LEAD);
/// Version, epoch, family record key, generation digest, evidence time, UV, end, and namespace length.
const HEAD: usize = 1 + 8 + 33 + 32 + 8 + 1 + 8 + 1;
const TAG: usize = 32;
const ACCOUNT_MAX: usize = id::MAX_NAMESPACE + id::MAX_VALUE;
const BYTES_MAX: usize = HEAD + ACCOUNT_MAX + TAG;
const TEXT_MAX: usize = BYTES_MAX.saturating_mul(4).div_ceil(3);
/// The version, the epoch, the lifetime in nanoseconds, and the adjacent key of the form of a key set.
const KEYS_HEAD: usize = 1 + 8 + 8 + 1;
/// The most bytes of the form of a key set ([`Keys::to_bytes`]): its head, the current key, and an adjacent key.
pub const KEYS_BYTES_MAX: usize = KEYS_HEAD + 2 * 32;

/// The challenge that the proof of a key request binds ([`crate::credential::ProofDraft::new`]). The proof also binds
/// the workload credential and the assertion audience. Its `iat` makes it fresh, in the window of a DPoP proof
/// ([`crate::jose::dpop::AGE_MAX`] and [`crate::jose::dpop::SKEW`]).
pub const KEYS_CHALLENGE: &[u8] = b"rsauthnz.session.keys.1";

fn epoch(time: Duration) -> u64 {
    time.as_secs() / EPOCH_SECS
}

#[derive(Clone, Debug)]
pub(crate) struct Issuer {
    /// This key derives only the epoch keys of the configured audience.
    seed: Arc<SecretBytes<32>>,
    audience: Id<Audience>,
    lifetime: Duration,
}

impl Issuer {
    pub(crate) fn new(seed: &[u8; 32], audience: &Id<Audience>, lifetime: Duration) -> Result<Self, super::Error> {
        (!lifetime.is_zero() && lifetime <= LIFETIME_MAX).ok_or(super::Error::Policy)?;
        let context = crypto::sha256_parts(&[
            b"rsauthnz.session.assertion.1\0",
            audience.namespace().as_bytes(),
            b":",
            audience.value().as_bytes(),
        ]);
        let seed = cleared(|| {
            let key = HkdfSha256::new(&context, seed)
                .expand_array::<32>(b"audience")
                .expect("one HKDF block");
            Arc::new(SecretBytes::new(key))
        });
        Ok(Self {
            seed,
            audience: audience.clone(),
            lifetime,
        })
    }

    /// The audience of each assertion, and of the workload credential of a key request.
    pub(crate) const fn audience(&self) -> &Id<Audience> {
        &self.audience
    }

    fn key(&self, number: u64) -> SecretBytes<32> {
        SecretBytes::new(
            HkdfSha256::new(b"rsauthnz.session.epoch.1", self.seed.as_bytes())
                .expand_array::<32>(&number.to_be_bytes())
                .expect("one HKDF block"),
        )
    }

    pub(crate) fn keys(&self, now: Reading) -> Result<Keys, TimeError> {
        let latest = now.latest()?;
        let current = epoch(latest);
        let since_rotation =
            Duration::from_secs(latest.as_secs() % EPOCH_SECS) + Duration::from_nanos(u64::from(latest.subsec_nanos()));
        let adjacent = if since_rotation < self.lifetime {
            current.checked_sub(1).map(|number| (Adjacent::Previous, number))
        } else if since_rotation >= NEXT_FROM {
            current.checked_add(1).map(|number| (Adjacent::Next, number))
        } else {
            None
        };
        Ok(cleared(|| Keys {
            epoch: current,
            current: self.key(current),
            adjacent: adjacent.map(|(adjacent, number)| (adjacent, self.key(number))),
            lifetime: self.lifetime,
        }))
    }

    pub(crate) fn issue(
        &self,
        key: &Key,
        identifier: &Identifier,
        evidence: &Evidence,
        deadline: Duration,
        now: Reading,
    ) -> Result<Assertion, super::Error> {
        let Principal::Human(account) = evidence.subject() else {
            return Err(super::Error::Principal);
        };
        let at = now.earliest().map_err(super::Error::Time)?;
        let end = at
            .checked_add(self.lifetime)
            .ok_or(super::Error::Time(TimeError::Overflow))?
            .min(deadline);
        (now.latest().map_err(super::Error::Time)? < end).ok_or(super::Error::Ended)?;
        let nanos = |t: Duration| u64::try_from(t.as_nanos()).map_err(|_| super::Error::Time(TimeError::Overflow));
        let time = nanos(evidence.time().earliest().map_err(super::Error::Time)?)?;
        let ends = nanos(end)?;
        let number = epoch(at);
        let namespace = account.namespace().as_bytes();
        let value = account.value().as_bytes();
        cleared(|| {
            let mut bytes = [0; BYTES_MAX];
            let len = HEAD + namespace.len() + value.len();
            bytes[0] = 1;
            bytes[1..9].copy_from_slice(&number.to_be_bytes());
            bytes[9..42].copy_from_slice(key.as_bytes());
            bytes[42..74].copy_from_slice(&crypto::sha256_parts(&[
                b"rsauthnz.session.generation.1\0",
                identifier.0.as_bytes(),
            ]));
            bytes[74..82].copy_from_slice(&time.to_be_bytes());
            bytes[82] = u8::from(evidence.user_verified());
            bytes[83..91].copy_from_slice(&ends.to_be_bytes());
            bytes[91] = u8::try_from(namespace.len()).expect("the identifier bounds its namespace");
            bytes[HEAD..HEAD + namespace.len()].copy_from_slice(namespace);
            bytes[HEAD + namespace.len()..len].copy_from_slice(value);
            let (body, rest) = bytes.split_at_mut(len);
            rest[..TAG].copy_from_slice(&crypto::hmac_sha256(self.key(number).as_bytes(), body));
            let signed = &bytes[..len + TAG];
            let len = Url.encoded_len(signed.len()).expect("the assertion fits in one cookie");
            let text = SecretVec::try_fill_with(len, |out| {
                rscodec::with_dit(|dit| {
                    Url.encode_secret(dit, signed, out)
                        .expect("the output has the encoded length");
                })
            })
            .map_err(|error| match error {
                SecretVecConstructionError::Allocation(_) => super::Error::Capacity,
                SecretVecConstructionError::Fill(_) => super::Error::Dit,
            })?;
            Ok(Assertion { text, end })
        })
    }
}

/// The assertion that an accepted session opening, renewal, or refresh gives to the browser.
#[derive(Debug)]
pub struct Assertion {
    text: SecretVec,
    end: Duration,
}

impl Assertion {
    /// Its unpadded base64url cookie value. Treat it as a bearer secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }

    /// The first Unix time at which this assertion refuses.
    #[must_use]
    pub const fn end(&self) -> Duration {
        self.end
    }
}

/// The keys of one audience: the key of the current UTC day, and an adjacent key. Their debug representation omits the
/// keys.
pub struct Keys {
    epoch: u64,
    current: SecretBytes<32>,
    adjacent: Option<(Adjacent, SecretBytes<32>)>,
    lifetime: Duration,
}

/// The day of the adjacent key of a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Adjacent {
    /// The previous day, for one lifetime after midnight.
    Previous,
    /// The next day, from [`NEXT_LEAD`] before midnight.
    Next,
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys")
            .field("epoch", &self.epoch)
            .field("adjacent", &self.adjacent.as_ref().map(|(adjacent, _)| adjacent))
            .finish_non_exhaustive()
    }
}

impl Keys {
    /// The form of this set for a backend in another process: the version 1, the epoch and the lifetime in nanoseconds
    /// as big-endian 64-bit numbers, and the adjacent day: 0 for none, 1 for the previous day, or 2 for the next day.
    /// Then the current key, and the adjacent key. Treat it as a secret.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let lifetime = u64::try_from(self.lifetime.as_nanos()).expect("a lifetime of at most 300 seconds");
        let mut bytes = Vec::with_capacity(KEYS_BYTES_MAX);
        bytes.push(1);
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.extend_from_slice(&lifetime.to_be_bytes());
        bytes.push(match &self.adjacent {
            None => 0,
            Some((Adjacent::Previous, _)) => 1,
            Some((Adjacent::Next, _)) => 2,
        });
        bytes.extend_from_slice(self.current.as_bytes());
        if let Some((_, key)) = &self.adjacent {
            bytes.extend_from_slice(key.as_bytes());
        }
        bytes
    }

    /// The key set of the form of [`Self::to_bytes`], which a backend gets from the key route of the HTTP binding.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). No allocation.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another version, an unknown adjacent day, a length that its keys do not have, or a
    /// lifetime that is zero or longer than [`LIFETIME_MAX`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (head, keys) = bytes.split_first_chunk::<KEYS_HEAD>().ok_or(Error::Invalid)?;
        let lifetime = Duration::from_nanos(word(&head[9..17]));
        (head[0] == 1 && !lifetime.is_zero() && lifetime <= LIFETIME_MAX).ok_or(Error::Invalid)?;
        let (current, adjacent) = match (head[17], keys.as_chunks::<32>()) {
            (0, ([current], [])) => (current, None),
            (1, ([current, key], [])) => (current, Some((Adjacent::Previous, key))),
            (2, ([current, key], [])) => (current, Some((Adjacent::Next, key))),
            _ => return Err(Error::Invalid),
        };
        Ok(cleared(|| Self {
            epoch: word(&head[1..9]),
            current: SecretBytes::new(*current),
            adjacent: adjacent.map(|(adjacent, key)| (adjacent, SecretBytes::new(*key))),
            lifetime,
        }))
    }

    /// The exclusive cache deadline. Replace this set when the clock's latest bound reaches it: at the end of the
    /// overlap of the previous key, at [`NEXT_LEAD`] before the next UTC midnight, or at the end of the overlap after
    /// that midnight for a set with the next key.
    #[must_use]
    pub const fn refresh_at(&self) -> Duration {
        let start = Duration::from_secs(self.epoch.saturating_mul(EPOCH_SECS));
        let day = Duration::from_secs(EPOCH_SECS);
        let keep = match &self.adjacent {
            Some((Adjacent::Previous, _)) => self.lifetime,
            Some((Adjacent::Next, _)) => day.saturating_add(self.lifetime),
            None => NEXT_FROM,
        };
        start.saturating_add(keep)
    }

    /// Checks a cookie value with one constant-time MAC comparison, bounded stack space, and no allocation.
    /// Refresh the keys at [`Self::refresh_at`]. The check performs no I/O.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Ended`] for an authentic expired assertion. Other errors refuse the request.
    pub fn check(&self, text: &[u8], now: Reading) -> Result<Checked, Error> {
        let now = now.latest().map_err(Error::Time)?;
        (text.len() <= TEXT_MAX).ok_or(Error::Invalid)?;
        cleared(|| {
            let mut bytes = [0; BYTES_MAX];
            let len = rscodec::with_dit(|dit| Url.decode_secret(dit, text, &mut bytes).map(|data| data.len()))
                .map_err(|_| Error::Dit)?
                .map_err(|_| Error::Invalid)?;
            (len >= HEAD + 2 + TAG && bytes[0] == 1).ok_or(Error::Invalid)?;
            let (body, tag) = bytes[..len].split_last_chunk::<TAG>().ok_or(Error::Invalid)?;
            let number = word(&body[1..9]);
            let key = match &self.adjacent {
                _ if number == self.epoch => &self.current,
                Some((Adjacent::Previous, key)) if Some(number) == self.epoch.checked_sub(1) => key,
                Some((Adjacent::Next, key)) if Some(number) == self.epoch.checked_add(1) => key,
                _ => return Err(Error::Epoch),
            };
            let next = number
                .checked_add(1)
                .and_then(|n| n.checked_mul(EPOCH_SECS))
                .ok_or(Error::Epoch)?;
            let last_end = Duration::from_secs(next).saturating_add(self.lifetime);
            (number <= epoch(now) && now < last_end).ok_or(Error::Epoch)?;
            crypto::hmac_sha256_verify(key.as_bytes(), body, tag).ok_or(Error::Invalid)?;
            let end = Duration::from_nanos(word(&body[83..91]));
            (now < end).ok_or(Error::Ended)?;
            (end <= last_end && end <= now.saturating_add(self.lifetime)).ok_or(Error::Epoch)?;
            let split = usize::from(body[91]);
            let (namespace, value) = body[HEAD..].split_at_checked(split).ok_or(Error::Invalid)?;
            let namespace = str::from_utf8(namespace).map_err(|_| Error::Invalid)?;
            let value = str::from_utf8(value).map_err(|_| Error::Invalid)?;
            (id::is_namespace(namespace) && id::is_value(value) && body[82] <= 1).ok_or(Error::Invalid)?;
            let mut account = [0; ACCOUNT_MAX];
            let length = body.len() - HEAD;
            account[..length].copy_from_slice(&body[HEAD..]);
            Ok(Checked {
                family: body[9..42].try_into().expect("the header has a family key"),
                generation: body[42..74].try_into().expect("the header has a generation"),
                time: Duration::from_nanos(word(&body[74..82])),
                user_verified: body[82] == 1,
                end,
                account,
                split,
                length,
            })
        })
    }
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("an eight-byte header field"))
}

/// Authenticated evidence for an application request. Authority changes use [`super::Sessions::check`].
#[derive(Debug)]
pub struct Checked {
    /// The public record key of the session family.
    pub family: [u8; 33],
    /// A digest that identifies this generation. It changes at renewal.
    pub generation: [u8; 32],
    /// The earliest Unix time of the evidence of the sign-in.
    pub time: Duration,
    /// Whether the authenticator verified the user.
    pub user_verified: bool,
    /// The exclusive Unix deadline of this assertion.
    pub end: Duration,
    account: [u8; ACCOUNT_MAX],
    split: usize,
    length: usize,
}

impl Checked {
    /// The namespace and value of the authenticated human account.
    #[must_use]
    pub fn account(&self) -> (&str, &str) {
        let (namespace, value) = self.account[..self.length].split_at(self.split);
        (
            str::from_utf8(namespace).expect("checked ASCII"),
            str::from_utf8(value).expect("checked ASCII"),
        )
    }
}

/// Why a backend refused a session assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The assertion is malformed or its tag does not verify.
    Invalid,
    /// The key epoch is unavailable or the assertion falls outside its epoch.
    Epoch,
    /// The authentic assertion has ended. Refresh it with the opaque session.
    Ended,
    /// The clock has no usable bound.
    Time(TimeError),
    /// Data-independent base64url decoding is unavailable.
    Dit,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "the session assertion is invalid",
            Self::Epoch => "the session assertion key epoch is unavailable",
            Self::Ended => "the session assertion ended",
            Self::Time(_) => "the session assertion needs bounded time",
            Self::Dit => "the session assertion needs data-independent decoding",
        })
    }
}
impl core::error::Error for Error {}
