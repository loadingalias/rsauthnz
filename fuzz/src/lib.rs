//! The shared setup of the fuzz targets of rsauthnz: the trusted key of the seeds, the time of each check, the limits
//! that a fuzz input draws, the check that no signature work ran, the provider that signs an input, and a relying
//! party with a committed login.

use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{self, Custody, Handle, Isolation, KeyId, Operation, Report};
use rsauthnz::id::{Id, Principal, Workload};
use rsauthnz::jose;
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::oidc::{Authorization, Binding, Intent, Issuer, Login, RelyingParty};
use rsauthnz::store::driver::{Answer, Driver, Plan};
use rsauthnz::store::{Profile, Store as _};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::Proposal;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::auth::Ed25519SecretKey;
use rscrypto::{ChaCha20Rng, SecretBytes};

/// The Ed25519 public key of the secret key `[1; 32]`, which signed the credential and the JWT of `seeds/`.
pub const ISSUER: [u8; 32] = [
    0x8a, 0x88, 0xe3, 0xdd, 0x74, 0x09, 0xf1, 0x95, 0xfd, 0x52, 0xdb, 0x2d, 0x3c, 0xba, 0x5d, 0x72, 0xca, 0x67, 0x09,
    0xbf, 0x1d, 0x94, 0x12, 0x1b, 0xf3, 0x74, 0x88, 0x01, 0xb4, 0x0f, 0x6f, 0x5c,
];

/// The fingerprint of the ML-DSA-65 + ECDSA P-256 key that signed the manifest of the export stream of `seeds/export`
/// (`rsauthnz::export::fingerprint`).
pub const EXPORT: [u8; 32] = [
    0xdc, 0x95, 0x14, 0xb1, 0x2b, 0x8a, 0x0f, 0xde, 0x5f, 0xbd, 0xac, 0x7a, 0xe8, 0x70, 0xa0, 0x4a, 0xfc, 0xb7, 0x3e,
    0x25, 0x6f, 0x2e, 0x9e, 0x96, 0xa4, 0x4b, 0xe8, 0x8f, 0x92, 0xe0, 0xab, 0x45,
];

/// The trusted key [`ISSUER`].
#[must_use]
pub fn issuer() -> TrustedKey {
    let key = Key {
        kid: None,
        alg: None,
        public: PublicKey::Ed25519(&ISSUER),
    };
    TrustedKey::new(Algorithm::Ed25519, &key).expect("an Ed25519 key")
}

/// A reading within the validity of the seeds: 100 seconds after their issue, with a bound of one second.
#[must_use]
pub fn now() -> Reading {
    Reading::new(
        Duration::from_secs(1_800_000_100),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// The most bytes of a JWK set, which `jose` reads but does not export.
pub const KEY_SET_BYTES_MAX: usize = 128 * 1024;

/// The length of the limits at the end of a fuzz input ([`drawn`]).
pub const LIMITS_BYTES: usize = 8;

/// The input and the limits of the fuzz input `data`. As in the `FuzzedDataProvider` of libFuzzer, the parameters come
/// from the end: the last [`LIMITS_BYTES`] bytes give `bytes` (two bytes, little-endian), `depth` (one byte), `items`
/// (two bytes), `map_keys` (one byte), and `string_bytes` (two bytes), each at most its default. The other limits keep
/// their defaults. Thus a short input can pass each limit, and a short run reaches the refusal of each one. Eight
/// `0xff` bytes give the default limits, with 65,535 for `bytes`. `None` if `data` is shorter than the limits.
#[must_use]
pub fn drawn(data: &[u8]) -> Option<(&[u8], Limits)> {
    let (input, &[b0, b1, depth, i0, i1, map_keys, s0, s1]) = data.split_last_chunk::<LIMITS_BYTES>()?;
    let default = Limits::default();
    let mut limits = default;
    limits.bytes = usize::from(u16::from_le_bytes([b0, b1])).min(default.bytes);
    limits.depth = depth.min(default.depth);
    limits.items = usize::from(u16::from_le_bytes([i0, i1])).min(default.items);
    limits.map_keys = usize::from(map_keys).min(default.map_keys);
    limits.string_bytes = usize::from(u16::from_le_bytes([s0, s1])).min(default.string_bytes);
    Some((input, limits))
}

/// Whether `budget` still has each signature check of `limits`: no signature work ran.
#[must_use]
pub fn untouched(budget: &SignatureBudget, limits: &Limits) -> bool {
    budget.remaining() == limits.signature_checks
}

/// The signature of `message` by the secret key `[1; 32]` of [`ISSUER`].
fn sign(message: &[u8]) -> [u8; 64] {
    Ed25519SecretKey::from_bytes([1; 32]).sign(message).to_bytes()
}

/// The compact JWT of `claims` with the type `typ`, which the key `k1` of `seeds/jose/key-set` signs: the provider of
/// a target. `None` if the token would pass `jose::TOKEN_BYTES_MAX`.
#[must_use]
pub fn signed(typ: Option<&str>, claims: &[u8]) -> Option<String> {
    let input = jose::signing_input(Algorithm::Ed25519, Some("k1"), typ, claims).ok()?;
    Some(jose::compact(&input, &sign(input.as_bytes())))
}

/// The custody of the client of a target. It signs with the secret key of [`ISSUER`], and holds no other item.
pub struct Keys;

impl Custody for Keys {
    fn report(&self) -> Report {
        Report {
            owner: "the fuzz target",
            plaintext: "the fuzz target",
            zeroization: "none",
            recovery: "none",
            isolation: Isolation::User,
        }
    }

    fn enroll<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn rotate<'a>(&'a self, _: &'a Handle, _: KeyId, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn sign<'a>(
        &'a self,
        _: &'a Handle,
        _: Algorithm,
        message: &'a [u8],
        _: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        Box::pin(async move { Ok(sign(message).to_vec()) })
    }

    fn delete(&self, _: KeyId) -> Operation<'_, ()> {
        Box::pin(async { Err(custody::Error::Unknown) })
    }

    fn secret<'a>(&'a self, _: KeyId, _: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        Box::pin(async { Err(custody::Error::Unknown) })
    }

    fn key<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }
}

/// The output of `future`. Each future of the memory binding and of [`Keys`] is ready at its first poll.
///
/// # Panics
///
/// If `future` waits.
pub fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the memory binding does no I/O"),
    }
}

/// A relying party on the memory binding, for the targets that read a login transaction.
pub struct Site {
    /// The relying party.
    pub rp: RelyingParty,
    /// The store of its login transactions.
    pub memory: Memory,
    /// The random source of its starts and its token requests.
    pub random: ChaCha20Rng,
    driver: Driver,
}

impl Site {
    /// The relying party of `issuers` on an empty memory binding, with its commit driver started at [`now`].
    ///
    /// # Panics
    ///
    /// If `issuers` is not a valid list of a relying party.
    #[must_use]
    pub fn new(issuers: Vec<Issuer>) -> Self {
        let memory = Memory::new(Schedule::None);
        let mut random = ChaCha20Rng::from_seed([5; 32]);
        let profile = Profile::new(memory.declaration()).expect("a profile");
        let driver = Driver::new(profile, Limits::default(), &mut random).expect("a driver");
        let authority = Id::new("acme", "oidc").expect("an identifier");
        let rp = RelyingParty::new(authority, issuers, Limits::default()).expect("a relying party");
        let mut site = Self {
            rp,
            memory,
            random,
            driver,
        };
        site.driver.start(now());
        site.run();
        site
    }

    fn run(&mut self) {
        ready(self.driver.run(&mut self.memory)).expect("the driver takes the output");
    }

    /// Commits a login with `issuer` at [`now`], and gives its binding and the address of its authorization request.
    ///
    /// # Panics
    ///
    /// If the start refuses, the commit is not accepted, or the request is pushed.
    pub fn login(&mut self, issuer: &str) -> (Binding, String) {
        let site = Principal::Workload(Id::<Workload>::new("acme", "app").expect("an identifier"));
        let start = self
            .rp
            .start(issuer, Intent::SignIn(site), None, &Keys, now(), &mut self.random);
        let start = ready(start).expect("a start");
        let (binding, Authorization::Redirect(url)) = self.release(start) else {
            panic!("the start gave no address");
        };
        (binding, url)
    }

    /// Commit the start before the host sees the request.
    ///
    /// # Panics
    ///
    /// If the store refuses the start.
    pub fn release<T>(&mut self, (proposal, plan, login): (Proposal, Plan, Login<T>)) -> (Binding, T) {
        let ticket = self.driver.submit(proposal, plan).expect("a submission");
        self.run();
        let Some(Answer::Outcome(outcome)) = self.driver.take(ticket) else {
            panic!("the commit gave no outcome");
        };
        login.release(&outcome).expect("an accepted start")
    }
}

/// The value of the parameter `name` of the address `url` of an authorization request.
///
/// # Panics
///
/// If `url` has no such parameter.
#[must_use]
pub fn parameter<'a>(url: &'a str, name: &str) -> &'a str {
    url.split(['?', '&'])
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .expect("a parameter of the request")
}
