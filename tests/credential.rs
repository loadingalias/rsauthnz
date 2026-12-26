//! The contracts of the library-issued credential format: issuance in two steps, verification for one issuer,
//! audience, purpose, and declared profile, the declared size bound, and proof of possession by the `cnf` key.

#[path = "support/ecdsa.rs"]
mod ecdsa;

use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use rsauthnz::cbor::{self, Value};
use rsauthnz::cose::{self, Key, PublicKey, TrustedKey};
use rsauthnz::credential::{Claims, Draft, Error, Profile, ProofDraft, Serial, Subject};
use rsauthnz::crypto::{Algorithm, Authentication};
use rsauthnz::evidence::Method;
use rsauthnz::id::{Id, Kind, Principal};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::store::driver::Stamp;
use rsauthnz::store::driver::{Answer, Driver, Plan};
use rsauthnz::store::{self, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Audit, OperationId, Outcome, Prepared, Proposal};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;
use rscrypto::auth::{
    CompositeMlDsaError, EcdsaP256SecretKey, Ed25519SecretKey, MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey,
    MlDsa65Ed25519, MlDsa65Ed25519SecretKey, MlDsa65SecretKey, MlDsa65Seed,
};

/// Each profile of the format: the two composites, pure ML-DSA-65, and the two classical profiles.
const PROFILES: [Algorithm; 5] = [
    Algorithm::MlDsa65Ed25519,
    Algorithm::MlDsa65EcdsaP256,
    Algorithm::MlDsa65,
    Algorithm::Ed25519,
    Algorithm::Es256,
];

/// A key in custody: the encoding of its public key, and its secret key. rscrypto signs in place of custody, with
/// the deterministic form of each algorithm.
struct Custody {
    public: Vec<u8>,
    secret: Secret,
}

enum Secret {
    /// An ML-DSA-65 + Ed25519 key: the composite that a caller selects.
    Ed25519Composite(Box<MlDsa65Ed25519SecretKey>),
    /// An ML-DSA-65 + ECDSA P-256 key: the default profile.
    Default(Box<MlDsa65EcdsaP256SecretKey>),
    MlDsa65(Box<MlDsa65SecretKey>),
    Ed25519(Ed25519SecretKey),
    /// The public part is the uncompressed SEC1 point.
    Es256(EcdsaP256SecretKey),
}

/// A filler that makes a key reproducible: the byte `seed` in each position.
fn fill(seed: u8) -> impl FnMut(&mut [u8]) -> Result<(), CompositeMlDsaError> {
    move |out| {
        out.fill(seed);
        Ok(())
    }
}

impl Custody {
    /// The reproducible key of `algorithm` that `seed` makes.
    fn new(algorithm: Algorithm, seed: u8) -> Self {
        let (public, secret) = match algorithm {
            Algorithm::MlDsa65Ed25519 => {
                let (public, secret) = MlDsa65Ed25519::generate_keypair(fill(seed)).expect("a composite key");
                (public.to_bytes().to_vec(), Secret::Ed25519Composite(Box::new(secret)))
            }
            Algorithm::MlDsa65EcdsaP256 => {
                let (public, secret) = MlDsa65EcdsaP256::generate_keypair(fill(seed)).expect("a composite key");
                (public.to_bytes().to_vec(), Secret::Default(Box::new(secret)))
            }
            Algorithm::MlDsa65 => {
                let (public, secret) = MlDsa65Seed::from_bytes([seed; 32]).keypair().expect("an ML-DSA-65 key");
                (public.to_bytes().to_vec(), Secret::MlDsa65(Box::new(secret)))
            }
            Algorithm::Ed25519 => Self::ed25519(Ed25519SecretKey::from_bytes([seed; 32])),
            Algorithm::Es256 => {
                let secret = EcdsaP256SecretKey::from_bytes([seed; 32]).expect("a P-256 scalar");
                (secret.public_key().to_sec1_bytes().to_vec(), Secret::Es256(secret))
            }
            algorithm => panic!("{algorithm:?} is not a profile of the format"),
        };
        Self { public, secret }
    }

    /// The Ed25519 key `secret`, and its public key.
    fn ed25519(secret: Ed25519SecretKey) -> (Vec<u8>, Secret) {
        (secret.public_key().to_bytes().to_vec(), Secret::Ed25519(secret))
    }

    fn algorithm(&self) -> Algorithm {
        match self.secret {
            Secret::Ed25519Composite(_) => Algorithm::MlDsa65Ed25519,
            Secret::Default(_) => Algorithm::MlDsa65EcdsaP256,
            Secret::MlDsa65(_) => Algorithm::MlDsa65,
            Secret::Ed25519(_) => Algorithm::Ed25519,
            Secret::Es256(_) => Algorithm::Es256,
        }
    }

    fn public(&self) -> PublicKey<'_> {
        let public = self.public.as_slice();
        match self.secret {
            Secret::Ed25519Composite(_) => PublicKey::MlDsa65Ed25519(public.try_into().expect("1,984 bytes")),
            Secret::Default(_) => PublicKey::MlDsa65EcdsaP256(public.try_into().expect("2,017 bytes")),
            Secret::MlDsa65(_) => PublicKey::MlDsa65(public.try_into().expect("1,952 bytes")),
            Secret::Ed25519(_) => PublicKey::Ed25519(public.try_into().expect("32 bytes")),
            Secret::Es256(_) => PublicKey::P256 {
                x: public[1..33].try_into().expect("32 bytes"),
                y: public[33..].try_into().expect("32 bytes"),
            },
        }
    }

    fn key(&self) -> TrustedKey {
        let key = Key {
            kid: None,
            alg: None,
            public: self.public(),
        };
        TrustedKey::new(self.algorithm(), &key).expect("the key fits the algorithm")
    }

    /// The signature of this key over `message`, with the empty context of ML-DSA-65 and of the composites.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.secret {
            Secret::Ed25519Composite(secret) => secret
                .sign_deterministic(message, &[])
                .expect("signature")
                .to_bytes()
                .to_vec(),
            Secret::Default(secret) => secret
                .sign_deterministic(message, &[])
                .expect("signature")
                .as_bytes()
                .to_vec(),
            Secret::MlDsa65(secret) => secret
                .sign_deterministic(message, &[])
                .expect("signature")
                .to_bytes()
                .to_vec(),
            Secret::Ed25519(secret) => secret.sign(message).to_bytes().to_vec(),
            Secret::Es256(secret) => secret.try_sign(message).expect("signature").to_bytes().to_vec(),
        }
    }

    /// Signs `draft` with this key, and finishes it.
    fn finish(&self, draft: Draft) -> Result<Prepared, Error> {
        let signature = self.sign(&draft.to_be_signed());
        draft.finish(&signature, &mut budget())
    }

    /// Signs the proof `draft` with this key, and finishes it.
    fn finish_proof(&self, draft: ProofDraft) -> Result<Vec<u8>, Error> {
        let signature = self.sign(&draft.to_be_signed());
        draft.finish(&signature, &mut budget())
    }
}

/// The output of a future of the memory binding, which does no I/O.
fn ready<F: Future>(future: F) -> F::Output {
    let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("the memory binding does no I/O")
    };
    output
}

/// The bytes of the credential of `draft`, which `issuer` signs. Only the receipt of its accepted transition gives
/// them: the transition writes the issuance record of the draft, and the driver commits it on a memory binding.
fn released(issuer: &Custody, draft: Draft) -> Vec<u8> {
    let mut memory = Memory::new(Schedule::None);
    let profile = store::Profile::new(memory.declaration()).expect("the memory binding has a profile");
    let mut driver = Driver::new(profile, Limits::default(), &mut ChaCha20Rng::from_seed([14; 32])).expect("a driver");
    let mut settle = |driver: &mut Driver| {
        ready(driver.run(&mut memory)).expect("an output of the binding");
    };
    driver.start(now());
    settle(&mut driver);
    let audit = Audit {
        actor: Principal::Human(id("u-17")),
        action: Id::new("acme.auth", "credential.issue").expect("identifier"),
        time: now(),
    };
    let mut proposal = Proposal::new(
        OperationId::new(b"issue-1").expect("identity"),
        audit,
        &Value::Null,
        Limits::default(),
    )
    .expect("proposal");
    draft.record(&mut proposal).expect("the issuance record");
    proposal
        .prepare(issuer.finish(draft).expect("credential"))
        .expect("the proposal writes the issuance record");
    let ticket = driver.submit(proposal, Plan::default()).expect("submit");
    settle(&mut driver);
    match driver.take(ticket) {
        Some(Answer::Outcome(Outcome::Accepted(receipt))) => receipt.artifact().expect("the artifact").to_vec(),
        answer => panic!("the issuance did not commit: {answer:?}"),
    }
}

/// The signature budget of one artifact.
fn budget() -> SignatureBudget {
    SignatureBudget::new(&Limits::default())
}

/// A reading of `seconds` since the Unix epoch, with an uncertainty bound of one second.
fn reading(seconds: u64) -> Reading {
    Reading::new(
        Duration::from_secs(seconds),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// The time of issuance and of each check.
fn now() -> Reading {
    reading(1_800_000_000)
}

fn id<K: Kind>(value: &str) -> Id<K> {
    Id::new("acme", value).expect("identifier")
}

/// The claims of a workload credential for `audience`, valid for one hour after `now()`.
fn claims(audience: &str) -> Claims {
    Claims::new(
        id("authority"),
        id(audience),
        Subject::Workload(id("runner-7")),
        id("workload"),
        Serial(Stamp { clock: 1, identity: 1 }),
        Duration::from_secs(1_800_003_600),
    )
}

/// Issues `claims` with the key of `issuer`, with the `cnf` key of `holder`.
fn issue(issuer: &Custody, claims: &Claims, holder: Option<&Custody>) -> Vec<u8> {
    let draft = Draft::credential(&issuer.key(), claims, holder.map(Custody::public), now()).expect("draft");
    released(issuer, draft)
}

/// The profile of the issuer, the audience, and the purpose of `claims`.
fn profile(issuer: &Custody, claims: &Claims) -> Profile {
    Profile::new(
        issuer.key(),
        claims.issuer.clone(),
        claims.audience.clone(),
        claims.purpose.clone(),
        Limits::default(),
    )
    .expect("a profile of the format")
}

/// The proof of `holder` for `credential` and `challenge`.
fn prove(holder: &Custody, credential: &[u8], challenge: &[u8]) -> Vec<u8> {
    let draft = ProofDraft::new(&holder.key(), credential, &id("build-api"), challenge, now()).expect("draft");
    holder.finish_proof(draft).expect("proof")
}

#[test]
fn an_issued_credential_round_trips_and_one_changed_claim_byte_refuses() {
    for (issuer, holder) in [
        (
            Custody::new(Algorithm::MlDsa65Ed25519, 1),
            Custody::new(Algorithm::MlDsa65Ed25519, 2),
        ),
        (
            Custody::new(Algorithm::MlDsa65EcdsaP256, 1),
            Custody::new(Algorithm::MlDsa65EcdsaP256, 2),
        ),
    ] {
        let mut claims = Claims::new(
            id("authority"),
            id("build-api"),
            Subject::Agent {
                agent: id("agent-4"),
                owner: id("u-17"),
                revision: Stamp { clock: 3, identity: 1 },
            },
            id("agent"),
            Serial(Stamp { clock: 9, identity: 1 }),
            Duration::from_secs(1_800_003_600),
        );
        claims.not_before = Some(Duration::from_secs(1_799_999_000));
        let credential = issue(&issuer, &claims, Some(&holder));
        let profile = profile(&issuer, &claims);
        let verified = profile.verify(&credential, now(), &mut budget()).expect("credential");
        assert_eq!(verified.claims(), &claims, "{:?}", issuer.algorithm());
        assert_eq!(verified.issued(), Duration::from_secs(1_800_000_000));
        let evidence = verified
            .possession(&prove(&holder, &credential, &[5; 32]), &[5; 32], now(), &mut budget())
            .expect("possession");
        assert_eq!(evidence.subject(), &Principal::Agent(id("agent-4")));

        // One changed byte in the value of the owner, `u-17` to `u-18`, keeps the CBOR and the identifier valid.
        let at = credential
            .windows(4)
            .position(|window| window == b"u-17")
            .expect("the owner");
        let mut changed = credential.clone();
        changed[at + 3] = b'8';
        assert_eq!(
            profile.verify(&changed, now(), &mut budget()).unwrap_err(),
            Error::Cose(cose::Error::Signature)
        );
    }
}

#[test]
fn a_credential_for_one_audience_refuses_at_another_audience() {
    let issuer = Custody::new(Algorithm::MlDsa65Ed25519, 1);
    let credential = issue(
        &issuer,
        &claims("build-api"),
        Some(&Custody::new(Algorithm::MlDsa65Ed25519, 2)),
    );
    let other = profile(&issuer, &claims("deploy-api"));
    assert_eq!(
        other.verify(&credential, now(), &mut budget()).unwrap_err(),
        Error::Cose(cose::Error::Audience)
    );
}

/// Contract: the issuer key does the signature check of a credential once. The same credential past its end refuses with
/// no check, and the same content under another signature still costs a check that refuses.
#[test]
fn a_repeated_credential_costs_no_signature_check_and_keeps_each_other_check() {
    let issuer = Custody::new(Algorithm::MlDsa65EcdsaP256, 1);
    let claims = claims("build-api");
    let credential = issue(&issuer, &claims, Some(&Custody::new(Algorithm::MlDsa65EcdsaP256, 2)));
    let mut changed = credential.clone();
    // The last byte of a credential is a byte of its signature.
    *changed.last_mut().expect("a signature") ^= 1;
    let profile = profile(&issuer, &claims);
    let verify = |credential: &[u8], now| {
        let mut budget = budget();
        let refusal = profile.verify(credential, now, &mut budget).err();
        (refusal, budget.remaining())
    };
    assert_eq!(verify(&credential, now()), (None, 0));
    assert_eq!(verify(&credential, now()), (None, 2));
    for _ in 0..2 {
        assert_eq!(verify(&changed, now()), (Some(Error::Cose(cose::Error::Signature)), 0));
    }
    assert_eq!(
        verify(&credential, reading(1_800_003_600)),
        (Some(Error::Cose(cose::Error::Expired)), 2)
    );
}

#[test]
fn an_artifact_of_one_purpose_refuses_for_another_purpose_of_the_same_issuer_key() {
    let issuer = Custody::new(Algorithm::MlDsa65Ed25519, 1);
    let mut receipt = claims("build-api");
    receipt.purpose = id("enrollment-receipt");
    let artifact = issue(&issuer, &receipt, None);
    let credentials = profile(&issuer, &claims("build-api"));
    assert_eq!(
        credentials.verify(&artifact, now(), &mut budget()).unwrap_err(),
        Error::Purpose
    );
}

#[test]
fn a_proof_by_the_cnf_key_gives_possession_evidence_and_each_other_proof_refuses() {
    let issuer = Custody::new(Algorithm::MlDsa65Ed25519, 1);
    let holder = Custody::new(Algorithm::MlDsa65Ed25519, 2);
    let claims = claims("build-api");
    let credential = issue(&issuer, &claims, Some(&holder));
    let profile = profile(&issuer, &claims);
    let verified = profile.verify(&credential, now(), &mut budget()).expect("credential");
    let challenge = [5; 32];
    let proof = prove(&holder, &credential, &challenge);

    let evidence = verified
        .possession(&proof, &challenge, now(), &mut budget())
        .expect("possession");
    assert_eq!(evidence.subject(), &Principal::Workload(id("runner-7")));
    assert_eq!(evidence.method(), Method::KeyPossession);
    assert_eq!(evidence.time(), now());
    // The proof shows none of these properties.
    assert!(!evidence.user_verified());
    assert!(!evidence.phishing_resistant());
    assert_eq!(evidence.binding(), None);

    // A key other than the `cnf` key: the signature check refuses.
    let other = prove(&Custody::new(Algorithm::MlDsa65Ed25519, 3), &credential, &challenge);
    assert_eq!(
        verified
            .possession(&other, &challenge, now(), &mut budget())
            .unwrap_err(),
        Error::Cose(cose::Error::Signature)
    );
    // The proof of one challenge refuses for another challenge.
    assert_eq!(
        verified.possession(&proof, &[6; 32], now(), &mut budget()).unwrap_err(),
        Error::Proof
    );
    // The proof for another credential of the same holder refuses.
    let mut renewed = claims;
    renewed.serial = Serial(Stamp { clock: 2, identity: 1 });
    let renewed = issue(&issuer, &renewed, Some(&holder));
    assert_eq!(
        verified
            .possession(&prove(&holder, &renewed, &challenge), &challenge, now(), &mut budget())
            .unwrap_err(),
        Error::Proof
    );
    // At the expiry of the credential, a valid proof refuses.
    assert_eq!(
        verified
            .possession(&proof, &challenge, reading(1_800_003_600), &mut budget())
            .unwrap_err(),
        Error::Cose(cose::Error::Expired)
    );
}

#[test]
fn a_default_credential_is_within_the_declared_bound_and_a_longer_draft_refuses_before_signing() {
    let issuer = Custody::new(Algorithm::default(), 1);
    let holder = Custody::new(Algorithm::default(), 2);
    let credential = issue(&issuer, &claims("build-api"), Some(&holder));
    // The sums of the parts that the credential format page gives: 8,192 bytes or fewer.
    assert_eq!(credential.len(), 5_565);
    assert_eq!(prove(&holder, &credential, &[5; 32]).len(), 3_493);

    // Three identifiers of 2,048 bytes make the artifact longer than 8,192 bytes, so the draft refuses and custody
    // signs nothing.
    let long = "v".repeat(2_048);
    let mut claims = claims("build-api");
    claims.subject = Subject::Agent {
        agent: id(&long),
        owner: id(&long),
        revision: Stamp {
            clock: u64::MAX,
            identity: u64::MAX,
        },
    };
    claims.purpose = id(&long);
    assert_eq!(
        Draft::credential(&issuer.key(), &claims, None, now()).unwrap_err(),
        Error::Size
    );
}

/// An ECDSA signature has a second valid form, with `s` replaced by `n − s`. A credential of the default composite in
/// that form holds the same signed content, so its evidence has the same digest: an application that keys a record on
/// the digest, such as a list of revoked credentials, sees one credential.
#[test]
fn the_second_form_of_an_ecdsa_half_keeps_the_digest_of_the_credential() {
    let (issuer, holder) = (
        Custody::new(Algorithm::MlDsa65EcdsaP256, 1),
        Custody::new(Algorithm::MlDsa65EcdsaP256, 2),
    );
    let claims = claims("build-api");
    let credential = issue(&issuer, &claims, Some(&holder));
    let Value::Tag(18, sign1) = cbor::decode(&credential, Limits::default()).expect("CBOR") else {
        panic!("a COSE_Sign1");
    };
    let Value::Array(mut parts) = *sign1 else {
        panic!("a COSE_Sign1 array");
    };
    let Some(Value::Bytes(signature)) = parts.pop() else {
        panic!("a signature");
    };
    let second = ecdsa::second_form(signature);
    parts.push(Value::Bytes(&second));
    let malleated = cbor::encode(&Value::Tag(18, Box::new(Value::Array(parts))), Limits::default()).expect("CBOR");
    assert_ne!(malleated, credential);
    let profile = profile(&issuer, &claims);
    let digest = |credential: &[u8]| {
        let verified = profile.verify(credential, now(), &mut budget()).expect("a credential");
        let proof = prove(&holder, credential, &[5; 32]);
        let evidence = verified
            .possession(&proof, &[5; 32], now(), &mut budget())
            .expect("possession");
        *evidence.artifact().expect("the credential").digest()
    };
    assert_eq!(digest(&malleated), digest(&credential));
}

/// The protected bucket and the payload of the credential `credential`.
fn parts(credential: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let Value::Tag(18, sign1) = cbor::decode(credential, Limits::default()).expect("CBOR") else {
        panic!("a COSE_Sign1");
    };
    let Value::Array(parts) = *sign1 else {
        panic!("a COSE_Sign1 array");
    };
    let [Value::Bytes(protected), _, Value::Bytes(payload), _] = parts.as_slice() else {
        panic!("the parts of a COSE_Sign1");
    };
    (protected.to_vec(), payload.to_vec())
}

/// The protected bucket of `credential` with the `kid` `kid` in place of its own, or with no `kid` for `None`.
fn with_kid(credential: &[u8], kid: Option<&[u8]>) -> Vec<u8> {
    let (protected, _) = parts(credential);
    let Value::Map(mut header) = cbor::decode(&protected, Limits::default()).expect("a protected bucket") else {
        panic!("a header map");
    };
    header.retain(|(label, _)| *label != Value::Unsigned(4));
    header.extend(kid.map(|kid| (Value::Unsigned(4), Value::Bytes(kid))));
    cbor::encode(&Value::Map(header), Limits::default()).expect("a protected bucket")
}

/// The `COSE_Sign1` of the protected bucket `protected` and the payload `payload` that `issuer` signs.
fn signed(issuer: &Custody, protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let to_be_signed = Value::Array(vec![
        Value::Text("Signature1"),
        Value::Bytes(protected),
        Value::Bytes(&[]),
        Value::Bytes(payload),
    ]);
    let signature = issuer.sign(&cbor::encode(&to_be_signed, Limits::default()).expect("a Sig_structure"));
    let parts = vec![
        Value::Bytes(protected),
        Value::Map(vec![]),
        Value::Bytes(payload),
        Value::Bytes(&signature),
    ];
    cbor::encode(&Value::Tag(18, Box::new(Value::Array(parts))), Limits::default()).expect("a COSE_Sign1")
}

#[test]
fn a_credential_refuses_without_the_kid_of_a_trusted_key_of_its_profile() {
    let (issuer, other) = (
        Custody::new(Algorithm::MlDsa65Ed25519, 1),
        Custody::new(Algorithm::MlDsa65Ed25519, 3),
    );
    let claims = claims("build-api");
    let credential = issue(&issuer, &claims, Some(&Custody::new(Algorithm::MlDsa65Ed25519, 2)));
    let profile = profile(&issuer, &claims);
    profile.verify(&credential, now(), &mut budget()).expect("the control");

    // The issuer key signs the same claims with no `kid`, and with the `kid` of another key. Both refuse before a
    // signature check, and no key of the profile is tried in place of the named key.
    let (_, payload) = parts(&credential);
    let other_kid = other.key().kid().to_vec();
    for kid in [None, Some(other_kid.as_slice())] {
        let mut budget = budget();
        assert_eq!(
            profile
                .verify(
                    &signed(&issuer, &with_kid(&credential, kid), &payload),
                    now(),
                    &mut budget
                )
                .unwrap_err(),
            Error::Cose(cose::Error::KeyId)
        );
        assert_eq!(budget.remaining(), Limits::default().signature_checks);
    }

    // With the other key as the previous key, the `kid` selects it: a credential that it signed verifies, and a
    // credential that names it with the signature of the current key refuses.
    let rotated = profile
        .clone()
        .with_key(other.key(), claims.expires)
        .expect("one algorithm");
    let signed_by_other = issue(&other, &claims, Some(&Custody::new(Algorithm::MlDsa65Ed25519, 2)));
    rotated
        .verify(&signed_by_other, now(), &mut budget())
        .expect("the previous key");
    let named = signed(&issuer, &with_kid(&credential, Some(&other_kid)), &payload);
    assert_eq!(
        rotated.verify(&named, now(), &mut budget()).unwrap_err(),
        Error::Cose(cose::Error::Signature)
    );
    // After its end, a previous key verifies nothing, so a retired key that leaks later gives no credential.
    let ended = profile.clone().with_key(other.key(), now().estimate());
    assert_eq!(
        ended
            .unwrap()
            .verify(&signed_by_other, now(), &mut budget())
            .unwrap_err(),
        Error::Cose(cose::Error::KeyId)
    );
    // A previous key of another algorithm would let a header select it.
    assert_eq!(
        profile
            .with_key(Custody::new(Algorithm::Ed25519, 4).key(), claims.expires)
            .unwrap_err(),
        Error::Profile
    );
}

#[test]
fn finish_refuses_a_signature_by_another_custody_key() {
    let draft = Draft::credential(
        &Custody::new(Algorithm::MlDsa65Ed25519, 1).key(),
        &claims("build-api"),
        None,
        now(),
    )
    .expect("draft");
    assert_eq!(
        Custody::new(Algorithm::MlDsa65Ed25519, 3).finish(draft).unwrap_err(),
        Error::Cose(cose::Error::Signature)
    );
}

#[test]
fn a_credential_under_each_profile_verifies_only_for_an_audience_that_declares_that_profile() {
    let claims = claims("build-api");
    let audiences = PROFILES.map(|algorithm| Custody::new(algorithm, 1));
    for issuer in &audiences {
        let holder = Custody::new(issuer.algorithm(), 2);
        let credential = issue(issuer, &claims, Some(&holder));
        for audience in &audiences {
            let profile = profile(audience, &claims);
            let verified = profile.verify(&credential, now(), &mut budget());
            if audience.algorithm() == issuer.algorithm() {
                let challenge = [5; 32];
                let proof = prove(&holder, &credential, &challenge);
                verified
                    .expect("the declared profile")
                    .possession(&proof, &challenge, now(), &mut budget())
                    .expect("possession");
            } else {
                let pair = format!("{:?} at an audience of {:?}", issuer.algorithm(), audience.algorithm());
                assert_eq!(verified.unwrap_err(), Error::Cose(cose::Error::KeyId), "{pair}");
                // A `kid` that names the key of the audience selects it, and the profile still refuses the algorithm.
                let (_, payload) = parts(&credential);
                let named = signed(issuer, &with_kid(&credential, Some(audience.key().kid())), &payload);
                assert_eq!(
                    profile.verify(&named, now(), &mut budget()).unwrap_err(),
                    Error::Cose(cose::Error::AlgorithmMismatch),
                    "{pair}"
                );
            }
        }
    }
}

/// The authentication of each profile, as the profile table of the design gives it. A classical credential and its
/// proof report no post-quantum authentication.
#[test]
fn a_credential_and_its_possession_evidence_report_the_authentication_of_the_profile() {
    let expected = [
        Authentication::Hybrid,
        Authentication::Hybrid,
        Authentication::PostQuantum,
        Authentication::Classical,
        Authentication::Classical,
    ];
    let claims = claims("build-api");
    for (algorithm, authentication) in PROFILES.into_iter().zip(expected) {
        let (issuer, holder) = (Custody::new(algorithm, 1), Custody::new(algorithm, 2));
        let credential = issue(&issuer, &claims, Some(&holder));
        let profile = profile(&issuer, &claims);
        let verified = profile.verify(&credential, now(), &mut budget()).expect("credential");
        assert_eq!(verified.report().authentication, authentication, "{algorithm:?}");
        let evidence = verified
            .possession(&prove(&holder, &credential, &[5; 32]), &[5; 32], now(), &mut budget())
            .expect("possession");
        assert_eq!(evidence.authentication(), Some(authentication), "{algorithm:?}");
    }
}

/// The issuer key of the audience joins an ML-DSA-65 key and an Ed25519 key that the test holds apart. A credential
/// that the Ed25519 half signs alone is classical, so the composite audience refuses it. A verifier that tries the
/// classical half after the composite refusal accepts it.
#[test]
fn an_audience_that_declares_composite_refuses_a_classical_credential_of_the_classical_half_of_its_key() {
    let (ml_dsa, _) = MlDsa65Seed::from_bytes([1; 32]).keypair().expect("an ML-DSA-65 key");
    let (half, secret) = Custody::ed25519(Ed25519SecretKey::from_bytes([1; 32]));
    let mut joined = ml_dsa.to_bytes().to_vec();
    joined.extend_from_slice(&half);
    let composite = Key {
        kid: None,
        alg: None,
        public: PublicKey::MlDsa65Ed25519(joined.as_slice().try_into().expect("1,984 bytes")),
    };
    let claims = claims("build-api");
    let composite = TrustedKey::new(Algorithm::MlDsa65Ed25519, &composite).expect("a composite key");
    let audience = Profile::new(
        composite.clone(),
        claims.issuer.clone(),
        claims.audience.clone(),
        claims.purpose.clone(),
        Limits::default(),
    )
    .expect("a profile of the format");

    // The classical credential names its own key, and the credential that names the composite key has the classical
    // `alg`: both refuse, and no check of the classical half follows.
    let classical = Custody { public: half, secret };
    let credential = issue(&classical, &claims, Some(&Custody::new(Algorithm::Ed25519, 2)));
    assert_eq!(
        audience.verify(&credential, now(), &mut budget()).unwrap_err(),
        Error::Cose(cose::Error::KeyId)
    );
    let (_, payload) = parts(&credential);
    let named = signed(&classical, &with_kid(&credential, Some(composite.kid())), &payload);
    assert_eq!(
        audience.verify(&named, now(), &mut budget()).unwrap_err(),
        Error::Cose(cose::Error::AlgorithmMismatch)
    );
    // An audience that declares the classical profile of the same key accepts the credential.
    profile(&classical, &claims)
        .verify(&credential, now(), &mut budget())
        .expect("the classical profile");
}

#[test]
fn a_cnf_key_of_another_class_than_the_issuer_key_refuses_at_issuance_and_at_verification() {
    let claims = claims("build-api");
    let composite = Custody::new(Algorithm::MlDsa65Ed25519, 1);
    for (issuer, holder) in [
        (Algorithm::MlDsa65Ed25519, Algorithm::Ed25519),
        (Algorithm::MlDsa65EcdsaP256, Algorithm::MlDsa65),
        (Algorithm::MlDsa65, Algorithm::MlDsa65Ed25519),
        (Algorithm::Ed25519, Algorithm::MlDsa65),
        (Algorithm::Es256, Algorithm::MlDsa65EcdsaP256),
    ] {
        let holder = Custody::new(holder, 2);
        assert_eq!(
            Draft::credential(&Custody::new(issuer, 1).key(), &claims, Some(holder.public()), now()).unwrap_err(),
            Error::Profile,
            "{issuer:?} with a cnf key of {:?}",
            holder.algorithm()
        );
    }

    // Another issuer signs a composite credential with a classical `cnf` key: an `OKP` key (1) on `Ed25519` (6).
    let credential = issue(&composite, &claims, Some(&Custody::new(Algorithm::MlDsa65Ed25519, 2)));
    let (protected, payload) = parts(&credential);
    let Value::Map(mut entries) = cbor::decode(&payload, Limits::default()).expect("claims") else {
        panic!("a claims map");
    };
    let x = [9; 32];
    let okp = Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(1)),
        (Value::Negative(0), Value::Unsigned(6)),
        (Value::Negative(1), Value::Bytes(&x)),
    ]);
    let cnf = entries
        .iter_mut()
        .find(|(key, _)| *key == Value::Unsigned(8))
        .expect("a cnf claim");
    cnf.1 = Value::Map(vec![(Value::Unsigned(1), okp)]);
    let classical_cnf = signed(
        &composite,
        &protected,
        &cbor::encode(&Value::Map(entries), Limits::default()).expect("claims"),
    );
    assert_eq!(
        profile(&composite, &claims)
            .verify(&classical_cnf, now(), &mut budget())
            .unwrap_err(),
        Error::Profile
    );
}

#[test]
fn possession_through_a_kept_verification_refuses_after_the_end_of_the_previous_issuer_key() {
    let (current, previous) = (
        Custody::new(Algorithm::MlDsa65Ed25519, 1),
        Custody::new(Algorithm::MlDsa65Ed25519, 3),
    );
    let holder = Custody::new(Algorithm::MlDsa65Ed25519, 2);
    let claims = claims("build-api");
    // The previous key signed a credential that is valid for one hour, and the rotation ends that key after 100 s.
    let credential = issue(&previous, &claims, Some(&holder));
    let until = now().estimate() + Duration::from_secs(100);
    let profile = profile(&current, &claims)
        .with_key(previous.key(), until)
        .expect("one algorithm");
    let verified = profile
        .verify(&credential, now(), &mut budget())
        .expect("the previous key");
    let challenge = [5; 32];
    let proof = prove(&holder, &credential, &challenge);

    // Before the end of the key, the kept verification gives evidence, and the evidence ends with the key.
    let evidence = verified
        .possession(&proof, &challenge, reading(1_800_000_050), &mut budget())
        .expect("possession before the end of the key");
    assert_eq!(evidence.expires(), Some(until));
    // At the end of the key the credential is still valid, but the kept verification gives no evidence.
    assert_eq!(
        verified
            .possession(&proof, &challenge, reading(1_800_000_100), &mut budget())
            .unwrap_err(),
        Error::Cose(cose::Error::KeyId)
    );
}

/// The decoded claims map of the payload `payload`.
fn entries(payload: &[u8]) -> Vec<(Value<'_>, Value<'_>)> {
    let Value::Map(entries) = cbor::decode(payload, Limits::default()).expect("a claims map") else {
        panic!("a claims map");
    };
    entries
}

/// The encoding of the claims map `entries`.
fn encoded(entries: Vec<(Value<'_>, Value<'_>)>) -> Vec<u8> {
    cbor::encode(&Value::Map(entries), Limits::default()).expect("a claims map")
}

/// The `COSE_Sign1` of `protected`, the unprotected bucket `unprotected`, and `payload` that `signer` signs, in the
/// outer form that `wrap` gives the array of its parts.
fn sign1(
    signer: &Custody,
    (protected, unprotected, payload): (&[u8], Vec<(Value<'_>, Value<'_>)>, &[u8]),
    wrap: fn(Value<'_>) -> Value<'_>,
) -> Vec<u8> {
    let to_be_signed = Value::Array(vec![
        Value::Text("Signature1"),
        Value::Bytes(protected),
        Value::Bytes(&[]),
        Value::Bytes(payload),
    ]);
    let signature = signer.sign(&cbor::encode(&to_be_signed, Limits::default()).expect("a Sig_structure"));
    let parts = Value::Array(vec![
        Value::Bytes(protected),
        Value::Map(unprotected),
        Value::Bytes(payload),
        Value::Bytes(&signature),
    ]);
    cbor::encode(&wrap(parts), Limits::default()).expect("a COSE_Sign1")
}

fn tagged(parts: Value<'_>) -> Value<'_> {
    Value::Tag(18, Box::new(parts))
}

#[test]
fn an_artifact_or_a_proof_in_another_wire_form_refuses() {
    let issuer = Custody::new(Algorithm::MlDsa65Ed25519, 1);
    let holder = Custody::new(Algorithm::MlDsa65Ed25519, 2);
    let claims = claims("build-api");
    let credential = issue(&issuer, &claims, Some(&holder));
    let (protected, payload) = parts(&credential);
    let build = profile(&issuer, &claims);
    let mut deploy_claims = claims;
    deploy_claims.audience = id("deploy-api");
    let deploy = profile(&issuer, &deploy_claims);
    let control = sign1(&issuer, (&protected, vec![], &payload), tagged);
    assert_eq!(control, credential, "the control is the issued form");
    build.verify(&control, now(), &mut budget()).expect("the control");

    // The issuer key signs each other form. An `aud` array names two audiences, and it refuses at each of them.
    let mut audiences = entries(&payload);
    audiences.retain(|(key, _)| *key != Value::Unsigned(3));
    audiences.push((
        Value::Unsigned(3),
        Value::Array(vec![Value::Text("acme:build-api"), Value::Text("acme:deploy-api")]),
    ));
    let audiences = encoded(audiences);
    let two = sign1(&issuer, (&protected, vec![], &audiences), tagged);
    for profile in [&build, &deploy] {
        assert_eq!(profile.verify(&two, now(), &mut budget()).unwrap_err(), Error::Form);
    }
    // A float `exp`, and a `cnf` key with another member.
    let mut float = entries(&payload);
    for (key, value) in &mut float {
        if *key == Value::Unsigned(4) {
            *value = Value::Float(1_800_003_600.0);
        }
    }
    let float = encoded(float);
    let mut member = entries(&payload);
    for (key, value) in &mut member {
        if *key == Value::Unsigned(8)
            && let Value::Map(cnf) = value
            && let Some((_, Value::Map(cose_key))) = cnf.first_mut()
        {
            cose_key.push((Value::Unsigned(2), Value::Bytes(b"key-1")));
        }
    }
    let member = encoded(member);
    // No tag, the CWT tag around the tag 18, and a header in the unprotected bucket.
    let untagged: fn(Value<'_>) -> Value<'_> = |parts| parts;
    let cwt: fn(Value<'_>) -> Value<'_> = |parts| Value::Tag(61, Box::new(Value::Tag(18, Box::new(parts))));
    let header = vec![(Value::Unsigned(3), Value::Text("application/cwt"))];
    for other in [
        sign1(&issuer, (&protected, vec![], &float), tagged),
        sign1(&issuer, (&protected, vec![], &member), tagged),
        sign1(&issuer, (&protected, vec![], &payload), untagged),
        sign1(&issuer, (&protected, vec![], &payload), cwt),
        sign1(&issuer, (&protected, header.clone(), &payload), tagged),
    ] {
        assert_eq!(build.verify(&other, now(), &mut budget()).unwrap_err(), Error::Form);
    }

    // A proof in another form refuses too: the holder key signs each one.
    let verified = build.verify(&credential, now(), &mut budget()).expect("credential");
    let challenge = [5; 32];
    let proof = prove(&holder, &credential, &challenge);
    let (proof_protected, proof_payload) = parts(&proof);
    let mut aud = entries(&proof_payload);
    for (key, value) in &mut aud {
        if *key == Value::Unsigned(3) {
            *value = Value::Array(vec![Value::Text("acme:build-api")]);
        }
    }
    let aud = encoded(aud);
    let check = |proof: &[u8]| verified.possession(proof, &challenge, now(), &mut budget());
    check(&sign1(&holder, (&proof_protected, vec![], &proof_payload), tagged)).expect("the control");
    assert_eq!(
        check(&sign1(&holder, (&proof_protected, vec![], &aud), tagged)).unwrap_err(),
        Error::Proof
    );
    for other in [
        sign1(&holder, (&proof_protected, vec![], &proof_payload), untagged),
        sign1(&holder, (&proof_protected, header, &proof_payload), tagged),
    ] {
        assert_eq!(check(&other).unwrap_err(), Error::Form);
    }
}
