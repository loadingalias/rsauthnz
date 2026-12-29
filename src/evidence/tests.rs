use alloc::vec;
use core::time::Duration;

use super::{Artifact, Backup, Binding, Evidence, EvidenceError, Method, Secret};
use crate::cbor;
use crate::credential::{Claims, Serial, Subject};
use crate::crypto::Algorithm;
use crate::id::{Agent, Human, Id, Principal, Workload};
use crate::limits::Limits;
use crate::store::driver::Stamp;
use crate::time::{Reading, ReadingSource};
use crate::transition::Key;

fn human() -> Principal {
    Principal::Human(Id::<Human>::new("acme", "u-17").unwrap())
}

fn time(bound: Option<Duration>) -> Reading {
    Reading::new(Duration::new(1_800_000_000, 250), bound, ReadingSource::Caller)
}

/// A verifier that claims phishing resistance for a recovery gets evidence without it, and a stored
/// form of a recovery with phishing resistance does not read. A passkey keeps the property.
#[test]
fn a_recovery_never_reports_phishing_resistance() {
    let recovery = Evidence::new(human(), Method::Recovery, time(None), true, true, None, None);
    assert!(recovery.recovery());
    assert!(!recovery.phishing_resistant());
    let passkey = Evidence::new(human(), Method::Passkey, time(None), true, true, None, None);
    assert!(passkey.phishing_resistant() && !passkey.recovery());

    let cbor::Value::Array(mut items) = recovery.to_cbor() else {
        panic!("evidence is an array");
    };
    items[5] = cbor::Value::Bool(true);
    assert_eq!(
        Evidence::from_cbor(&cbor::Value::Array(items)),
        Err(EvidenceError::Form)
    );
}

/// The evidence of a proof of possession of the credential of `subject`, whose claims start before
/// the proof and end after it.
fn possession(principal: Principal, subject: Subject) -> Evidence {
    let mut evidence = Evidence::new(
        principal,
        Method::KeyPossession,
        time(Some(Duration::from_secs(1))),
        false,
        false,
        None,
        Some(Algorithm::MlDsa65Ed25519),
    );
    let mut claims = Claims::new(
        Id::new("acme", "agents").unwrap(),
        Id::new("acme", "api").unwrap(),
        subject,
        Id::new("acme", "agent").unwrap(),
        Serial(Stamp { clock: 9, identity: 1 }),
        Duration::from_secs(1_800_003_600),
    );
    claims.not_before = Some(Duration::from_secs(1_799_999_000));
    evidence.artifact = Some(Artifact {
        claims,
        confirmation: Some([3; 32]),
        digest: [4; 32],
        end: Duration::from_secs(1_800_001_800),
        algorithm: Algorithm::MlDsa65EcdsaP256,
        issuer: [5; 32],
        secret: None,
    });
    evidence
}

/// The proof of possession of an agent.
fn signed() -> Evidence {
    possession(
        Principal::Agent(Id::<Agent>::new("acme", "u-17").unwrap()),
        Subject::Agent {
            agent: Id::new("acme", "u-17").unwrap(),
            owner: Id::new("acme", "alice").unwrap(),
            revision: Stamp { clock: 7, identity: 1 },
        },
    )
}

/// The evidence of a short secret of [`signed`], which ends after the credential.
fn short() -> Evidence {
    let secret = Secret {
        record: Key::new(b"secret").unwrap(),
        permissions: vec![(
            Id::new("acme", "repo-x").unwrap(),
            Id::new("acme", "repo.push").unwrap(),
        )],
    };
    signed().short(&secret, Duration::from_secs(1_800_004_000)).unwrap()
}

/// Evidence reads back from its encoded CBOR form with each fact: the kind of its subject, the time
/// with a known or an unknown bound, a measured reading of a PTP hardware clock or an NTP server with its
/// relative bound, each binding, the algorithm of a signature, each backup state of a passkey, the credential of
/// a proof of possession with the owner and the grant revision of an agent and the key that proved it, and the
/// permissions and the end of a short secret.
#[test]
fn evidence_reads_back_from_its_cbor_form() {
    let agent = Principal::Agent(Id::<Agent>::new("acme", "u-17").unwrap());
    let measured = |source, error| {
        let reading = Reading::measured(
            Duration::new(1_800_000_000, 250),
            Duration::from_micros(40),
            error,
            source,
        );
        Evidence::new(
            human(),
            Method::Passkey,
            reading,
            true,
            true,
            None,
            Some(Algorithm::MlDsa65),
        )
    };
    let passkey = |backup| {
        let mut evidence = Evidence::new(
            human(),
            Method::Passkey,
            time(Some(Duration::from_millis(20))),
            true,
            true,
            None,
            Some(Algorithm::MlDsa65),
        );
        evidence.backup = Some(backup);
        evidence
    };
    let cases = [
        passkey(Backup::SingleDevice),
        passkey(Backup::Eligible),
        passkey(Backup::BackedUp),
        measured(ReadingSource::PtpClock, Some(Duration::from_micros(100))),
        measured(ReadingSource::PtpClock, None),
        measured(ReadingSource::NtpServer, Some(Duration::from_millis(3))),
        Evidence::new(
            human(),
            Method::KeyPossession,
            time(None),
            false,
            false,
            Some(Binding::Device),
            Some(Algorithm::Es256),
        ),
        Evidence::new(
            agent,
            Method::KeyPossession,
            time(None),
            false,
            false,
            Some(Binding::Hardware),
            Some(Algorithm::MlDsa65EcdsaP256),
        ),
        Evidence::new(
            human(),
            Method::KeyPossession,
            time(None),
            false,
            false,
            None,
            Some(Algorithm::Rs256),
        ),
        Evidence::new(human(), Method::Provider, time(None), false, false, None, None),
        signed(),
        short(),
        possession(
            Principal::Workload(Id::<Workload>::new("acme", "runner-7").unwrap()),
            Subject::Workload(Id::new("acme", "runner-7").unwrap()),
        ),
    ];
    for evidence in cases {
        let encoded = cbor::encode(&evidence.to_cbor(), Limits::default()).unwrap();
        let value = cbor::decode(&encoded, crate::limits::Limits::default()).unwrap();
        assert_eq!(Evidence::from_cbor(&value), Ok(evidence));
    }
}

/// A stored short secret with the method of a signed request, or with no permissions, does not read. So no record of a
/// secret gives the authority of a signature.
#[test]
fn a_stored_short_secret_never_reads_as_a_signed_request() {
    let (signed, short) = (signed(), short());
    let (cbor::Value::Array(mut request), cbor::Value::Array(mut secret)) = (signed.to_cbor(), short.to_cbor()) else {
        panic!("evidence is an array");
    };
    core::mem::swap(&mut request[2], &mut secret[2]);
    for items in [request, secret] {
        assert_eq!(
            Evidence::from_cbor(&cbor::Value::Array(items)),
            Err(EvidenceError::Form)
        );
    }
}

/// A form that another version wrote does not read as this one: a form with no name, and a form of another name with the
/// same items, such as the seventh form, which had no short secret in its artifact.
#[test]
fn a_stored_form_of_another_version_refuses() {
    let evidence = Evidence::new(human(), Method::Passkey, time(None), true, true, None, None);
    let cbor::Value::Array(items) = evidence.to_cbor() else {
        panic!("evidence is an array");
    };
    assert_eq!(items[0], cbor::Value::Text("rsauthnz.evidence.8"));
    let unnamed = cbor::Value::Array(items[1..].to_vec());
    assert_eq!(Evidence::from_cbor(&unnamed), Err(EvidenceError::Form));
    let mut renamed = items;
    renamed[0] = cbor::Value::Text("rsauthnz.evidence.7");
    assert_eq!(
        Evidence::from_cbor(&cbor::Value::Array(renamed)),
        Err(EvidenceError::Form)
    );
}
