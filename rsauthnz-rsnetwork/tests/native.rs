//! A native agent signs once on a real TLS connection. The verifier owns each challenge and derives on its own end.

#[path = "../../tests/support/credential.rs"]
mod fixture;
#[path = "support/quic.rs"]
mod quic;
#[path = "support/transport.rs"]
mod transport;

use core::time::Duration;
use std::assert_matches;

use quic::QuicPair;
use rsauthnz::cose::{self, TrustedKey};
use rsauthnz::credential::{self, Claims, Serial, Subject, Verified};
use rsauthnz::crypto::Authentication;
use rsauthnz::id::{Id, Purpose};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::session_binding::{Challenge, Connection, Error, KeyExchange, PeerAuthentication, to_be_signed};
use rsauthnz::store::driver::Stamp;
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_rsnetwork::{Quic, Tls};
use rscrypto::auth::MlDsa65EcdsaP256SecretKey;
use rscrypto::{ChaCha20Rng, HkdfSha256, Sha256};
use rsnetwork::body::Outcome;
use rsnetwork::buffer::Lease;
use rsnetwork::tls::{Closure, KeyExchangeProfile};
use transport::{Pair, VALID, now, read};

fn at(seconds: u64) -> Reading {
    Reading::new(
        Duration::from_secs(seconds),
        Some(Duration::ZERO),
        ReadingSource::Caller,
    )
}

fn budget() -> SignatureBudget {
    SignatureBudget::new(&Limits::default())
}

fn profile() -> Id<Purpose> {
    Id::new("example", "payments").expect("profile")
}

fn challenge(random: &mut ChaCha20Rng) -> Challenge<'static> {
    Challenge::new(profile(), Duration::from_secs(VALID + 60), random)
}

struct Agent {
    bytes: Vec<u8>,
    key: TrustedKey,
    secret: MlDsa65EcdsaP256SecretKey,
    issuer: credential::Profile,
}

impl Agent {
    fn new(serial: u64, holder: u8) -> Self {
        let (public, secret) = fixture::keypair(holder);
        let claims = Claims::new(
            Id::new("example", "issuer").expect("issuer"),
            Id::new("example", "bank").expect("audience"),
            Subject::Agent {
                agent: Id::new("example", &format!("agent-{holder}")).expect("agent"),
                owner: Id::new("example", "alice").expect("owner"),
                revision: Stamp { clock: 1, identity: 1 },
            },
            rsauthnz::grant::purpose(),
            Serial(Stamp {
                clock: serial,
                identity: 1,
            }),
            Duration::from_secs(VALID + 300),
        );
        let bytes = fixture::issued(&claims, &public, at(VALID));
        let issuer = credential::Profile::new(
            fixture::trusted(&fixture::keypair(1).0),
            claims.issuer,
            claims.audience,
            claims.purpose,
            Limits::default(),
        )
        .expect("issuer profile");
        Self {
            bytes,
            key: fixture::trusted(&public),
            secret,
            issuer,
        }
    }

    fn verified(&self) -> Verified<'_, '_> {
        self.issuer
            .verify(&self.bytes, at(VALID), &mut budget())
            .expect("verified credential")
    }

    fn sign(&self, input: &[u8; 32]) -> Vec<u8> {
        self.secret
            .sign_deterministic(input, &[])
            .expect("agent signature")
            .as_bytes()
            .to_vec()
    }

    fn proof(&self, connection: &impl Connection, instance: &[u8; 32]) -> Vec<u8> {
        self.sign(&to_be_signed(connection, &profile(), instance, &self.bytes, &self.key).expect("regular exporter"))
    }
}

#[test]
fn a_complete_proof_verifies_after_the_peer_alert_and_the_client_reads_the_reply() {
    let agent = Agent::new(1, 2);
    let mut rng = ChaCha20Rng::from_seed([33; 32]);
    for (complete, seconds) in [(true, VALID), (false, VALID), (true, VALID + 60)] {
        let mut pair = Pair::new(1, KeyExchangeProfile::Strict);
        let expected = challenge(&mut rng);
        assert_eq!(
            Tls(&pair.client).export(expected.instance()).err(),
            Some(Error::Unavailable)
        );
        pair.drive();
        pair.server
            .write(&Lease::from(expected.instance().to_vec()), now())
            .unwrap();
        pair.drive();
        let (nonce, end) = read(&mut pair.client);
        assert_matches!(end, None);
        let mut proof = agent.proof(&Tls(&pair.client), nonce.as_slice().try_into().unwrap());
        if !complete {
            proof.pop().expect("a complete proof");
        }
        pair.client.write(&Lease::from(proof), now()).unwrap();
        pair.client.finish(now()).unwrap();
        pair.drive();
        let (received, end) = read(&mut pair.server);
        assert_matches!(end, Some(Outcome::Complete(None)));
        assert_eq!(pair.server.closure(), Some(Closure::Notified));
        let result = expected.verify(
            &Tls(&pair.server),
            &agent.verified(),
            &received,
            at(seconds),
            &mut budget(),
        );
        let reply: &[u8] = if !complete {
            assert_matches!(
                result,
                Err(Error::Credential(credential::Error::Cose(cose::Error::Signature)))
            );
            b"refused".as_slice()
        } else if seconds == VALID + 60 {
            assert_matches!(result, Err(Error::Expired));
            b"refused"
        } else {
            let session = result.expect("complete proof before the deadline");
            assert_eq!(session.evidence().authentication(), Some(Authentication::Hybrid));
            assert_eq!(
                session.evidence().subject(),
                &agent.verified().claims().subject.principal()
            );
            assert_eq!(session.negotiated().exchange, KeyExchange::X25519MlKem768);
            assert_eq!(session.negotiated().peer, None);
            b"verified"
        };
        pair.server.write(&Lease::from(reply.to_vec()), now()).unwrap();
        pair.server.finish(now()).unwrap();
        pair.drive();
        let (received, end) = read(&mut pair.client);
        assert_eq!(received, reply);
        assert_matches!(end, Some(Outcome::Complete(None)));
    }
}

#[test]
fn an_initial_proof_cannot_renew_the_same_connection() {
    let agent = Agent::new(1, 2);
    let mut rng = ChaCha20Rng::from_seed([10; 32]);
    let mut pair = Pair::new(2, KeyExchangeProfile::Strict);
    pair.drive();
    let initial = challenge(&mut rng);
    let next = challenge(&mut rng);
    let statement = |expected: &Challenge| {
        to_be_signed(
            &Tls(&pair.client),
            &profile(),
            expected.instance(),
            &agent.bytes,
            &agent.key,
        )
        .unwrap()
    };
    let first = statement(&initial);
    assert!(
        first != statement(&next),
        "renewal must change the signed bytes on the same connection"
    );
    let proof = agent.sign(&first);
    let verify = |instance: Challenge, proof: &[u8]| {
        instance.verify(&Tls(&pair.server), &agent.verified(), proof, at(VALID), &mut budget())
    };
    let session = verify(initial, &proof).expect("initial authentication");
    assert_matches!(
        verify(session.renewal(Duration::from_secs(VALID + 60), &mut rng), &proof),
        Err(Error::Credential(credential::Error::Cose(cose::Error::Signature)))
    );
    let renewal = session.renewal(Duration::from_secs(VALID + 60), &mut rng);
    let renewed = agent.proof(&Tls(&pair.client), renewal.instance());
    verify(renewal, &renewed).expect("fresh renewal");
    let other = Agent::new(2, 3);
    let renewal = session.renewal(Duration::from_secs(VALID + 60), &mut rng);
    let proof = other.proof(&Tls(&pair.client), renewal.instance());
    assert_matches!(
        renewal.verify(&Tls(&pair.server), &other.verified(), &proof, at(VALID), &mut budget()),
        Err(Error::Profile)
    );
}

#[test]
fn the_proof_binds_the_artifact_key_profile_and_connection() {
    let agent = Agent::new(1, 2);
    let reissued = Agent::new(2, 2);
    let other_key = Agent::new(3, 3);
    let mut rng = ChaCha20Rng::from_seed([11; 32]);
    let mut pair = Pair::new(3, KeyExchangeProfile::Strict);
    let mut other = Pair::new(4, KeyExchangeProfile::Strict);
    pair.drive();
    other.drive();
    let client = Tls(&pair.client);
    assert_eq!(
        client.export(&[0; 32]).unwrap().0.peer,
        Some(PeerAuthentication::EcdsaP256)
    );
    let local = profile();
    let another = Id::new("example", "other").unwrap();
    for (conn, name, bytes, key, signer) in [
        (&client, &local, &reissued.bytes, &agent.key, &agent),
        (&client, &local, &agent.bytes, &other_key.key, &agent),
        (&client, &local, &agent.bytes, &agent.key, &other_key),
        (&client, &another, &agent.bytes, &agent.key, &agent),
        (&Tls(&other.client), &local, &agent.bytes, &agent.key, &agent),
    ] {
        let expected = challenge(&mut rng);
        let input = to_be_signed(conn, name, expected.instance(), bytes, key).unwrap();
        let check = expected.verify(
            &Tls(&pair.server),
            &agent.verified(),
            &signer.sign(&input),
            at(VALID),
            &mut budget(),
        );
        assert_matches!(
            check,
            Err(Error::Credential(credential::Error::Cose(cose::Error::Signature)))
        );
    }
    let mut classical = Pair::new(5, KeyExchangeProfile::Classical);
    classical.drive();
    assert_matches!(
        to_be_signed(&Tls(&classical.client), &local, &[1; 32], &agent.bytes, &agent.key),
        Err(Error::Profile)
    );
}

/// TLS 1.3 HKDF-Expand-Label with SHA-256 and a 32-byte output, as RFC 8446 section 7.1 defines it.
fn expand(secret: &[u8; 32], label: &[u8], hash: &[u8; 32]) -> [u8; 32] {
    let size = u8::try_from(6 + label.len()).expect("test label");
    let info = [&[0, 32, size][..], b"tls13 ", label, &[32], hash].concat();
    HkdfSha256::from_prk(secret).expand_array(&info).expect("32 bytes")
}

#[test]
fn an_independently_signed_regular_exporter_proof_verifies_and_an_early_exporter_proof_refuses() {
    // RFC 8448 section 4, the published "tls13 e exp master" of its resumed 0-RTT handshake.
    const EARLY: [u8; 32] = [
        0xb2, 0x02, 0x68, 0x66, 0x61, 0x09, 0x37, 0xd7, 0x42, 0x3e, 0x5b, 0xe9, 0x08, 0x62, 0xcc, 0xf2, 0x4c, 0x0e,
        0x60, 0x91, 0x18, 0x6d, 0x34, 0xf8, 0x12, 0x08, 0x9f, 0xf5, 0xbe, 0x2e, 0xf7, 0xdf,
    ];
    const LABEL: &[u8] = b"EXPERIMENTAL-rsauthnz-native-session-v1";
    let agent = Agent::new(1, 2);
    let mut rng = ChaCha20Rng::from_seed([12; 32]);
    let mut pair = Pair::new(6, KeyExchangeProfile::Strict);
    pair.drive();
    for early in [false, true] {
        let expected = challenge(&mut rng);
        let context = Sha256::digest(
            &[
                &b"rsauthnz.native.context.1\0"[..],
                &Sha256::digest(&agent.bytes),
                agent.key.kid(),
                expected.instance(),
                b"example:payments",
            ]
            .concat(),
        );
        let mut material = [0; 32];
        if early {
            let derived = expand(&EARLY, LABEL, &Sha256::digest(b""));
            material = expand(&derived, b"exporter", &Sha256::digest(&context));
        } else {
            pair.client.export(LABEL, &context, &mut material).unwrap();
        }
        let statement = Sha256::digest(&[&b"rsauthnz.native.proof.1\0"[..], &context, &material].concat());
        let proof = agent.sign(&statement);
        let checked = expected.verify(&Tls(&pair.server), &agent.verified(), &proof, at(VALID), &mut budget());
        if early {
            assert_matches!(
                checked,
                Err(Error::Credential(credential::Error::Cose(cose::Error::Signature)))
            );
        } else {
            checked.expect("independent wire transcript on the same connection");
        }
    }
}

/// Contract: on a real QUIC connection, no proof derives before the handshake. After it, a proof for the instance of
/// the server verifies, and a proof that the agent made on another QUIC connection refuses. A closed connection derives
/// nothing.
#[test]
fn a_quic_proof_verifies_for_its_instance_and_a_proof_from_another_connection_refuses() {
    let agent = Agent::new(1, 2);
    let mut rng = ChaCha20Rng::from_seed([44; 32]);
    let (mut first, mut second) = (QuicPair::new(3), QuicPair::new(4));
    let early = challenge(&mut rng);
    assert_eq!(
        to_be_signed(
            &Quic(&first.client),
            &profile(),
            early.instance(),
            &agent.bytes,
            &agent.key
        )
        .err(),
        Some(Error::Unavailable)
    );
    first.drive();
    second.drive();

    let expected = challenge(&mut rng);
    let elsewhere = agent.proof(&Quic(&second.client), expected.instance());
    let refused = expected.verify(
        &Quic(first.server()),
        &agent.verified(),
        &elsewhere,
        at(VALID),
        &mut budget(),
    );
    assert_matches!(
        refused,
        Err(Error::Credential(credential::Error::Cose(cose::Error::Signature)))
    );

    let expected = challenge(&mut rng);
    let proof = agent.proof(&Quic(&first.client), expected.instance());
    let session = expected.verify(
        &Quic(first.server()),
        &agent.verified(),
        &proof,
        at(VALID),
        &mut budget(),
    );
    let session = session.expect("a proof for this instance on this connection");
    assert_eq!(session.negotiated().exchange, KeyExchange::X25519MlKem768);

    first.client.close(0, now()).expect("a close");
    let closed = challenge(&mut rng);
    assert_eq!(
        to_be_signed(
            &Quic(&first.client),
            &profile(),
            closed.instance(),
            &agent.bytes,
            &agent.key
        )
        .err(),
        Some(Error::Closed)
    );
}
