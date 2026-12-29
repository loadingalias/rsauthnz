//! The rotation of the issuer key with two servers on one store: a routine rotation serves each artifact until
//! its end, an emergency rotation refuses each artifact of each earlier key at the next check, and each server learns a
//! new key at its next issuance or unknown `kid`. A thief of an earlier key signs nothing that verifies.

use rsauthnz::auth::issuer::Rotation;
use rsauthnz::id::Purpose;
use rsauthnz::local::CLI_LIFETIME;
use rsauthnz::session_binding::{
    self, Challenge, Connection, KeyExchange, Material, Negotiated, Session, to_be_signed,
};
use rsauthnz::transition::Recovery;

use super::*;

/// The lead of the routine rotations of these tests: within the grant of an hour.
const LEAD: Duration = Duration::from_secs(60);

/// A site with a server beside it on the same store and the same custody, and the artifacts of the old key: the
/// browser of the owner, the agent key, its agent and credential, a bearer token, and a CLI with its credential.
struct World {
    site: Site,
    peer: Site,
    browser: Browser,
    key: AgentKey,
    agent: String,
    credential: Vec<u8>,
    token: String,
    cli: (CliId, AgentKey, Vec<u8>),
}

impl World {
    fn new(name: &str) -> Self {
        let site = Site::new(name);
        let peer = site.peer(2, |build| build);
        // Each signature of an agent comes after the replay floor of the start of the peer.
        site.advance(60);
        let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
        let key = AgentKey::new(9);
        let (agent, credential) = site.granted(
            &mut browser,
            &key,
            r#"{"resource":"test:doc-1","action":"test:doc.read"}"#,
        );
        let token = site.bearer(&mut browser, MCP);
        let laptop = AgentKey::new(11);
        let (cli, cli_credential) = site.cli(&browser, &laptop);
        Self {
            site,
            peer,
            browser,
            key,
            agent,
            credential,
            token,
            cli: (cli, laptop, cli_credential),
        }
    }

    /// The rotation `rotation` by the owner at the site.
    fn rotate(&self, rotation: Rotation) -> Result<(), auth::Error<memory::Error>> {
        ready(
            self.site
                .routes
                .auth()
                .rotate_issuer(&access(&self.site, &self.browser), rotation),
        )
    }

    /// The request of the agent with `credential` and a nonce of the byte `nonce` at `server`.
    fn signed(&self, server: &Site, credential: &[u8], nonce: u8) -> Result<(), ProblemKind> {
        let request = Request::get("https://app.example/docs/doc-1")
            .body(Vec::new())
            .expect("a request");
        server.agent(&server.signed(&self.key, credential, request, nonce))
    }

    /// A new credential of the agent from `server`.
    fn reissue(&self, server: &Site, nonce: u8) -> Vec<u8> {
        let (status, released) = server.credential(&self.key, &self.agent, nonce);
        assert_eq!(status, StatusCode::OK, "{released}");
        decoded(member(&released, "credential"))
    }

    /// The bearer token as a thief signs it again now, for ten more minutes, with the key that the custody of the site
    /// made for the rotation `rotation`, or with the first key for 0.
    fn forged(&self, rotation: u8) -> String {
        let custody = FileCustody::open(&self.site.dir, Isolation::User).expect("the custody");
        let mut random = ChaCha20Rng::from_seed([7; 32]);
        let mut id = auth::issuer_key(RP_ID).to_bytes();
        id[15] = id[15].wrapping_add(rotation);
        let key = custody.key(KeyId::from_bytes(id), Algorithm::default(), &mut random);
        let key = ready(key).expect("the key of the rotation");
        let kid = *key.trusted().expect("a composite key").kid();

        let (token, now) = (decoded(&self.token), self.site.now().estimate().as_secs());
        let (protected, claims) = parts(&token);
        let [end, now] = [now + 600, now].map(Value::Unsigned);
        let protected = changed(protected, &[(4, Value::Bytes(&kid))]);
        let claims = changed(claims, &[(4, end), (5, now.clone()), (6, now)]);
        let [protected, claims] = [&protected, &claims].map(|part| Value::Bytes(part));
        let empty = Value::Bytes(&[]);
        let signed = vec![Value::Text("Signature1"), protected.clone(), empty, claims.clone()];
        let signed = encoded(&Value::Array(signed));
        let signature = ready(custody.sign(&key, key.algorithm(), &signed, &mut random)).expect("a signature");
        let token = vec![protected, Value::Map(Vec::new()), claims, Value::Bytes(&signature)];
        base64url(&encoded(&Value::Tag(18, Box::new(Value::Array(token)))))
    }

    /// The call of the CLI with its credential of the old key at `server`.
    fn call(&self, server: &Site) -> Result<(), auth::Error<memory::Error>> {
        let (cli, laptop, credential) = &self.cli;
        server.call(cli, laptop, credential)
    }

    /// The site after the loss of both its keys, with new keys in the custody of the directory of `name`. First, a start
    /// with that custody refuses and names the operation.
    fn replaced(&self, name: &str) -> Site {
        let dir = directory(name);
        std::fs::create_dir(&dir).expect("a directory");
        let custody = Arc::new(FileCustody::open(&dir, Isolation::User).expect("a custody"));
        let (store, clock) = (self.site.routes.auth().store(), clock(&self.site.seconds));
        let build = |seed| builder(seed, Arc::clone(&custody));
        let refused = ready(build(3).build(store.clone(), &*custody, clock.clone())).map(drop);
        let refused = refused.expect_err("a start with another custody").to_string();
        assert!(refused.contains("`Builder::replace_lost_keys`"), "{refused}");
        let auth = ready(build(4).replace_lost_keys(store, &*custody, clock));
        // Each signature of an agent comes after the replay floor of the start.
        self.site.advance(60);
        Site {
            routes: Routes::new(auth.expect("the site with new keys")).expect("the routes"),
            seconds: Arc::clone(&self.site.seconds),
            dir,
        }
    }
}

fn encoded(value: &Value<'_>) -> Vec<u8> {
    cbor::encode(value, Limits::default()).expect("an encoding")
}

/// The members of the encoded map `map`.
fn members(map: &[u8]) -> Vec<(Value<'_>, Value<'_>)> {
    match cbor::decode(map, Limits::default()) {
        Ok(Value::Map(members)) => members,
        _ => panic!("a map"),
    }
}

/// The encoded map `map` with the values `values` at their labels.
fn changed(map: &[u8], values: &[(u64, Value<'_>)]) -> Vec<u8> {
    let mut members = members(map);
    for (label, value) in &mut members {
        if let Some((_, new)) = values.iter().find(|(named, _)| *label == Value::Unsigned(*named)) {
            *value = new.clone();
        }
    }
    encoded(&Value::Map(members))
}

/// The protected bucket and the payload of the `COSE_Sign1` artifact `artifact`.
fn parts(artifact: &[u8]) -> (&[u8], &[u8]) {
    if let Ok(Value::Tag(18, item)) = cbor::decode(artifact, Limits::default())
        && let Value::Array(items) = *item
        && let [Value::Bytes(protected), _, Value::Bytes(payload), _] = *items
    {
        return (protected, payload);
    }
    panic!("a COSE_Sign1 artifact")
}

/// The `kid` of the protected bucket of the credential `credential`.
fn kid(credential: &[u8]) -> Vec<u8> {
    let kid = members(parts(credential).0)
        .into_iter()
        .find_map(|member| match member {
            (Value::Unsigned(4), Value::Bytes(kid)) => Some(kid.to_vec()),
            _ => None,
        });
    kid.expect("the kid of a credential")
}

/// Contract: after a routine rotation, the new key signs only after its lead, and each server issues with it then. A
/// server that meets the new key first reads the record and accepts it. Each credential and token of the old key serves
/// at each server until its own end.
#[test]
fn a_routine_rotation_serves_each_artifact_of_the_old_key_and_the_new_key_signs_after_its_lead() {
    let world = World::new("rotation-routine");
    let old = kid(&world.credential);
    assert_eq!(world.rotate(Rotation::Routine { lead: LEAD }), Ok(()));
    assert_eq!(
        kid(&world.reissue(&world.peer, 2)),
        old,
        "the old key signs during the lead"
    );

    world.site.advance(LEAD.as_secs() + 2);
    let new = world.reissue(&world.site, 3);
    assert_ne!(kid(&new), old, "the new key signs after the lead");
    assert_eq!(world.signed(&world.peer, &new, 4), Ok(()), "the peer loads the new key");
    assert_eq!(kid(&world.reissue(&world.peer, 8)), kid(&new));
    for (server, nonce) in [(&world.site, 6), (&world.peer, 7)] {
        assert_eq!(world.signed(server, &world.credential, nonce), Ok(()));
        assert_eq!(server.agent(&bearing(&world.token)), Ok(()));
    }
    // The call helper has one operation, so the CLI calls once.
    assert_eq!(world.call(&world.peer), Ok(()));
}

/// Contract: one hour after the start of the new key, each artifact of the old key ended, so a thief of the old key signs
/// no token that verifies. It is the same at a server that read the rotation before that start and issues nothing.
#[test]
fn an_old_key_that_leaks_an_hour_after_a_routine_rotation_signs_no_token_that_verifies() {
    let world = World::new("rotation-leak");
    assert_eq!(world.rotate(Rotation::Routine { lead: LEAD }), Ok(()));
    world.reissue(&world.peer, 2);
    let verifies = || {
        let forged = world.forged(0);
        [&world.site, &world.peer].map(|server| ready(server.routes.auth().bearer_agent(&forged)).is_ok())
    };
    world.site.advance(LEAD.as_secs() + 2);
    assert_eq!(
        verifies(),
        [true, true],
        "the old key is trusted for its last artifacts"
    );
    world.site.advance(3_600);
    assert_eq!(verifies(), [false, false]);
}

/// A connection of a test after a complete hybrid handshake: its exporter gives the same material to each end.
struct Exporter;

impl Connection for Exporter {
    fn export(&self, _: &[u8; 32]) -> Result<(Negotiated, Material), session_binding::Error> {
        let material = Material::try_fill_with(|out| {
            out.fill(7);
            Ok::<_, session_binding::Error>(())
        })?;
        let negotiated = Negotiated {
            exchange: KeyExchange::X25519MlKem768,
            peer: None,
        };
        Ok((negotiated, material))
    }
}

impl Site {
    /// The native session of the agent with `key` and `credential` at this server.
    pub(super) fn native(&self, key: &AgentKey, credential: &[u8]) -> Session {
        let (profile, auth) = (id::<Purpose>("test:native"), self.routes.auth());
        let until = self.now().estimate() + Duration::from_secs(60);
        let challenge = Challenge::new(profile.clone(), until, &mut ChaCha20Rng::from_seed([5; 32]));
        let input = to_be_signed(&Exporter, &profile, challenge.instance(), credential, &key.trusted());
        let proof = key.sign(&input.expect("the input of the proof"));
        ready(auth.native_session(challenge, &Exporter, credential, &proof)).expect("a session")
    }
}

/// Contract: after a routine rotation, a server that has not read the new record opens the native session of an agent
/// with a credential of the new key: it reads the record once, accepts the key, and checks the action of the session.
#[test]
fn a_server_that_has_not_read_a_rotation_opens_a_native_session_with_a_credential_of_the_new_key() {
    let world = World::new("rotation-native");
    assert_eq!(world.rotate(Rotation::Routine { lead: LEAD }), Ok(()));
    world.site.advance(LEAD.as_secs() + 2);
    let new = world.reissue(&world.site, 3);
    assert_ne!(kid(&new), kid(&world.credential), "the new key signs after the lead");
    let session = world.peer.native(&world.key, &new);
    let (action, resource) = (id::<Action>("test:doc.read"), id::<Resource>("test:doc-1"));
    let auth = world.peer.routes.auth();
    ready(auth.agent(session.evidence(), &[(&action, &resource)])).unwrap();
}

/// Contract: a thief of the custody has each key of the site. After an emergency rotation through the route set, each
/// server refuses a bearer token and an agent credential of each of them at its next check, with no reload: of the first
/// key, of the key that signed, and of a next key that the peer already trusts. A CLI binding holds the bytes of its
/// credential from before the time of compromise, so it serves. The agent gets a new credential of the new key with no
/// person, and the custody no longer holds an earlier key.
#[test]
fn an_emergency_rotation_refuses_each_unpinned_artifact_of_each_earlier_key_at_each_server() {
    let world = World::new("rotation-emergency");
    // The policy permits a rotation for 30 s after the sign-in.
    let lead = Duration::from_secs(10);
    assert_eq!(world.rotate(Rotation::Routine { lead }), Ok(()));
    world.site.advance(lead.as_secs() + 2);
    assert_eq!(world.rotate(Rotation::Routine { lead: LEAD }), Ok(()));
    let second = world.reissue(&world.peer, 4);
    assert_ne!(kid(&second), kid(&world.credential));
    let tokens = [&world.token, &world.forged(2)].map(|token| bearing(token));
    for token in &tokens {
        assert_eq!(world.peer.agent(token), Ok(()));
    }
    world.site.advance(1);
    let compromise = world.site.now().estimate().as_secs();
    let body = format!(r#"{{"rotation":"emergency","compromise":"{compromise}"}}"#);
    let mut browser = Browser(world.browser.0.clone());
    world.site.post(&mut browser, "/issuer/rotate", body.as_bytes());

    // Each request has its own nonce, so no replay record refuses it.
    for (server, nonces) in [(&world.peer, [1, 5]), (&world.site, [9, 6])] {
        for token in &tokens {
            assert_eq!(server.agent(token), Err(ProblemKind::Unauthorized { token: true }));
        }
        for (credential, nonce) in [&world.credential, &second].into_iter().zip(nonces) {
            assert_eq!(
                world.signed(server, credential, nonce),
                Err(ProblemKind::Recovery(Recovery::Refuse))
            );
        }
    }
    assert_eq!(world.call(&world.peer), Ok(()), "the CLI binding pins its credential");
    let new = world.reissue(&world.peer, 2);
    assert_ne!(kid(&new), kid(&world.credential));
    assert_eq!(world.signed(&world.site, &new, 3), Ok(()));
    let items = std::fs::read_dir(&world.site.dir).expect("the custody").count();
    assert_eq!(items, 2, "the site secret and the new key");
}

/// Contract: a restore from a snapshot before an emergency rotation keeps the new key. A server that starts on the
/// restored store refuses a credential of the replaced key, and issues with the new key.
#[test]
fn a_restore_from_before_an_emergency_rotation_keeps_the_new_key() {
    let world = World::new("rotation-restore");
    let snapshot = world.site.routes.auth().store().snapshot();
    world.site.advance(1);
    let compromise = world.site.now().estimate().as_secs();
    let body = format!(r#"{{"rotation":"emergency","compromise":"{compromise}"}}"#);
    let mut browser = Browser(world.browser.0.clone());
    world.site.post(&mut browser, "/issuer/rotate", body.as_bytes());

    let restored = world.site.restored(&snapshot, |build| build);
    // Each signature of an agent comes after the replay floor of the start of the restored server.
    world.site.advance(60);
    assert_eq!(
        world.signed(&restored, &world.credential, 1),
        Err(ProblemKind::Recovery(Recovery::Refuse))
    );
    let new = world.reissue(&restored, 2);
    assert_ne!(kid(&new), kid(&world.credential));
    assert_eq!(world.signed(&restored, &new, 3), Ok(()));
}

/// Contract: a rotation whose commit response is lost resolves through the lookup of its outcome, and the record holds
/// one new key: the next routine rotation refuses until that key starts.
#[test]
fn a_rotation_with_a_lost_response_commits_one_new_key() {
    let world = World::new("rotation-lost");
    world.site.routes.auth().store().inject_application(Fault::LostResponse);
    assert_eq!(world.rotate(Rotation::Routine { lead: LEAD }), Ok(()));
    let start = world.site.now().latest().expect("a bound") + LEAD;
    let start = Duration::from_secs(start.as_secs() + u64::from(start.subsec_nanos() > 0));
    assert_eq!(
        world.rotate(Rotation::Routine { lead: LEAD }),
        Err(auth::Error::Rotation(start))
    );
}

/// Contract: a flood of artifacts with unknown `kid` values reads the issuer record at most once in each second at a
/// server: a new key that a peer committed in the same second refuses until the next second.
#[test]
fn unknown_kid_values_read_the_issuer_record_at_most_once_each_second() {
    let world = World::new("rotation-flood");
    let forged = AgentKey::new(21);
    let mut flood = world.credential.clone();
    // A changed byte of the signature leaves the `kid`; another key of the composite gives another `kid`.
    let protected = rsauthnz::cose::TrustedKey::kid(&forged.trusted()).to_vec();
    let at = flood
        .windows(32)
        .position(|window| window == kid(&world.credential))
        .expect("the kid");
    flood[at..at + 32].copy_from_slice(&protected);
    assert!(world.signed(&world.peer, &flood, 1).is_err(), "an unknown key refuses");
    assert_eq!(
        world.rotate(Rotation::Emergency {
            compromise: Duration::ZERO
        }),
        Ok(())
    );
    let new = world.reissue(&world.site, 2);
    for nonce in 3..53 {
        assert!(
            world.signed(&world.peer, &new, nonce).is_err(),
            "no read of the record in this second"
        );
    }
    world.site.advance(1);
    assert_eq!(world.signed(&world.peer, &new, 53), Ok(()));
}

/// Contract: a move carries the next key of a routine rotation, so the destination signs with it from its start.
#[test]
fn a_move_before_the_start_of_the_next_key_carries_that_key() {
    let world = World::new("rotation-move-source");
    let lead = Duration::from_secs(600);
    assert_eq!(world.rotate(Rotation::Routine { lead }), Ok(()));
    let custody = |dir: &std::path::Path| FileCustody::open(dir, Isolation::User).expect("a custody");
    let moved = world.site.moved("rotation-move", custody, |build| build);
    moved.advance(lead.as_secs());
    let new = world.reissue(&moved, 2);
    assert_ne!(kid(&new), kid(&world.credential));
    assert_eq!(world.signed(&moved, &new, 3), Ok(()));
}

/// Contract: after the loss of the site secret and the issuer keys, the site starts again with new keys. The passkey, the
/// session, the recovery code, and the CLI of a person work as before, and the agent gets a new credential with no person.
/// The finder of the lost keys has none of that: a token and an agent credential of each lost key refuse.
#[test]
fn a_site_starts_again_after_the_loss_of_its_keys() {
    let mut world = World::new("keys-lost");
    let code = world.site.recovery_code(&mut world.browser);
    assert_eq!(world.rotate(Rotation::Routine { lead: LEAD }), Ok(()));
    world.site.advance(LEAD.as_secs() + 2);
    let second = world.reissue(&world.site, 4);
    let site = world.replaced("keys-replaced");
    let (status, session) = site.send(&mut world.browser, "GET", "/session", b"");
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(world.call(&site), Ok(()));
    let token = bearing(&world.token);
    assert_eq!(site.agent(&token), Err(ProblemKind::Unauthorized { token: true }));
    for (credential, nonce) in [(&world.credential, 1), (&second, 3)] {
        assert_eq!(
            world.signed(&site, credential, nonce),
            Err(ProblemKind::Recovery(Recovery::Refuse))
        );
    }
    let new = world.reissue(&site, 6);
    assert_ne!(kid(&new), kid(&world.credential));
    assert_eq!(world.signed(&site, &new, 2), Ok(()));
    let handle = site.handle("alice");
    site.sign_in(
        &mut Browser::default(),
        &Passkey::new(Algorithm::Ed25519, -8, 1),
        handle,
    );
    let recovery = format!(r#"{{"name":"alice","code":"{code}"}}"#);
    site.post(&mut Browser::default(), "/recover/options", recovery.as_bytes());
}

/// Contract: a routine rotation keeps one place of the record for an emergency rotation, and at the bound it names the
/// earliest end of a key of the record. Then an emergency rotation takes the last place. A site that then loses its keys
/// starts again at once: the first key leaves the record.
#[test]
fn a_rotation_at_the_bound_of_the_record_names_the_earliest_free_place() {
    let world = World::new("rotation-bound");
    let lead = Duration::from_secs(1);
    // The first rotation ends the first key one CLI lifetime after the start of the second key.
    let earliest = world.site.now().latest().expect("a bound") + lead + CLI_LIFETIME;
    for _ in 0..rsauthnz::retire::KEYS_MAX - 2 {
        assert_eq!(world.rotate(Rotation::Routine { lead }), Ok(()));
        world.site.advance(3);
    }
    assert_eq!(
        world.rotate(Rotation::Routine { lead }),
        Err(auth::Error::Rotation(earliest))
    );
    let compromise = world.site.now().estimate();
    assert_eq!(world.rotate(Rotation::Emergency { compromise }), Ok(()));
    assert!(matches!(
        world.rotate(Rotation::Emergency { compromise }),
        Err(auth::Error::Rotation(_))
    ));
    world.replaced("rotation-bound-lost");
}

/// Contract: a site whose issuer key is in the Secure Enclave of this Mac rotates it with a routine rotation. The
/// enclave makes the new key, which signs after the lead, and the credential of the old key still serves.
#[cfg(target_os = "macos")]
#[test]
fn an_issuer_key_in_the_secure_enclave_rotates() {
    let enclave = std::env::temp_dir().join(format!("rsauthnz-http-enclave-rotation-{}", std::process::id()));
    std::fs::create_dir(&enclave).expect("a directory");
    let enclave = core::mem::DropGuard::new(enclave, |dir| {
        std::fs::remove_dir_all(dir).expect("remove test custody")
    });
    let custody =
        rsauthnz::custody::EnclaveCustody::open(&*enclave, Isolation::User).expect("a custody of the enclave");
    let site = Site::with("enclave-rotated", |build| build.issuer(custody));
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let key = AgentKey::new(9);
    let (agent, old) = site.granted(
        &mut browser,
        &key,
        r#"{"resource":"test:doc-1","action":"test:doc.read"}"#,
    );
    let rotation = Rotation::Routine { lead: LEAD };
    assert_eq!(
        ready(site.routes.auth().rotate_issuer(&access(&site, &browser), rotation)),
        Ok(())
    );
    site.advance(LEAD.as_secs() + 2);
    let (status, released) = site.credential(&key, &agent, 6);
    assert_eq!(status, StatusCode::OK, "{released}");
    let new = decoded(member(&released, "credential"));
    assert_ne!(kid(&new), kid(&old));
    for (credential, nonce) in [(&new, 1), (&old, 2)] {
        let request = Request::get("https://app.example/docs/doc-1")
            .body(Vec::new())
            .expect("a request");
        assert_eq!(site.agent(&site.signed(&key, credential, request, nonce)), Ok(()));
    }
}
