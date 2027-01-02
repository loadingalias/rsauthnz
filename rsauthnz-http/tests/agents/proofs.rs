//! The proof of a person: they save what they decided about an agent, and another person checks it with the public keys
//! of the site alone.

use rsauthnz::approval::{Answer, Decision, Request as Asked, challenge};
use rsauthnz::auth::issuer::Rotation;
use rsauthnz::auth::{ADMISSION, Admission, Budget};
use rsauthnz::cose;
use rsauthnz::id::{Agent, Human, Principal};
use rsauthnz::receipt::{Error, Proof, Verifier};
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::{Audit, Key as RecordKey, Proposal};
use rsauthnz_http::routes::proof_json;
use rscodec::base64::Profile::Standard;

use super::approvals::{PERMISSIONS, THRESHOLD, published, publishing};
use super::holds::{operation, refusal};
use super::*;

const BEGIN: &str = "-----BEGIN RSAUTHNZ PROOF-----";
const END: &str = "-----END RSAUTHNZ PROOF-----";

impl Site {
    /// The key of each change of the account of `browser`, the newest first.
    fn changes(&self, browser: &mut Browser) -> Vec<String> {
        let (_, activity) = self.send(browser, "GET", "/activity", b"");
        let items = activity.split(r#"{"key":""#).skip(1);
        items
            .map(|item| member(&format!(r#""key":"{item}"#), "key").to_owned())
            .collect()
    }

    /// The file that the person of `browser` saves for the change `key`.
    fn save(&self, browser: &mut Browser, key: &str) -> String {
        let proof = self.post(browser, "/activity/proof", format!(r#"{{"key":"{key}"}}"#).as_bytes());
        member(&proof, "proof").replace("\\n", "\n")
    }

    /// Asks the owner of `browser` with the account `account` about each publication of `releases` by the agent with `key`
    /// and `credential`, and approves them with one assertion. The nonces of the agent start at `nonce`.
    fn approved(
        &self,
        (browser, account): (&mut Browser, (&Passkey, [u8; 32])),
        (key, credential): (&AgentKey, &[u8]),
        releases: &[(&str, u64)],
        nonce: u8,
    ) {
        let asked = releases.iter().zip(nonce..).map(|(&(release, price), nonce)| {
            let waiting = self.ask(key, credential, release, price, nonce);
            format!("instance={}", waiting.instance.text())
        });
        let query = format!(r#"{{"query":"?{}"}}"#, asked.collect::<Vec<_>>().join("&"));
        let reviewed = self.post(browser, "/approvals/review", query.as_bytes());
        self.approve(browser, account, &reviewed);
    }

    /// Writes `record` at `key`, as an operator with the database can.
    fn plant(&self, key: &RecordKey, record: Vec<u8>) {
        let (now, operator) = (self.now(), Principal::Human(id::<Human>("rsauthnz:operator")));
        let audit = Audit {
            actor: operator,
            action: id("test:doc.write"),
            time: now,
        };
        let operation = OperationId::new(&key.as_bytes()[key.as_bytes().len() - 16..]).expect("an identity");
        let proposal = Proposal::new(operation, audit, &Value::Bytes(key.as_bytes()), Limits::default());
        let (mut proposal, end) = (proposal.expect("a proposal"), now.estimate() + Duration::from_secs(600));
        let version = AuthorityVersion::new(auth::authority(), &[1]).expect("a version");
        let write = proposal.write(key.clone(), None, version, Some(end), record.into());
        write.expect("a write");
        let mut slot = ready(self.routes.auth().slot()).expect("a driver");
        ready(slot.commit(proposal, Plan::default(), now)).expect("a commit");
    }
}

/// The bytes of the proof of `file`.
fn bytes(file: &str) -> Vec<u8> {
    let (_, text) = file.split_once(BEGIN).expect("the first line");
    let text: String = text
        .split_once(END)
        .expect("the last line")
        .0
        .split_whitespace()
        .collect();
    let mut bytes = vec![0; Standard.decoded_len(text.as_bytes()).expect("base64")];
    Standard.decode(text.as_bytes(), &mut bytes).expect("base64");
    bytes
}

/// The file with the proof `bytes`.
fn file(bytes: &[u8]) -> String {
    let mut text = vec![0; Standard.encoded_len(bytes.len()).expect("a short proof")];
    Standard.encode(bytes, &mut text).expect("base64");
    format!("{BEGIN}\n{}\n{END}\n", String::from_utf8(text).expect("text"))
}

/// The decision of `proof`.
fn decision(proof: &Proof) -> &Decision {
    proof.activity.decision.as_ref().expect("a decision")
}

/// The item of the arrays of `value` at `path`.
fn at<'v, 'a>(value: &'v mut Value<'a>, path: &[usize]) -> &'v mut Value<'a> {
    path.iter().fold(value, |value, &index| match value {
        Value::Array(items) => &mut items[index],
        value => value,
    })
}

/// The client data, the authenticator data, and the signature of an assertion.
type Parts = (Vec<u8>, Vec<u8>, Vec<u8>);

/// The places of the three parts in the record of an approval, with the values of `parts`.
fn signature((client_data, data, signature): &Parts) -> Vec<(&'static [usize], Value<'_>)> {
    vec![
        (&[6, 5, 1, 1], Value::Bytes(data)),
        (&[6, 5, 1, 2], Value::Bytes(client_data)),
        (&[6, 5, 1, 3], Value::Bytes(signature)),
    ]
}

/// After a void, the owner can approve the same request again at the same time. Each approval has its own proof.
#[test]
fn two_approvals_of_one_request_at_one_time_have_distinct_proofs() {
    let site = publishing("proof-repeat");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (_, credential) = site.granted(&mut alice, &key, THRESHOLD);
    site.advance(60);
    let before = site.changes(&mut alice).len();
    let approve = |alice: &mut Browser, nonce| {
        site.approved((alice, (&passkey, handle)), (&key, &credential), &[("7", 60)], nonce);
    };
    approve(&mut alice, 1);
    let auth = site.routes.auth();
    let mut scope = site.limited(&key, &credential, 2);
    let (id, release) = (operation("publish-7"), published("7", 60));
    ready(auth.hold(&mut scope, &id, &release, grant::DEADLINE_DEFAULT)).expect("a hold");
    ready(auth.void(&id, refusal("publication failed"))).expect("a void");
    approve(&mut alice, 3);

    let changes = site.changes(&mut alice);
    assert_eq!(changes.len(), before + 2);
    let verifier = site.verifier();
    let [first, second] = [&changes[0], &changes[1]].map(|key| {
        let proof = verifier.proof(&site.save(&mut alice, key)).expect("a proof");
        assert_eq!(proof.activity.time, site.now().estimate());
        let approved = decision(&proof);
        assert_eq!(approved.request.operation, release);
        assert!(matches!(approved.answer, Answer::Approved { .. }));
        (approved.id, approved.nonce)
    });
    assert_eq!(first.0, second.0);
    assert_ne!(first.1, second.1);
}

/// Contract: a person saves one file for each operation that they decided, also of a set that one passkey signature
/// approved, and for the end of an agent. A reader who has only the public keys of the site gets from it the person, the
/// agent with its name, the operation with its amount, the decision with its reason, and the time. The file of one
/// operation shows nothing of the others. The site needs no log of receipts. The page of the site shows the same.
#[test]
fn a_reader_with_the_public_keys_alone_learns_what_a_person_decided() {
    let site = publishing("proofs");
    let passkey = Passkey::new(Algorithm::Es256, -7, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let key = AgentKey::new(9);
    let (agent, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    site.advance(60);
    let operations = [
        ("invoice-2", 100),
        ("invoice-3", 200),
        ("invoice-4", 300),
        ("invoice-5", 400),
        ("invoice-6", 500),
        ("invoice-7", 4_200),
        ("invoice-8", 1),
        ("invoice-9", 250),
    ];
    let before = site.changes(&mut alice).len();
    site.approved((&mut alice, (&passkey, handle)), (&key, &credential), &operations, 1);
    assert_eq!(site.changes(&mut alice).len(), before + operations.len());
    let approved_at = site.now().estimate();
    site.advance(1);
    let asked = site.ask(&key, &credential, "invoice-10", 9, 9);
    let set = member(&site.cards(&mut alice, &asked), "set").to_owned();
    let deny = format!(r#"{{"set":"{set}","reason":"Invoice 10 is paid."}}"#);
    site.post(&mut alice, "/approvals/deny", deny.as_bytes());
    site.advance(1);
    site.revoke(
        &mut alice,
        "/agents/revoke",
        format!(r#"{{"agent":"{agent}"}}"#).as_bytes(),
    );

    site.advance(60);
    let changes = site.changes(&mut alice);
    let files: Vec<String> = changes[..operations.len() + 2]
        .iter()
        .map(|key| site.save(&mut alice, key))
        .collect();
    let account = access(&site, &alice).session().account().clone();
    let verifier = site.verifier();
    let proofs: Vec<Proof> = files
        .iter()
        .map(|file| verifier.proof(file).expect("a proof"))
        .collect();
    for proof in &proofs {
        assert_eq!((&proof.account, proof.name.as_str()), (&account, "alice"));
        assert_eq!(proof.time, site.now().estimate());
        assert_eq!(proof.activity.agent, Some(id::<Agent>(&agent)));
        assert_eq!(proof.activity.name.as_deref(), Some("build-agent"));
    }
    let [ended, denied, approved @ ..] = proofs.as_slice() else {
        panic!("the revocation, the denial and the approvals")
    };
    assert_eq!(
        (ended.activity.action.value(), &ended.activity.decision),
        ("agent.revoke", &None)
    );
    assert_eq!(ended.activity.time, approved_at + Duration::from_secs(2));
    assert_eq!(decision(denied).request.operation, published("invoice-10", 9));
    assert_eq!(
        decision(denied).answer,
        Answer::Denied(Some("Invoice 10 is paid.".into()))
    );
    assert_eq!(denied.activity.time, approved_at + Duration::from_secs(1));
    let mut left = operations.to_vec();
    for (proof, file) in approved.iter().zip(&files[2..]) {
        let (decided, record) = (decision(proof), String::from_utf8_lossy(&bytes(file)).into_owned());
        let Answer::Approved { set, .. } = &decided.answer else {
            panic!("an approval")
        };
        assert_eq!((set.len(), proof.activity.time), (operations.len(), approved_at));
        let shown = left
            .iter()
            .position(|(release, price)| decided.request.operation == published(release, *price));
        let (own, _) = left.swap_remove(shown.expect("an operation of the set with no other proof"));
        let named = operations.iter().filter(|(release, _)| record.contains(release));
        assert_eq!(named.map(|(release, _)| *release).collect::<Vec<_>>(), [own]);
    }

    // A reader with no account opens the page of the site.
    for (file, proof) in files.iter().zip(&proofs) {
        let body = format!(r#"{{"proof":"{}"}}"#, file.replace('\n', "\\n"));
        let shown = site.post(&mut Browser::default(), "/activity/check", body.as_bytes());
        assert_eq!(shown.as_bytes(), proof_json(proof));
    }
    let shown = String::from_utf8(proof_json(&proofs[1])).expect("JSON");
    let members = ["account", "name", "action", "status", "reason", "instance", "title"];
    let members = members.map(|name| member(&shown, name));
    let instance = asked.instance.text();
    let (account, action) = (account.to_string(), "rsauthnz:approval.deny");
    let expected = [
        &*account,
        "alice",
        action,
        "denied",
        "Invoice 10 is paid.",
        &instance,
        "Publish",
    ];
    assert_eq!(members, expected);
}

/// Contract: an operator who has the database and the issuer key cannot show that a person approved something else. The
/// site signs each record that the operator writes, and the check still refuses another amount, another release, another
/// title, another agent, another person, another time for the decision, another set, and a signature that the passkey made
/// without its user, at another site, or for another purpose.
#[test]
fn an_operator_cannot_put_another_operation_under_the_signature_of_a_person() {
    let site = publishing("proofs-forged");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let (mut bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    let key = AgentKey::new(9);
    let (_, credential) = site.granted(&mut alice, &key, PERMISSIONS);
    site.advance(60);
    site.approved(
        (&mut alice, (&passkey, handle)),
        (&key, &credential),
        &[("7", 4_200)],
        1,
    );
    let genuine = RecordKey::new(&decoded(&site.changes(&mut alice)[0])).expect("a key");
    let record = ready(site.routes.auth().store().read(&genuine))
        .expect("a read")
        .expect("a record");
    let verifier = site.verifier();
    let proof = verifier
        .proof(&site.save(&mut alice, &base64url(genuine.as_bytes())))
        .expect("a proof");
    let Decision {
        request,
        expires,
        answer,
        ..
    } = decision(&proof).clone();
    let Answer::Approved { set, .. } = answer else {
        panic!("an approval")
    };

    // The places of the record: the agent, and of its decision the end, the request, the descriptor, and the set.
    const AGENT: &[usize] = &[4];
    const EXPIRES: &[usize] = &[6, 2];
    const REQUEST: &[usize] = &[6, 3];
    const DESCRIPTOR: &[usize] = &[6, 4];
    const SET: &[usize] = &[6, 5, 0];
    let form = |request: Asked| request.form().expect("a form");
    let asked = |operation| {
        form(Asked {
            operation,
            ..request.clone()
        })
    };
    let (amount, release) = (asked(published("7", 4_201)), asked(published("8", 4_200)));
    let mut title = request.operation.operation_type().descriptor().to_vec();
    let place = title.windows(7).position(|text| text == b"Publish").expect("the title");
    title[place..place + 7].copy_from_slice(b"Preview");
    let thief = id::<Agent>("rsauthnz:another-agent");
    let of_thief = form(Asked {
        agent: thief.clone(),
        ..request.clone()
    });
    let (thief, another) = (thief.to_string(), [7; 32]);
    let (digest, another) = (Value::Bytes(&set[0]), Value::Bytes(&another));
    let signed = |get: &dyn Fn(&mut Get<'_>)| {
        let challenge = challenge(&set).expect("a challenge").to_vec();
        let mut assertion = Get::new(&passkey, RP_ID, ORIGIN, challenge, handle);
        get(&mut assertion);
        assertion.parts()
    };
    let genuinely = signed(&|_| {});
    let unverified = signed(&|get| get.flags &= !authenticator::USER_VERIFIED);
    let elsewhere = signed(&|get| get.rp_id = "shop.example");
    let sign_in = signed(&|get| get.challenge = vec![7; 32]);
    let (client_data, data, _) = &genuinely;
    let stolen = (
        client_data.clone(),
        data.clone(),
        signed(&|get| get.challenge = vec![8; 32]).2,
    );
    let cases = [
        ("the same record", vec![]),
        ("the same signature again", signature(&genuinely)),
        ("another amount", vec![(REQUEST, Value::Bytes(&amount))]),
        ("another release", vec![(REQUEST, Value::Bytes(&release))]),
        (
            "another agent",
            vec![(REQUEST, Value::Bytes(&of_thief)), (AGENT, Value::Text(&thief))],
        ),
        ("another agent beside the operation", vec![(AGENT, Value::Text(&thief))]),
        ("another end", vec![(EXPIRES, Value::Unsigned(expires.as_secs() + 1))]),
        (
            "a set without the operation",
            vec![(SET, Value::Array(vec![another.clone()]))],
        ),
        ("a larger set", vec![(SET, Value::Array(vec![another, digest]))]),
        ("no user verification", signature(&unverified)),
        ("another site", signature(&elsewhere)),
        ("a sign-in", signature(&sign_in)),
        ("another signature", signature(&stolen)),
        ("another title", vec![(DESCRIPTOR, Value::Bytes(&title))]),
    ];
    let at_row = |browser: &mut Browser, prefix: &RecordKey, row: u8, record: Vec<u8>| {
        let mut key = prefix.as_bytes().to_vec();
        *key.last_mut().expect("a byte") ^= row;
        site.plant(&RecordKey::new(&key).expect("a key"), record);
        verifier.proof(&site.save(browser, &base64url(&key)))
    };
    for ((name, changes), row) in cases.into_iter().zip(1_u8..) {
        let mut form = cbor::decode(&record.data, Limits::default()).expect("a record");
        for (path, value) in changes {
            *at(&mut form, path) = value;
        }
        let form = cbor::encode(&form, Limits::default()).expect("a record");
        let checked = at_row(&mut alice, &genuine, row, form);
        let expected = match row {
            1 | 2 => Ok(decision(&proof)),
            // The digest in the request names another descriptor, so the record has no operation.
            14 => Err(Error::Cose(cose::Error::Malformed)),
            _ => Err(Error::Proof),
        };
        assert_eq!(
            checked.as_ref().map(decision).map_err(|error| *error),
            expected,
            "{name}"
        );
    }
    // The approval of Alice as a decision of Bob.
    let of_bob = RecordKey::new(&decoded(&site.changes(&mut bob)[0])).expect("a key");
    assert_eq!(
        at_row(&mut bob, &of_bob, 20, record.data.to_vec()).err(),
        Some(Error::Proof)
    );
}

/// Contract: a reader refuses a file with one changed byte before its signature, a file of another site, and a file that
/// another key signed. The last proof of a text counts, because an agent can write one into a field. No person saves a
/// change of another account, and nobody saves one with no session.
#[test]
fn a_reader_refuses_a_changed_file_and_a_file_of_another_site() {
    let site = Site::new("proofs-changed");
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let (mut bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    let change = site.changes(&mut alice).remove(0);
    let (saved, verifier) = (site.save(&mut alice, &change), site.verifier());
    let (proof, sent) = (verifier.proof(&saved), bytes(&saved));
    assert_eq!(proof.as_ref().map(|proof| proof.name.as_str()), Ok("alice"));
    // A composite signature is the last item.
    for at in 0..sent.len() - (3_309 + 64) {
        let mut changed = sent.clone();
        changed[at] ^= 1;
        assert!(verifier.proof(&file(&changed)).is_err(), "the byte {at}");
    }
    let of_bob = site.changes(&mut bob).remove(0);
    let text = format!("The agent wrote: {}{saved}The end", site.save(&mut bob, &of_bob));
    assert_eq!(verifier.proof(&text), proof);

    let keys = ready(site.routes.auth().receipt_keys()).expect("the keys");
    let shop = Verifier::new("https://shop.example", &keys, Limits::default()).expect("a verifier");
    let other = Site::with("proofs-other", |build| build.random(ChaCha20Rng::from_seed([2; 32]))).verifier();
    let refused = |error| Err(Error::Cose(error));
    assert_eq!(shop.proof(&saved), refused(cose::Error::Issuer));
    assert_eq!(other.proof(&saved), refused(cose::Error::KeyId));
    assert_eq!(verifier.proof("No proof"), refused(cose::Error::Malformed));

    let of_alice = format!(r#"{{"key":"{change}"}}"#);
    let refuse = (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#.to_owned());
    assert_eq!(
        site.send(&mut bob, "POST", "/activity/proof", of_alice.as_bytes()),
        refuse
    );
    let verify = (StatusCode::FORBIDDEN, r#"{"recovery":"verify"}"#.to_owned());
    let nobody = site.send(&mut Browser::default(), "POST", "/activity/proof", of_alice.as_bytes());
    assert_eq!(nobody, verify);
    let changed = format!(r#"{{"proof":"{BEGIN}{END}"}}"#);
    let checked = site.send(&mut Browser::default(), "POST", "/activity/check", changed.as_bytes());
    assert_eq!(checked, refuse);
}

/// Contract: a script in the browser of a person cannot make the custody of the site sign without a pause. Each proof takes a
/// place of the commit budget. A request over the budget gets `503`, and serves after its interval.
#[test]
fn a_flood_of_proofs_stops_at_the_commit_budget() {
    let budget = Budget {
        interval: Duration::from_secs(1),
        burst: 20,
    };
    let site = Site::with("proofs-budget", |build| {
        build.admission(Admission {
            budget: Some(budget),
            ..ADMISSION
        })
    });
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let change = format!(r#"{{"key":"{}"}}"#, site.changes(&mut alice)[0]);
    let mut save = || site.send(&mut alice, "POST", "/activity/proof", change.as_bytes()).0;
    site.advance(60);
    let saved = (0..30).take_while(|_| save() == StatusCode::OK).count();
    assert_eq!((saved, save()), (20, StatusCode::SERVICE_UNAVAILABLE));
    site.advance(1);
    assert_eq!(save(), StatusCode::OK);
}

/// Contract: a saved file stays valid after each routine rotation of the issuer key, with the keys that the site gives
/// then. An emergency rotation takes the trust of each earlier key, and the person saves the change again.
#[test]
fn a_saved_file_holds_until_an_emergency_rotation_and_the_person_then_saves_it_again() {
    let site = Site::new("proofs-rotation");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let change = site.changes(&mut alice).remove(0);
    let saved = site.save(&mut alice, &change);
    let rotate = |browser: &mut Browser, rotation| {
        site.sign_in(browser, &passkey, handle);
        let access = access(&site, browser);
        ready(site.routes.auth().rotate_issuer(&access, rotation)).expect("a rotation");
    };
    let lead = Duration::from_secs(60);
    for _ in 0..3 {
        rotate(&mut alice, Rotation::Routine { lead });
        site.advance(70);
    }
    site.verifier().proof(&saved).unwrap();
    let compromise = site.now().estimate();
    rotate(&mut alice, Rotation::Emergency { compromise });
    let verifier = site.verifier();
    assert_eq!(verifier.proof(&saved), Err(Error::Cose(cose::Error::KeyId)));
    verifier.proof(&site.save(&mut alice, &change)).unwrap();
}
