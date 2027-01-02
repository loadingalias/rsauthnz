//! The receipts of the audit log: an auditor checks, with the public keys of the site alone, that a commit is in
//! its log and that the log only grows.

use http::Response;
use rsauthnz::receipt::{self, Checkpoint, Error, Verifier};
use rsauthnz::store::{self, Import as _, Installed, Instance, Record, Retention};
use rsauthnz::transition::Key as RecordKey;
use rscrypto::Sha256;

use super::approvals::poll;
use super::custody::{Remote, Service};
use super::events::{Feed, receivers};
use super::*;

/// The least time between two checkpoints of the site, in seconds.
const INTERVAL: u64 = 60;

const SECRET: &str = "secret-of-auditor";

/// `build` with receipts for the auditor with the secret [`SECRET`].
fn receipts(build: auth::Builder) -> auth::Builder {
    let auditors = vec![Sha256::digest(SECRET.as_bytes())];
    build.receipts(Duration::from_secs(INTERVAL), auditors)
}

impl Site {
    /// The answer to a `GET` of `path` by the client with the secret `secret`.
    fn audit(&self, path: &str, secret: &str) -> Response<Vec<u8>> {
        let request = Request::get(path).header("authorization", format!("Bearer {secret}"));
        ready(self.routes.serve(request.body(Vec::new()).expect("a request")))
    }

    /// An auditor with the keys that the site gives now.
    pub(super) fn verifier(&self) -> Verifier {
        let keys = self.audit("/audit/keys", "").into_body();
        Verifier::new(ORIGIN, &keys, Limits::default()).expect("the keys of the site")
    }

    /// Runs the loop of the host for one interval.
    fn append(&self) {
        self.advance(INTERVAL);
        while ready(self.routes.auth().append_log()).expect("a pass") {}
    }

    /// The checkpoint that the site gives to `verifier`, whose last one is `earlier`.
    fn checkpoint(&self, verifier: &Verifier, earlier: Option<&Checkpoint>) -> Result<Checkpoint, Error> {
        let query = earlier.map_or_else(String::new, |earlier| format!("?size={}", earlier.size));
        let response = self.audit(&format!("/audit/checkpoint{query}"), SECRET);
        assert_eq!(response.status(), StatusCode::OK);
        verifier.checkpoint(response.body(), earlier)
    }

    /// Each audit record of the store, in the order of the log.
    pub(super) fn log(&self) -> Vec<(RecordKey, Record)> {
        let (mut log, page) = (Vec::new(), NonZeroUsize::new(4_096).expect("not zero"));
        loop {
            let last = log.last().map(|(key, _): &(RecordKey, _)| key.clone());
            let read = ready(store::settled(&mut self.routes.auth().store(), last.as_ref(), page));
            let records = read.expect("a read").records;
            if records.is_empty() {
                return log;
            }
            log.extend(records);
        }
    }

    /// The receipt of `commit` that the site gives to an auditor whose last checkpoint is `earlier`.
    fn receipt(&self, commit: &str, earlier: Option<&Checkpoint>) -> Vec<u8> {
        let size = earlier.map_or_else(String::new, |earlier| format!("&size={}", earlier.size));
        let response = self.audit(&format!("/audit/receipt?txn={commit}{size}"), SECRET);
        assert_eq!(response.status(), StatusCode::OK, "{commit}");
        response.into_body()
    }

    /// Checks that `verifier`, whose last checkpoint is `earlier`, accepts the receipt of the record at the place `index`
    /// of `log`.
    fn check(&self, verifier: &Verifier, log: &[(RecordKey, Record)], index: usize, earlier: Option<&Checkpoint>) {
        let (key, record) = &log[index];
        let commit = receipt::commit(key);
        let bytes = self.receipt(&commit, earlier);
        let receipt = verifier.receipt(&bytes, earlier).expect("a valid receipt");
        let place = u64::try_from(index).expect("a small log");
        assert_eq!((receipt.commit, receipt.index), (commit.as_str(), place));
        assert_eq!(receipt.record, &*record.data);
    }
}

/// Contract: an auditor gets the receipt of the commit of a security event, and accepts it with the public keys alone.
/// Before a checkpoint covers the commit, the site answers `204` with the time to ask again. No receipt with one changed
/// byte before its signature passes. A client with no secret of an auditor gets only the keys, which each site gives.
#[test]
fn an_auditor_checks_the_receipt_of_an_event_with_the_public_keys_alone() {
    let site = Site::with("receipts-event", |build| receipts(receivers(build)));
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));
    let feed = Feed::new(&site, "composite", "{}");
    site.recovery_code(&mut browser);
    let (events, _) = feed.poll(&site, "{}");
    let (commit, _) = events[0].0.rsplit_once('-').expect("the commit of the event");
    let path = format!("/audit/receipt?txn={commit}");

    let early = site.audit(&path, SECRET);
    assert_eq!(early.status(), StatusCode::NO_CONTENT);
    assert_eq!(early.headers()["retry-after"], "60");
    site.append();
    let response = site.audit(&path, SECRET);
    assert_eq!(response.headers()["content-type"], "application/cbor");
    let (verifier, bytes) = (site.verifier(), response.into_body());
    let receipt = verifier.receipt(&bytes, None).expect("a valid receipt");
    let log = site.log();
    let held = log.iter().find(|(key, _)| receipt::commit(key) == commit);
    assert_eq!(receipt.commit, commit);
    assert_eq!(receipt.record, &*held.expect("the audit record").1.data);

    // A composite signature is the last item.
    for at in 0..bytes.len() - (3_309 + 64) {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(verifier.receipt(&changed, None).is_err(), "the byte {at}");
    }

    let unknown = format!("/audit/receipt?txn={}", "0".repeat(48));
    let plain = Site::new("receipts-off");
    for (site, path, secret, status) in [
        (&site, "/audit/keys", "", 200),
        (&site, &*path, "secret-of-composite", 401),
        (&site, "/audit/checkpoint", "", 401),
        (&site, &unknown, SECRET, 404),
        (&site, "/audit/receipt?txn=x", SECRET, 404),
        (&site, "/audit/receipt", SECRET, 400),
        (&site, "/audit/checkpoint?size=-1", SECRET, 400),
        (&plain, "/audit/checkpoint", SECRET, 404),
        (&plain, "/audit/keys", "", 200),
    ] {
        assert_eq!(site.audit(path, secret).status(), status, "{path}");
    }
}

/// Contract: no commit of the site waits for the signature of a checkpoint. Of two hosts that append at one time, one
/// commits, and the log has each record one time. A host signs at most one checkpoint in an interval, and none for a
/// site with no commit.
#[test]
fn two_hosts_append_each_record_one_time_and_no_commit_waits_for_a_signature() {
    let service = Arc::new(Mutex::new(Service::Serves));
    let name = "receipts-hosts";
    let site = Site::with(name, |build| {
        receipts(build.issuer(Remote {
            files: FileCustody::open(directory(name), Isolation::User).expect("a custody"),
            service: Arc::clone(&service),
        }))
    });
    let peer = site.peer(2, receipts);
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Es256, -7, 1));

    *service.lock().expect("the service") = Service::Waits;
    let mut pass = Box::pin(site.routes.auth().append_log());
    assert_eq!(poll(&mut pass), None, "the pass waits for its signature");
    site.recovery_code(&mut browser);
    peer.append();
    *service.lock().expect("the service") = Service::Serves;
    assert_eq!(poll(&mut pass), Some(Ok(false)));

    let verifier = site.verifier();
    let first = site.checkpoint(&verifier, None).expect("the checkpoint of the peer");
    site.recovery_code(&mut browser);
    let records = site.log().len();
    assert_eq!(ready(site.routes.auth().append_log()), Ok(false));
    assert_eq!(site.checkpoint(&verifier, None).as_ref(), Ok(&first), "one interval");
    site.append();
    let second = site.checkpoint(&verifier, Some(&first)).expect("the log grows");
    assert_eq!(second.size, u64::try_from(records).expect("a small log"));
    for _ in 0..3 {
        site.append();
    }
    let log = site.log();
    assert_eq!(log.len(), records + 1, "a site with no commit appends nothing");
    assert_eq!(site.checkpoint(&verifier, None), Ok(second));
    for index in 0..records {
        peer.check(&verifier, &log, index, Some(&first));
    }
}

/// Contract: an auditor finds each loss of records. A log with another record in the place of an earlier one does not
/// extend the checkpoint of the auditor, such as after a rollback of the store that the operator hides. The auditor also
/// refuses a receipt of that log, because the site could give the checkpoints of the first one. The restore that the
/// operator runs gives the log another name. A move changes neither the name nor a record.
#[test]
fn an_auditor_finds_a_hidden_rollback_and_a_restore_and_follows_a_move() {
    let site = Site::with("receipts-source", receipts);
    let passkey = Passkey::new(Algorithm::Es256, -7, 1);
    let (mut browser, handle) = site.signed_in("alice", &passkey);
    site.append();
    let verifier = site.verifier();
    let first = site.checkpoint(&verifier, None).expect("a checkpoint");
    let snapshot = site.routes.auth().store().snapshot();
    site.post(&mut browser, "/sign-out", b"{}");
    site.append();
    let second = site.checkpoint(&verifier, Some(&first)).expect("the log grows");

    site.routes.auth().store().restore(&snapshot);
    let hidden = site.peer(4, receipts);
    for _ in 0..3 {
        hidden.advance(60);
        hidden.sign_in(&mut Browser::default(), &passkey, handle);
    }
    hidden.append();
    let common = hidden
        .checkpoint(&verifier, Some(&first))
        .expect("the same first records");
    assert!((common.log == second.log) && (common.size > second.size));
    assert_eq!(hidden.checkpoint(&verifier, Some(&second)), Err(Error::Proof));
    let place = usize::try_from(first.size).expect("a small log");
    let changed = receipt::commit(&hidden.log()[place].0);
    let bytes = hidden.receipt(&changed, Some(&second));
    assert_eq!(verifier.receipt(&bytes, Some(&second)).err(), Some(Error::Proof));

    let restored = site.restored(&snapshot, receipts);
    restored.append();
    assert_eq!(restored.checkpoint(&verifier, Some(&first)), Err(Error::Log));
    let next = restored.checkpoint(&verifier, None).expect("the log after the restore");

    let custody = |dir: &std::path::Path| FileCustody::open(dir, Isolation::User).expect("a custody");
    let moved = restored.moved("receipts-moved", custody, receipts);
    moved.sign_in(&mut Browser::default(), &passkey, handle);
    moved.append();
    let after = moved.verifier();
    let last = moved.checkpoint(&after, Some(&next)).expect("the log of the source");
    assert!(last.size > next.size);
    moved.check(&after, &moved.log(), 0, Some(&next));
}

/// Contract: a host that runs its loop keeps the name of the log, also when the site has no commit for longer than the
/// audit retention. A host that stops for longer than the retention loses records, so the log gets another name.
#[test]
fn a_log_keeps_its_name_until_the_retention_of_a_record_ends_before_its_append() {
    let time = Duration::from_secs(1_000);
    let retention = Retention {
        audit: time,
        outcome: time,
    };
    let store = Memory::new(Schedule::None).with_retention(retention);
    let site = Site::on(store, "receipts-gap", receipts);
    // Each use of a driver starts an expiry pass.
    let expire = || drop(ready(site.routes.auth().slot()).expect("a driver"));
    site.append();
    let verifier = site.verifier();
    let mut last = site.checkpoint(&verifier, None).expect("a checkpoint");
    for _ in 0..8 {
        site.advance(800);
        expire();
        site.append();
        last = site.checkpoint(&verifier, Some(&last)).expect("the log grows");
    }
    for name in ["alice", "bob", "carol"] {
        site.advance(800);
        site.signed_in(name, &Passkey::new(Algorithm::Es256, -7, 1));
        expire();
    }
    site.append();
    assert_eq!(site.checkpoint(&verifier, Some(&last)), Err(Error::Log));
}

/// The root of the tree with the leaf hashes `leaves`, from its definition in RFC 9162, section 2.1.1.
fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if let [leaf] = leaves {
        return *leaf;
    }
    let (left, right) = leaves.split_at(leaves.len().next_power_of_two() / 2);
    Sha256::digest(&[&[1], &root(left)[..], &root(right)].concat())
}

/// Contract: a log with more than 65,536 records has the tree of RFC 9162. The site gives a valid receipt of its
/// records, and a proof from its earlier checkpoints, also where a tile ends.
#[test]
fn a_long_log_gives_receipts_and_proofs_from_its_tiles() {
    let mut memory = Memory::new(Schedule::None);
    let mut last = None;
    let records: Vec<_> = (0_u32..65_800)
        .map(|number| {
            let id = OperationId::new(&number.to_be_bytes()).expect("an operation");
            let key = store::audit_key(last.as_ref(), Instance(0), &id);
            last = Some(key.clone());
            let version = AuthorityVersion::new(id_of_audit(), &[1]).expect("a version");
            let data = format!("the record {number}").into_bytes().into();
            let end = None;
            (key, Record { version, end, data })
        })
        .collect();
    assert_eq!(ready(memory.install(&records)), Ok(Installed::Accepted));
    let site = Site::on(memory, "receipts-tiles", receipts);
    site.append();

    let (verifier, log) = (site.verifier(), site.log());
    let checkpoint = site.checkpoint(&verifier, None).expect("a checkpoint");
    let size = usize::try_from(checkpoint.size).expect("a small log");
    assert!(size > records.len());
    let leaves: Vec<[u8; 32]> = log[..size]
        .iter()
        .map(|(key, record)| {
            let commit = receipt::commit(key);
            let entry = [
                Value::Text("rsauthnz.receipt.entry.1"),
                Value::Text(&commit),
                Value::Bytes(&record.data),
            ];
            let entry = rsauthnz::cbor::encode(&Value::Array(entry.into()), Limits::default()).expect("an entry");
            Sha256::digest(&[&[0], &entry[..]].concat())
        })
        .collect();
    assert_eq!(checkpoint.root, root(&leaves));
    for index in [0, 1, 255, 256, 65_535, 65_536, 65_791, 65_792, size - 1] {
        site.check(&verifier, &log, index, None);
    }
    for size in [1, 256, 257, 65_535, 65_536, 65_793] {
        let earlier = Checkpoint {
            size: u64::try_from(size).expect("a small log"),
            root: root(&leaves[..size]),
            ..checkpoint.clone()
        };
        assert_eq!(
            site.checkpoint(&verifier, Some(&earlier)).as_ref(),
            Ok(&checkpoint),
            "{size}"
        );
    }
}

/// The owner of the version of an audit record.
fn id_of_audit<K: Kind>() -> Id<K> {
    id("rsauthnz:audit")
}
