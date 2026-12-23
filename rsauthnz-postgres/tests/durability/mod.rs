//! Kill a writer at each boundary of an enrollment. Stop PostgreSQL without a checkpoint and reopen its data.

use core::assert_matches;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::env;
use std::io::{self, Write as _};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{self, Command, Stdio};

use rsauthnz::cbor::Value;
use rsauthnz::id::{AuthorityVersion, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::store::driver::{Answer, Driver, Effect, Handle, Lookup, Output, Plan, Recovered, Status, execute};
use rsauthnz::store::journal::{Body, History, Mark, Role};
use rsauthnz::store::{
    Commit, Instance, Journal, JournalWrite, Kind, Profile, Sequence, Store, outcome_record, settled,
};
use rsauthnz::transition::{Audit, Change, Dependency, Key, OperationId, Outcome, Proposal};
use rsauthnz_conformance::suite::Subject as _;

use super::tenant::clock;
use super::{Cluster, ECDSA, Pg, migrate, pool, run, sql};

/// Each point follows the corresponding successful call. Only the first and last include the caller's receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cut {
    FirstReceipt,
    Reservation,
    End,
    EndSync,
    Commit,
    Creation,
    CreationSync,
    Release,
    Receipt,
}

const CUTS: [Cut; 9] = [
    Cut::FirstReceipt,
    Cut::Reservation,
    Cut::End,
    Cut::EndSync,
    Cut::Commit,
    Cut::Creation,
    Cut::CreationSync,
    Cut::Release,
    Cut::Receipt,
];
const EFFECTS_MAX: usize = 128;
const ENTRIES_MAX: usize = 128;
const WRITER: &str = "RSAUTHNZ_CRASH_WRITER";

fn binding(address: SocketAddr, cut: Cut) -> Pg {
    let pg = Pg::new(
        &pool(address, "postgres"),
        &pool(address, "journal"),
        format!("{cut:?}"),
        address,
    );
    pg.set_clock(clock());
    pg
}

fn driver(pg: &Pg) -> Driver {
    let profile = Profile::new(pg.declaration()).expect("a journal profile");
    Driver::new(profile, Limits::default(), &mut rsauthnz::random::system()).expect("a driver")
}

pub(super) fn key(kind: Kind, name: &[u8]) -> Key {
    kind.key(name).expect("a short key")
}

fn version() -> AuthorityVersion {
    AuthorityVersion::new(Id::new("test", "authority").expect("authority"), &[1]).expect("version")
}

/// The first commit creates a sign-in method and the registration that pays for the second one.
pub(super) fn enrollment(name: &[u8], registration: Change) -> (Proposal, Plan) {
    let owner = Id::new("test", "owner").expect("a human");
    let audit = Audit {
        actor: Principal::Human(owner.clone()),
        action: Id::new("test", "enroll").expect("an action"),
        time: clock(),
    };
    let id = OperationId::new(name).expect("operation");
    let mut proposal = Proposal::new(id, audit, &Value::Bytes(name), Limits::default()).expect("a request");
    let credential = key(Kind::Credential, name);
    for change in [registration, write(credential.clone(), name)] {
        let read = match &change {
            Change::End(key) => Dependency::Version(key.clone(), version()),
            Change::Write { key, .. } => Dependency::Absent(key.clone()),
        };
        proposal.read(read).expect("a dependency");
        proposal.change(change).expect("one change per key");
    }
    let plan = Plan {
        anchors: vec![(credential, Role::SignIn(owner))],
        ..Plan::default()
    };
    (proposal, plan)
}

pub(super) fn write(key: Key, data: &[u8]) -> Change {
    Change::Write {
        key,
        version: version(),
        end: None,
        data: data.into(),
    }
}

fn registration() -> Key {
    key(Kind::Registration, b"registration")
}

async fn writer(address: SocketAddr, cut: Cut) {
    let mut pg = binding(address, cut);
    let mut driver = driver(&pg);
    driver.start(clock());
    driver.run(&mut pg.binding).await.expect("start");
    let (first, plan) = enrollment(b"first", write(registration(), b"pending"));
    assert_matches!(
        driver.commit(&mut pg.binding, first, plan, clock()).await,
        Ok(Outcome::Accepted(_))
    );
    let (next, plan) = enrollment(b"next", Change::End(registration()));
    // The caller knows the request and its time. Keep the original instance outside the writer too.
    let instance = driver.handle(&next).expect("recovery handle").instance;
    let stop_at = |here: Cut| {
        if cut == here {
            writeln!(io::stdout().lock(), "{here:?}={}", instance.0).expect("report to the parent");
            assert!(
                Command::new("/bin/kill")
                    .args(["-KILL", &process::id().to_string()])
                    .status()
                    .expect("signal the writer")
                    .success()
            );
        }
    };
    stop_at(Cut::FirstReceipt);
    let operation = next.operation().id.clone();
    let ticket = driver.submit(next, plan).expect("submit");
    let mut committed = false;
    for _ in 0..EFFECTS_MAX {
        let Some(effect) = driver.effect() else { break };
        let point = match &effect {
            Effect::Commit(p, _) if p.operation().id == operation => Some(Cut::Commit),
            Effect::Commit(..) => Some(if committed { Cut::Release } else { Cut::Reservation }),
            Effect::Append(..) => Some(if committed { Cut::Creation } else { Cut::End }),
            Effect::Sync(_) => Some(if committed { Cut::CreationSync } else { Cut::EndSync }),
            _ => None,
        };
        let output = execute(&mut pg.binding, effect).await;
        if let Some(here) = point {
            assert_matches!(
                output,
                Output::Committed(Commit::Accepted)
                    | Output::Appended(JournalWrite::Accepted)
                    | Output::Synced(JournalWrite::Accepted)
            );
            committed |= here == Cut::Commit;
            stop_at(here);
        }
        driver.give(output).expect("deliver the result");
    }
    assert_matches!(driver.take(ticket), Some(Answer::Outcome(Outcome::Accepted(_))));
    stop_at(Cut::Receipt);
}

async fn history(pg: &mut Pg) -> History {
    let entries = Journal::read(
        &mut pg.binding,
        Sequence(0),
        NonZeroUsize::new(ENTRIES_MAX).expect("limit"),
    )
    .await
    .expect("read the journal");
    assert!(entries.len() < ENTRIES_MAX);
    let mut history = History::new(Mark::EMPTY);
    history
        .extend(&entries, Limits::default())
        .expect("the complete journal chain");
    history
}

async fn check_anchor(pg: &mut Pg, name: &[u8], present: bool) {
    let stored = Store::read(&mut pg.binding, &key(Kind::Credential, name))
        .await
        .expect("read anchor");
    assert_eq!(stored.is_some(), present, "unexpected anchor state for {name:?}");
    if let Some(anchor) = stored {
        assert_eq!(anchor.version, version());
        assert_eq!(&*anchor.data, name);
    }
}

async fn restart(address: SocketAddr, cut: Cut, instance: Instance) {
    let mut pg = binding(address, cut);
    let (first, _) = enrollment(b"first", write(registration(), b"pending"));
    let (next, _) = enrollment(b"next", Change::End(registration()));
    let committed = cut >= Cut::Commit;
    // Check the disk state before a driver can repair a missing creation entry.
    check_anchor(&mut pg, b"first", true).await;
    check_anchor(&mut pg, b"next", committed).await;
    let log = settled(&mut pg.binding, None, NonZeroUsize::MAX)
        .await
        .expect("read audits");
    for (proposal, present) in [(&first, true), (&next, committed)] {
        let receipt = Store::read(&mut pg.binding, &outcome_record(proposal).0).await;
        assert_eq!(receipt.expect("read receipt").is_some(), present);
        let id = proposal.operation().id.as_bytes();
        assert_eq!(log.records.iter().any(|(key, _)| &key.as_bytes()[17..] == id), present);
    }
    assert_eq!(
        Store::read(&mut pg.binding, &registration())
            .await
            .expect("registration")
            .is_none(),
        committed
    );
    let mut journal = history(&mut pg).await;
    let ended = journal
        .entries()
        .iter()
        .any(|e| e.operation == next.operation().id && matches!(e.body, Body::End(_)));
    assert_eq!(ended, cut >= Cut::End);
    let state = journal.state().expect("apply every entry");
    assert_eq!(state.acknowledges([&next.operation().id]), cut >= Cut::Creation);
    assert!(
        state.acknowledges([&first.operation().id]),
        "lost an acknowledged anchor in the journal"
    );

    let mut service = driver(&pg);
    service.start(clock());
    service.run(&mut pg.binding).await.expect("restart");
    assert_eq!(service.status(), Status::Serving);
    for (proposal, present) in [(&first, true), (&next, cut >= Cut::Creation)] {
        let ticket = service.lookup(proposal.operation().clone()).expect("lookup");
        service.run(&mut pg.binding).await.expect("resolve");
        let answer = service.take(ticket);
        if present {
            assert_matches!(answer, Some(Answer::Lookup(Lookup::Committed(_))));
        } else {
            assert_matches!(answer, Some(Answer::Lookup(Lookup::Unknown)));
        }
    }
    if cut != Cut::FirstReceipt && cut != Cut::Receipt {
        let handle = Handle {
            operation: next.operation().clone(),
            instance,
            time: next.audit().time.estimate(),
        };
        let ticket = service.recover(handle, clock()).expect("recover the lost reply");
        service.run(&mut pg.binding).await.expect("recovery");
        if committed {
            assert_matches!(service.take(ticket), Some(Answer::Recovered(Recovered::Committed(_))));
        } else {
            assert_matches!(service.take(ticket), Some(Answer::Recovered(Recovered::Fresh)));
        }
    }
    // A restore of the empty store must recover the anchors from the journal alone.
    pg.restore(&Vec::new());
    let mut restored = driver(&pg);
    restored.restore(clock()).expect("begin restore");
    restored.run(&mut pg.binding).await.expect("restore");
    assert_eq!(restored.status(), Status::Serving);
    check_anchor(&mut pg, b"first", true).await;
    check_anchor(&mut pg, b"next", committed).await;
}

/// Every receipt survives process loss and PostgreSQL crash recovery, including a restore from before both commits.
#[test]
#[ignore = "durability run on a disk with PostgreSQL 15 and 19"]
fn acknowledged_anchors_survive_each_commit_point() {
    if let Ok(input) = env::var(WRITER) {
        let (address, index) = input.split_once(' ').expect("writer arguments");
        run(writer(
            address.parse().expect("address"),
            CUTS[index.parse::<usize>().expect("cut")],
        ));
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let fs = Command::new("stat")
            .args(["-f", "-c", "%T"])
            .arg(env::temp_dir())
            .output()
            .expect("filesystem");
        let kind = core::str::from_utf8(&fs.stdout).expect("filesystem name").trim();
        assert!(
            fs.status.success() && matches!(kind, "ext2/ext3" | "xfs" | "btrfs"),
            "use a disk for TMPDIR, got {kind}"
        );
    }
    for version in [15, 19] {
        let mut cluster = Cluster::configured(version, ECDSA, &["-c", "fsync=on", "-c", "synchronous_commit=on"]);
        let address = cluster.address();
        sql(address, "postgres", async |client| {
            client
                .execute("CREATE DATABASE journal", &[])
                .await
                .expect("journal database");
            let rows = client
                .query(
                    "SELECT current_setting('fsync'), current_setting('synchronous_commit'), version()",
                    &[],
                )
                .await
                .expect("server settings");
            let row = rows.get(0).expect("one row");
            for column in [0, 1] {
                assert_eq!(row.get::<&str>(column).expect("setting"), "on");
            }
            println!("{}", row.get::<&str>(2).expect("version"));
        });
        run(migrate(&pool(address, "postgres"), &pool(address, "journal"))).expect("schema");
        for (index, cut) in CUTS.into_iter().enumerate() {
            println!("PostgreSQL {version} at {cut:?}");
            let child = Command::new(env::current_exe().expect("test binary"))
                .args([
                    "--ignored",
                    "--nocapture",
                    "--exact",
                    "durability::acknowledged_anchors_survive_each_commit_point",
                ])
                .env(WRITER, format!("{address} {index}"))
                .stderr(Stdio::inherit())
                .output()
                .expect("the writer");
            assert_eq!(child.status.signal(), Some(9), "the writer must die at {cut:?}");
            cluster.stop("-QUIT");
            let report = core::str::from_utf8(&child.stdout).expect("writer report");
            let prefix = format!("{cut:?}=");
            let instance = report
                .lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .expect("the writer reached the requested point");
            cluster.launch();
            assert!(
                cluster.log().contains("database system was interrupted"),
                "no crash recovery"
            );
            run(restart(
                address,
                cut,
                Instance(instance.parse().expect("instance number")),
            ));
        }
    }
}
