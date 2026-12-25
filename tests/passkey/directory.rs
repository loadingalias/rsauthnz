//! The directory of accounts: one name for each account, across application servers, renames, and restores.

use rsauthnz::account::{Account, Name};
use rsauthnz::cbor::{self, Value};
use rsauthnz::crypto::Algorithm;
use rsauthnz::id::{AuthorityVersion, Human, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::passkey::{Decision, Error, RelyingParty, Response, User, UserHandle};
use rsauthnz::recovery::Code;
use rsauthnz::store::Kind;
use rsauthnz::store::driver::{Answer, Lookup, Plan};
use rsauthnz::store::journal::Role;
use rsauthnz::transition::{Audit, Key, OperationId, Outcome, Proposal};
use rsauthnz_conformance::suite::{Fault, Subject as _};

use super::authenticator::{self, Passkey, Registration};
use super::{HANDLE, Node, ORIGIN, RP_ID, Site, alice, at, authority, ready, refused};

fn bob() -> Id<Human> {
    Id::new("acme", "bob").expect("an identifier")
}

fn name(text: &str) -> Name {
    Name::new(text).expect("a name")
}

/// The commit of the sign-up finish of a new passkey `passkey` for `challenge` at 1, proposed on the server `node`.
fn sign_up_finish(rp: &RelyingParty, node: &mut Node, passkey: &Passkey, challenge: Vec<u8>) -> (Proposal, Plan) {
    let json = Registration::new(passkey, RP_ID, ORIGIN, challenge).json();
    let response = Response::parse(&json).expect("a response");
    let registration = ready(rp.finish(&mut node.memory, &response, at(1), &mut node.driver))
        .map_err(refused)
        .expect("a finish");
    registration.propose(Decision::SignUp(&[])).expect("a proposal")
}

impl Site {
    /// Commits the start of a sign-up of `account` with the user handle `handle` and the name `text` at 0, and gives
    /// its challenge.
    fn sign_up_start(&mut self, account: &Id<Human>, handle: [u8; 32], text: &str) -> Result<Vec<u8>, Error> {
        let name = Name::new(text)?;
        let user = User {
            account,
            handle: UserHandle::from_bytes(handle),
            name: &name,
            display_name: "User",
        };
        let start = self.rp.start(
            &mut self.node.memory,
            &user,
            Decision::SignUp(&[]),
            at(0),
            &mut self.random,
            &mut self.node.driver,
        );
        let (proposal, plan) = ready(start).map_err(refused)?;
        let Outcome::Accepted(receipt) = self.node.commit(proposal, plan) else {
            panic!("the start does not commit");
        };
        Ok(authenticator::challenge(receipt.artifact().expect("the options")))
    }

    /// Signs up `account` with the name `text` and a new passkey of `seed`, and gives the passkey.
    fn sign_up(&mut self, account: &Id<Human>, handle: [u8; 32], text: &str, seed: u8) -> Passkey {
        let challenge = self.sign_up_start(account, handle, text).expect("a start");
        let passkey = Passkey::new(Algorithm::Ed25519, -8, seed);
        let (proposal, plan) = sign_up_finish(&self.rp, &mut self.node, &passkey, challenge);
        assert!(matches!(self.node.commit(proposal, plan), Outcome::Accepted(_)));
        passkey
    }

    /// The account of the directory whose name is `text`.
    fn named(&mut self, text: &str) -> Option<Id<Human>> {
        let found = ready(self.rp.find(&mut self.node.memory, &name(text))).expect("a read");
        found.as_ref().map(Account::account).cloned()
    }

    /// The name of `account` in its account record.
    fn name_of(&mut self, account: &Id<Human>) -> Option<String> {
        let found = ready(self.rp.account(&mut self.node.memory, account)).expect("a read");
        found.map(|account| account.name().as_str().to_owned())
    }

    /// Renames alice, who signs in with `with`, to `text`.
    fn rename_alice(&mut self, with: &Passkey, text: &str) -> Outcome {
        let (proposal, plan) = self.propose_rename(with, text);
        self.node.commit(proposal, plan)
    }

    /// The proposal of the rename of alice, who signs in with `with`, to `text`.
    fn propose_rename(&mut self, with: &Passkey, text: &str) -> (Proposal, Plan) {
        let fresh = self.fresh(with);
        let name = name(text);
        let rename = self.rp.rename_account(
            &mut self.node.memory,
            &fresh,
            &name,
            "Alice",
            at(13),
            &mut self.random,
            &mut self.node.driver,
        );
        ready(rename).map_err(refused).expect("a rename")
    }
}

/// Two servers finish a sign-up of one name for two accounts at one time: one commits, and the other conflicts. The
/// name finds the account of the commit.
#[test]
fn two_sign_ups_of_one_name_on_two_servers_commit_once() {
    let mut site = Site::new();
    let mut peer = site.node.peer(31);
    // Both starts commit: neither finish has claimed the name yet.
    let first = site
        .sign_up_start(&alice(), HANDLE, "ann@app.example")
        .expect("a start");
    let second = site.sign_up_start(&bob(), [8; 32], "Ann@App.example").expect("a start");
    let (alice_proposal, alice_plan) = sign_up_finish(
        &site.rp,
        &mut site.node,
        &Passkey::new(Algorithm::Ed25519, -8, 1),
        first,
    );
    let (bob_proposal, bob_plan) =
        sign_up_finish(&site.rp, &mut peer, &Passkey::new(Algorithm::Ed25519, -8, 2), second);
    assert!(matches!(
        site.node.commit(alice_proposal, alice_plan),
        Outcome::Accepted(_)
    ));
    assert!(matches!(peer.commit(bob_proposal, bob_plan), Outcome::Conflict));
    assert_eq!(site.named("ANN@app.example"), Some(alice()));
    assert_eq!(site.name_of(&bob()), None);
    assert_eq!(
        site.sign_up_start(&bob(), [8; 32], "ann@app.example").err(),
        Some(Error::Taken)
    );
}

/// While one server holds the turn of a name at its commit, a sign-up of that name for another account on a second
/// server conflicts before its journal entry. Thus a restore never chooses between two claims of one name.
#[test]
fn a_held_turn_of_a_name_makes_a_second_claim_of_it_conflict() {
    let mut site = Site::new();
    let mut peer = site.node.peer(31);
    let first = site
        .sign_up_start(&alice(), HANDLE, "ann@app.example")
        .expect("a start");
    let second = site.sign_up_start(&bob(), [8; 32], "ann@app.example").expect("a start");
    let (alice_proposal, alice_plan) = sign_up_finish(
        &site.rp,
        &mut site.node,
        &Passkey::new(Algorithm::Ed25519, -8, 1),
        first,
    );
    let (bob_proposal, bob_plan) =
        sign_up_finish(&site.rp, &mut peer, &Passkey::new(Algorithm::Ed25519, -8, 2), second);
    let ticket = site.node.hold(alice_proposal, alice_plan);
    assert!(matches!(peer.commit(bob_proposal, bob_plan), Outcome::Conflict));
    assert!(matches!(site.node.outcome(ticket), Outcome::Accepted(_)));
    assert_eq!(site.named("ann@app.example"), Some(alice()));
}

/// A rename frees the earlier name, and another account claims it. A name in another script refuses.
#[test]
fn a_rename_frees_the_earlier_name_for_another_account() {
    let mut site = Site::new();
    let passkey = site.sign_up(&alice(), HANDLE, "ann@app.example", 1);
    let outcome = site.rename_alice(&passkey, "alice@app.example");
    assert!(matches!(outcome, Outcome::Accepted(_)), "{outcome:?}");
    site.sign_up(&bob(), [8; 32], "ann@app.example", 2);
    assert_eq!(site.named("ann@app.example"), Some(bob()));
    assert_eq!(site.named("alice@app.example"), Some(alice()));
    assert_eq!(site.name_of(&alice()).as_deref(), Some("alice@app.example"));
    // The first letter is CYRILLIC SMALL LETTER A, which looks like "a".
    assert_eq!(Name::new("\u{430}nn@app.example").err(), Some(Error::Name));
}

/// A start moves the mark of the journal past the sign-up, so the journal after it holds no sign-in method. A rename
/// ends none, so each rename after the start commits, also when it replaces the account record of an earlier rename.
#[test]
fn a_second_rename_after_a_start_commits() {
    let mut site = Site::new();
    let passkey = site.sign_up(&alice(), HANDLE, "ann@app.example", 1);
    site.node.start();
    for text in ["alice@app.example", "ally@app.example"] {
        let outcome = site.rename_alice(&passkey, text);
        assert!(matches!(outcome, Outcome::Accepted(_)), "{text}: {outcome:?}");
    }
    assert_eq!(site.named("ally@app.example"), Some(alice()));
}

/// A rename toward a name that another account took after the proposal conflicts before its journal entry. Thus a
/// crash at its commit cannot leave it in doubt, and a restore leaves the account with its earlier name.
#[test]
fn a_rename_toward_a_taken_name_conflicts_before_its_journal_entry() {
    let mut site = Site::new();
    let passkey = site.sign_up(&alice(), HANDLE, "ann@app.example", 1);
    let snapshot = site.node.memory.snapshot();
    let (proposal, plan) = site.propose_rename(&passkey, "bob@app.example");
    site.sign_up(&bob(), [8; 32], "bob@app.example", 2);
    // A commit of the rename would crash before it lands, after its journal entry.
    site.node.memory.inject_application(Fault::CrashBeforeCommit);
    assert!(matches!(site.node.commit(proposal, plan), Outcome::Conflict));
    site.node.memory.restore(&snapshot);
    site.node.driver.restore(at(0)).expect("a restore");
    site.node.run();
    assert_eq!(site.name_of(&alice()).as_deref(), Some("ann@app.example"));
    assert_eq!(site.named("ann@app.example"), Some(alice()));
}

/// A restore from a snapshot before each commit keeps each name that an acknowledged commit left: the new name of a
/// rename, and the freed name with its new owner. It revives no ended name.
#[test]
fn a_restore_keeps_each_acknowledged_name_and_revives_no_ended_one() {
    let mut site = Site::new();
    let snapshot = site.node.memory.snapshot();
    let passkey = site.sign_up(&alice(), HANDLE, "ann@app.example", 1);
    assert!(matches!(
        site.rename_alice(&passkey, "alice@app.example"),
        Outcome::Accepted(_)
    ));
    site.sign_up(&bob(), [8; 32], "ann@app.example", 2);
    site.node.memory.restore(&snapshot);
    site.node.driver.restore(at(0)).expect("a restore");
    site.node.run();
    assert_eq!(site.named("ann@app.example"), Some(bob()));
    assert_eq!(site.named("alice@app.example"), Some(alice()));
    assert_eq!(site.name_of(&alice()).as_deref(), Some("alice@app.example"));
    assert_eq!(site.name_of(&bob()).as_deref(), Some("ann@app.example"));
}

/// A sign-up whose response a crash lost completes once at a restore from a snapshot before it, with its name.
#[test]
fn an_in_doubt_sign_up_completes_once_at_restore_with_its_name() {
    let mut site = Site::new();
    let challenge = site
        .sign_up_start(&alice(), HANDLE, "ann@app.example")
        .expect("a start");
    let snapshot = site.node.memory.snapshot();
    let (proposal, plan) = sign_up_finish(
        &site.rp,
        &mut site.node,
        &Passkey::new(Algorithm::Ed25519, -8, 1),
        challenge,
    );
    let operation = proposal.operation().clone();
    site.node.memory.inject_application(Fault::LostResponse);
    assert!(matches!(site.node.commit(proposal, plan), Outcome::Unknown(_)));
    site.node.memory.restore(&snapshot);
    site.node.driver.restore(at(0)).expect("a restore");
    site.node.run();
    assert_eq!(site.named("ann@app.example"), Some(alice()));
    let ticket = site.node.driver.lookup(operation).expect("a lookup");
    site.node.run();
    assert!(matches!(
        site.node.driver.take(ticket),
        Some(Answer::Lookup(Lookup::Committed(_)))
    ));
}

/// A rename whose response a crash lost completes once at a restore from a snapshot before it. The account keeps its
/// record and gets the new name, also when an earlier rename in the journal wrote the record.
#[test]
fn an_in_doubt_rename_completes_once_at_restore() {
    for earlier in [None, Some("ally@app.example")] {
        let mut site = Site::new();
        let passkey = site.sign_up(&alice(), HANDLE, "ann@app.example", 1);
        let snapshot = site.node.memory.snapshot();
        if let Some(text) = earlier {
            assert!(matches!(site.rename_alice(&passkey, text), Outcome::Accepted(_)));
        }
        let (proposal, plan) = site.propose_rename(&passkey, "alice@app.example");
        site.node.memory.inject_application(Fault::LostResponse);
        assert!(matches!(site.node.commit(proposal, plan), Outcome::Unknown(_)));
        site.node.memory.restore(&snapshot);
        site.node.driver.restore(at(0)).expect("a restore");
        site.node.run();
        assert_eq!(site.named("alice@app.example"), Some(alice()), "after {earlier:?}");
        assert_eq!(site.name_of(&alice()).as_deref(), Some("alice@app.example"));
        assert_eq!(site.named("ann@app.example"), None);
    }
}

/// A display name with a right-to-left override: on a page, the text after it shows reversed.
const SPOOFED: &str = "Alice\u{202E}nimda";

/// The proposal of the start of a registration of alice with the display name `display_name` at 14.
fn start_with(site: &mut Site, display_name: &str, decision: Decision<'_>) -> Result<(Proposal, Plan), Error> {
    let name = name("alice@app.example");
    let user = User {
        account: &alice(),
        handle: UserHandle::from_bytes(HANDLE),
        name: &name,
        display_name,
    };
    let start = site.rp.start(
        &mut site.node.memory,
        &user,
        decision,
        at(14),
        &mut site.random,
        &mut site.node.driver,
    );
    ready(start).map_err(refused)
}

/// Contract: a page shows the display name of an account, so a new display name passes the text check: at a
/// sign-up, at a rename of the account, and at a change of the display name. Display names of other scripts pass.
#[test]
fn a_new_display_name_that_fails_the_text_check_refuses() {
    let mut site = Site::new();
    for display_name in [SPOOFED, "Alice\u{2066}x", "Jose\u{0301}"] {
        let start = start_with(&mut site, display_name, Decision::SignUp(&[]));
        assert_eq!(start.err(), Some(Error::Name), "{display_name:?}");
    }
    for display_name in ["أليس", "অ্যালিস", "爱丽丝"] {
        start_with(&mut site, display_name, Decision::SignUp(&[])).expect("a start");
    }

    let passkey = site.register(Algorithm::Ed25519, -8, 1, 0);
    let (access, fresh) = site.verified(&passkey);
    let new_name = name("alice2@app.example");
    let rename = site.rp.rename_account(
        &mut site.node.memory,
        &fresh,
        &new_name,
        SPOOFED,
        at(13),
        &mut site.random,
        &mut site.node.driver,
    );
    assert_eq!(ready(rename).map_err(refused).err(), Some(Error::Name));
    let listed = ready(site.rp.account(&mut site.node.memory, &alice()))
        .map_err(refused)
        .expect("a read")
        .expect("the account of alice");
    let changed = site.rp.set_display_name(
        &access,
        &listed,
        SPOOFED,
        at(13),
        &mut site.random,
        &mut site.node.driver,
    );
    assert_eq!(changed.err(), Some(Error::Name));
}

/// The key of the account record of `account`: the documented digest of
/// `["rsauthnz.account.1", authority, relying party ID, the CBOR of the account]`.
fn account_key(account: &Id<Human>) -> Key {
    let id = cbor::encode(&account.to_cbor(), Limits::default()).expect("an identifier");
    let authority = authority();
    let form = Value::Array(vec![
        Value::Text("rsauthnz.account.1"),
        authority.to_cbor(),
        Value::Text(RP_ID),
        Value::Bytes(&id),
    ]);
    let form = cbor::encode(&form, Limits::default()).expect("a form");
    Kind::Account.key(&rscrypto::Sha256::digest(&form)).expect("a key")
}

/// Contract: a stored display name stays usable at a server that refuses it as a new one, such as a server with earlier
/// Unicode tables than the writer. The account record of bob with `SPOOFED` reads. An added passkey and a recovery give
/// the stored display name again, so only its length bounds it: the start of an added passkey of alice commits, and a
/// recovery passes on to the check of its code.
#[test]
fn a_stored_display_name_that_the_text_check_refuses_stays_usable() {
    let mut site = Site::new();
    let key = account_key(&bob());
    let form = Value::Array(vec![
        Value::Text("rsauthnz.account.1"),
        Value::Text("bob@app.example"),
        Value::Text(SPOOFED),
        Value::Bytes(&[8; 32]),
    ]);
    let audit = Audit {
        actor: Principal::Human(bob()),
        action: Id::new("acme", "import").expect("an identifier"),
        time: at(0),
    };
    let mut proposal = Proposal::new(
        OperationId::new(b"account-of-another-server").expect("an operation"),
        audit,
        &Value::Null,
        Limits::default(),
    )
    .expect("a proposal");
    let version = AuthorityVersion::new(authority(), &1_u64.to_be_bytes()).expect("a version");
    let data = cbor::encode(&form, Limits::default()).expect("a form");
    proposal
        .write(key.clone(), None, version, None, data.into_boxed_slice())
        .expect("a write");
    let mut plan = Plan::default();
    plan.anchors.push((key, Role::Account(bob())));
    assert!(matches!(site.node.commit(proposal, plan), Outcome::Accepted(_)));
    let stored = ready(site.rp.account(&mut site.node.memory, &bob()))
        .map_err(refused)
        .expect("a read")
        .expect("the account of bob");
    assert_eq!(stored.display_name(), SPOOFED);

    let passkey = site.register(Algorithm::Ed25519, -8, 1, 0);
    let fresh = site.fresh(&passkey);
    let (proposal, plan) = start_with(&mut site, SPOOFED, Decision::Add(&fresh, &[])).expect("a start");
    assert!(matches!(site.node.commit(proposal, plan), Outcome::Accepted(_)));
    let name = name("alice@app.example");
    let user = User {
        account: &alice(),
        handle: UserHandle::from_bytes(HANDLE),
        name: &name,
        display_name: SPOOFED,
    };
    let code = Code::parse(b"27d5-8327-8803-5add-61ac-f27c-c8f7-c3ad").expect("a code");
    let options = site
        .rp
        .recovery_options(&mut site.node.memory, &user, &code, at(14), &mut site.random);
    assert_eq!(ready(options).map_err(refused).err(), Some(Error::Code));
}
