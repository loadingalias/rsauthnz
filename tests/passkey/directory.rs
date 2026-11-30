//! The directory of accounts: one name for each account, across application servers, renames, and restores.

use rsauthnz::account::{Account, Name};
use rsauthnz::crypto::Algorithm;
use rsauthnz::id::{Human, Id};
use rsauthnz::passkey::{Decision, Error, RelyingParty, Response, User, UserHandle};
use rsauthnz::store::driver::{Answer, Lookup, Plan};
use rsauthnz::transition::{Outcome, Proposal};
use rsauthnz_conformance::suite::{Fault, Subject as _};

use super::authenticator::{self, Passkey, Registration};
use super::{HANDLE, Node, ORIGIN, RP_ID, Site, alice, at, ready, refused};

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
