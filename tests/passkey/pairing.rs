//! The remote enrollment of an agent: alice makes a pairing offer with a fresh user verification, copies its code into
//! her agent, and the pairing of the agent binds its key to an identity that she owns. A code pairs one agent, once,
//! before its end. An agent-shown user code needs the application to turn it on, and alice can decline it.

use core::num::NonZeroUsize;

use rsauthnz::account::FRESH_MAX;
use rsauthnz::agent::{
    Agents, Error, Identity, Loopback, PAIRING_CODE_CHARS, PAIRING_LIFETIME, Pairing, PairingCode, Remote,
};
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::recovery::Methods;
use rsauthnz::store::driver::{Answer, Lookup, Plan};
use rsauthnz::store::{Kind, Store as _};
use rsauthnz::transition::{self, Outcome, Proposal};
use rsauthnz_conformance::suite::{Fault, Subject as _};

use super::super::authenticator::Passkey;
use super::super::thumbprint::thumbprint;
use super::super::{alice, at, ready};
use super::{World, base64url, key, refused};

impl World {
    /// Commits a pairing offer of the human of `fresh` at `seconds`, and gives the text of its code.
    fn offer(&mut self, fresh: &rsauthnz::account::Fresh, seconds: u64) -> Vec<u8> {
        let offer = self.agents.offer(fresh, None, at(seconds), &mut self.site.random);
        match self.commit(offer.expect("an offer")) {
            Outcome::Accepted(receipt) => receipt.artifact().expect("the code").to_vec(),
            outcome => panic!("the offer gave {outcome:?}"),
        }
    }

    /// The proposal of the pairing of `pairing` at `seconds`.
    fn pair(&mut self, pairing: &Pairing, seconds: u64) -> Result<(Proposal, Plan, Identity), Error> {
        let node = &mut self.site.node;
        ready(
            self.agents
                .pair(&mut node.memory, pairing, at(seconds), &mut node.driver),
        )
        .map_err(refused)
    }

    /// The identity of the pairing of `pairing`, after a lost reply.
    fn paired(&mut self, pairing: &Pairing) -> Result<Identity, Error> {
        ready(self.agents.paired(&mut self.site.node.memory, pairing)).map_err(refused)
    }
}

/// The body of the pairing of the agent with the key of `seed` and the code text `code`, as the agent sends it.
fn pairing(code: &[u8], seed: u8) -> Pairing {
    named(code, seed, "build-agent")
}

/// The body of [`pairing`] with the agent name `name`.
fn named(code: &[u8], seed: u8, name: &str) -> Pairing {
    let code = core::str::from_utf8(code).expect("text").replace('\n', "\\n");
    let body = format!(
        r#"{{"code":"{code}","key":"{}","name":"{name}"}}"#,
        base64url(&key(seed))
    );
    Pairing::parse(body.as_bytes()).expect("a pairing")
}

/// Contract: a pairing gives a new agent name, so a name that fails the text check refuses before any read, and the
/// code then pairs the agent with a valid name.
#[test]
fn a_pairing_with_a_name_that_fails_the_text_check_refuses() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let code = world.offer(&fresh, 20);
    for name in ["build\u{202E}tnega", "Jose\u{0301}"] {
        assert_eq!(
            world.pair(&named(&code, 2, name), 21).err(),
            Some(Error::Name),
            "{name:?}"
        );
    }
    let (proposal, plan, _) = world.pair(&pairing(&code, 2), 21).expect("a pairing");
    assert!(matches!(world.commit((proposal, plan)), Outcome::Accepted(_)));
}

/// Contract: a pairing code pairs one agent, once, and only before its end. The agent of the pairing is owned by the
/// human of the offer. The code that the person copies can have letters in either case and a line break.
#[test]
fn a_pairing_code_pairs_one_agent_once_and_only_before_its_end() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let code = world.offer(&fresh, 20);
    let late = world.offer(&fresh, 20);
    assert_eq!((code.len(), &code[..5]), (PAIRING_CODE_CHARS, &b"pair_"[..]));

    let pasted = [&code.to_ascii_uppercase()[..], b"\n"].concat();
    let (proposal, plan, identity) = world.pair(&pairing(&pasted, 2), 21).expect("a pairing");
    assert!(matches!(world.commit((proposal, plan)), Outcome::Accepted(_)));
    assert_eq!(
        (&identity.owner, identity.fingerprint()),
        (&alice(), Some(thumbprint(&key(2))))
    );
    assert_eq!(world.paired(&pairing(&code, 2)), Ok(identity));

    assert_eq!(world.pair(&pairing(&code, 3), 22).err(), Some(Error::Offer));
    let end = 20 + PAIRING_LIFETIME.as_secs();
    assert_eq!(world.pair(&pairing(&late, 3), end).err(), Some(Error::Expired));
}

/// Contract: of two agents that pair with one code at one time, one gets the identity, and the other refuses and gets
/// none. One commit consumes the offer and writes the identity.
#[test]
fn two_pairings_with_one_code_give_one_identity() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let code = world.offer(&fresh, 20);
    let (first, second) = (pairing(&code, 2), pairing(&code, 3));
    let (proposal, plan, _) = world.pair(&first, 21).expect("a pairing");
    let (other, other_plan, _) = world.pair(&second, 21).expect("a pairing");

    assert!(matches!(world.commit((proposal, plan)), Outcome::Accepted(_)));
    assert!(matches!(world.commit((other, other_plan)), Outcome::Conflict));
    assert_eq!(world.pair(&second, 22).err(), Some(Error::Offer));
    assert_eq!(world.paired(&first).map(|identity| identity.owner), Ok(alice()));
    assert_eq!(world.paired(&second).err(), Some(Error::NotEnrolled));
}

/// Contract: after a lost reply, a lookup of the operation of the pairing tells that it committed, and the agent reads
/// its identity with the same body. A second submit of the code refuses.
#[test]
fn a_lost_pairing_reply_resolves_by_its_operation_and_a_second_submit_refuses() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let code = world.offer(&fresh, 20);
    let body = pairing(&code, 2);
    let (proposal, plan, identity) = world.pair(&body, 21).expect("a pairing");
    let operation = proposal.operation().clone();
    world.site.node.memory.inject_application(Fault::LostResponse);
    assert!(matches!(world.site.node.commit(proposal, plan), Outcome::Unknown(_)));
    world.site.node.start();

    let ticket = world.site.node.driver.lookup(operation).expect("a lookup");
    world.site.node.run();
    assert!(matches!(
        world.site.node.driver.take(ticket),
        Some(Answer::Lookup(Lookup::Committed(_)))
    ));
    assert_eq!(world.paired(&body), Ok(identity));
    assert_eq!(world.pair(&body, 22).err(), Some(Error::Offer));
}

/// Contract: an offer commits only within the fresh user verification of its owner.
#[test]
fn an_offer_commits_only_within_the_fresh_user_verification() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let offer = world.agents.offer(&fresh, None, at(20), &mut world.site.random);
    // The sign-in of the verification was at 11.
    world.site.node.memory.set_clock(at(12 + FRESH_MAX.as_secs()));
    assert!(matches!(
        world.commit(offer.expect("an offer")),
        Outcome::Refused(transition::Error::Expired)
    ));
}

/// Contract: a pending offer pays for no anchor, so a restore ends it, and its code refuses after the restore.
#[test]
fn a_restore_ends_each_pending_offer() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let code = world.offer(&fresh, 20);
    let snapshot = world.site.node.memory.snapshot();

    world.site.node.memory.restore(&snapshot);
    world.site.node.driver.restore(at(0)).expect("a restore");
    world.site.node.run();
    assert_eq!(world.pair(&pairing(&code, 2), 30).err(), Some(Error::Offer));
}

/// Contract: a recovery of the account of the owner ends each offer before it, such as an offer that a thief of the
/// session made.
#[test]
fn a_recovery_of_the_owner_ends_each_earlier_offer() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let recovery = world.site.new_code(&fresh, 13);
    let code = world.offer(&fresh, 20);

    let challenge = world
        .site
        .recovery_challenge(&alice(), &recovery, 25)
        .expect("a recovery challenge");
    let replacement = Passkey::new(rsauthnz::crypto::Algorithm::Ed25519, -8, 9);
    let attempt = world
        .site
        .attempt(&replacement, challenge, 26, Methods::Keep)
        .expect("a recovery attempt");
    let (proposal, plan, _) = attempt.propose(&[]).expect("a recovery proposal");
    assert!(matches!(world.site.node.commit(proposal, plan), Outcome::Accepted(_)));

    assert_eq!(world.pair(&pairing(&code, 2), 27).err(), Some(Error::Offer));
}

/// Contract: the store keeps no pairing code, only its keyed digest, and no `Debug` output or error shows it.
#[test]
fn no_record_debug_output_or_error_holds_a_pairing_code() {
    let mut world = World::new();
    let (_, fresh) = world.session();
    let offer = world
        .agents
        .offer(&fresh, None, at(20), &mut world.site.random)
        .expect("an offer");
    let shown = format!("{offer:?}");
    let code = match world.commit(offer) {
        Outcome::Accepted(receipt) => receipt.artifact().expect("the code").to_vec(),
        outcome => panic!("the offer gave {outcome:?}"),
    };
    let body = pairing(&code, 2);
    let (proposal, plan, _) = world.pair(&body, 21).expect("a pairing");
    let pairing_shown = format!("{proposal:?} {body:?} {:?}", PairingCode::parse(&code));
    assert!(matches!(world.commit((proposal, plan)), Outcome::Accepted(_)));
    let refusal = format!("{:?} {0}", world.pair(&body, 22).expect_err("a refusal"));

    let text = core::str::from_utf8(&code[5..]).expect("hexadecimal digits");
    let mut bytes = [0; 16];
    rscodec::hex::decode(text.as_bytes(), &mut bytes).expect("hexadecimal digits");
    for output in [&shown, &pairing_shown, &refusal] {
        assert!(!output.contains(text), "{output}");
    }
    let all = NonZeroUsize::new(4096).expect("not zero");
    let mut records = 0;
    for kind in Kind::ALL {
        let prefix = kind.key(&[]).expect("the prefix of a kind");
        let found = ready(world.site.node.memory.range(&prefix, None, all)).expect("a range read");
        for (key, record) in found {
            records += 1;
            for held in [key.as_bytes(), &record.data] {
                let windows = |len| held.windows(len).collect::<Vec<_>>();
                assert!(!windows(16).contains(&&bytes[..]) && !windows(32).contains(&text.as_bytes()));
            }
        }
    }
    // The positive control: the scan reads the records of the offer, the pairing, and the session.
    assert!(records > 10, "{records} records");
}

/// Contract: a user code that an agent shows refuses unless the application turns it on, and a local agent with a
/// loopback address enrolls either way.
#[test]
fn an_agent_shown_code_refuses_unless_the_application_turns_it_on() {
    let mut world = World::new();
    let agents = Agents::new(Id::new("acme", "agents").expect("an identifier"), Limits::default());
    let mut enroll = |agents: &Agents, loopback: Option<&Loopback>| {
        let random = &mut world.site.random;
        agents
            .enroll(&key(2), "build-agent", loopback, None, None, at(20), random)
            .map(|_| ())
    };
    assert_eq!(enroll(&agents, None), Err(Error::ShownCode));
    let loopback = Loopback::parse("http://127.0.0.1:4711/callback").expect("a loopback address");
    assert_eq!(enroll(&agents, Some(&loopback)), Ok(()));
    assert_eq!(enroll(&agents.with_remote(Remote::ShownCode), None), Ok(()));
}

/// Contract: a human who declines a request ends it: a later approval and the finish of the agent refuse.
#[test]
fn a_declined_request_refuses_its_approval_and_its_finish() {
    let mut world = World::new();
    let agent = world.request(2, "build-agent", None, 20);
    let (access, fresh) = world.session();
    let decline = world.agents.decline(
        &mut world.site.node.memory,
        &access,
        &agent.started.code,
        at(21),
        &mut world.site.random,
    );
    let (proposal, plan, checked) = ready(decline).map_err(refused).expect("a decline");
    let outcome = world.commit((proposal, plan));
    assert_eq!(checked.release(&outcome), Some(()));

    assert_eq!(
        world.approval(&fresh, &agent.started.code, 22).err(),
        Some(Error::Request)
    );
    assert_eq!(world.finish(&agent, None, 23).err(), Some(Error::Request));
}
