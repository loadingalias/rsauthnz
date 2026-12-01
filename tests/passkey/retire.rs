//! Algorithm retirement: alice, an operator of the site, retires a signature primitive. Each passkey, session, and agent
//! request that depends only on it refuses at its next check. A composite keeps its other component, and a session from
//! before the time of compromise keeps its validity. A recovery code installs a passkey of an accepted algorithm, and a
//! restore keeps each retirement.

use rsauthnz::account::Name;
use rsauthnz::authz;
use rsauthnz::crypto::{Algorithm, Authentication, Primitive};
use rsauthnz::id::{Authority, Id};
use rsauthnz::limits::Limits;
use rsauthnz::passkey::{self, User, UserHandle};
use rsauthnz::recovery::{Code, Passkeys};
use rsauthnz::retire::{self, Retirement, Retirements};
use rsauthnz::session::{self, Access};
use rsauthnz::transition::Outcome;
use rsauthnz_conformance::suite::Subject as _;

use super::super::authenticator::{Get, Passkey};
use super::super::{HANDLE, ORIGIN, RP_ID, alice, at, authority as site, ready};
use super::{API, Error, Grantor, permission, resource, time};

impl Grantor {
    /// Commits the retirement `retirement` of the retired set of `authority` by alice, whose session is `access`, at
    /// `seconds`. The policy of the tests permits it to alice.
    pub(super) fn retire(
        &mut self,
        authority: &Id<Authority>,
        access: &Access,
        retirement: Retirement,
        seconds: u64,
    ) -> Result<Outcome, retire::Error> {
        if !self.policy.held.contains(&(resource("site"), retire::action())) {
            self.policy.held.push((resource("site"), retire::action()));
        }
        let evidence = access.session().evidence();
        let checked = authz::check(
            evidence,
            &retire::action(),
            &resource("site"),
            &self.policy,
            at(seconds),
        )
        .expect("the policy permits alice");
        let node = &mut self.world.site.node;
        let retirements = Retirements::new(authority.clone(), Limits::default());
        let retire = retirements.retire(
            &mut node.memory,
            &checked,
            retirement,
            at(seconds),
            &mut self.world.site.random,
            &mut node.driver,
        );
        let (proposal, plan) = ready(retire).map_err(|failure| match failure {
            rsauthnz::store::Failure::Refused(error) => error,
            rsauthnz::store::Failure::Store(error) => panic!("the memory binding failed a read: {error}"),
        })?;
        Ok(self.world.commit((proposal, plan)))
    }

    /// The check of the session of `access` at `seconds`.
    fn confirm(&mut self, access: &Access, seconds: u64) -> Result<(), session::Error> {
        let site = &mut self.world.site;
        let confirm = site
            .sessions
            .confirm(&mut site.node.memory, access.session(), at(seconds));
        ready(confirm).map_err(|failure| match failure {
            rsauthnz::store::Failure::Refused(error) => error,
            rsauthnz::store::Failure::Store(error) => panic!("the memory binding failed a read: {error}"),
        })
    }

    /// The session of a sign-in of alice with her Ed25519 passkey at `seconds`.
    fn sign_in_at(&mut self, seconds: u64) -> Result<Access, passkey::Error> {
        let site = &mut self.world.site;
        let options = site.options(at(seconds));
        let json = Get::new(&self.world.passkey, RP_ID, ORIGIN, options, HANDLE).json();
        let (proposal, plan, opening) = site.sign_in(&json, at(seconds))?;
        let opened = opening
            .release(&site.node.commit(proposal, plan))
            .expect("the session of the accepted sign-in");
        let check = site
            .sessions
            .check(&mut site.node.memory, opened.session.identifier(), at(seconds));
        let Ok(session::Check::Active(access)) = ready(check) else {
            panic!("the session does not serve");
        };
        Ok(access)
    }
}

/// The retirement of `primitive` with no time of compromise.
const fn retirement(primitive: Primitive) -> Retirement {
    Retirement {
        primitive,
        compromise: None,
    }
}

/// Contract: after a retirement of Ed25519, the session of an Ed25519 sign-in and a new sign-in with the Ed25519
/// passkey refuse at their next check. A second retirement of the primitive and a time of compromise in the future
/// refuse.
#[test]
fn a_retirement_refuses_each_session_and_sign_in_of_its_algorithm_at_the_next_check() {
    let mut grantor = Grantor::new();
    let (access, _) = grantor.world.session();
    grantor.confirm(&access, 20).expect("a session that serves");

    let ed25519 = retirement(Primitive::Ed25519);
    assert!(matches!(
        grantor.retire(&site(), &access, ed25519, 20),
        Ok(Outcome::Accepted(_))
    ));
    assert_eq!(
        grantor.confirm(&access, 21),
        Err(session::Error::Retired(Primitive::Ed25519))
    );
    assert_eq!(
        grantor.sign_in_at(22).err(),
        Some(passkey::Error::Retired(Primitive::Ed25519))
    );

    assert_eq!(
        grantor.retire(&site(), &access, ed25519, 23).err(),
        Some(retire::Error::Already)
    );
    let future = Retirement {
        primitive: Primitive::EcdsaP256,
        compromise: Some(time(3_600)),
    };
    assert_eq!(
        grantor.retire(&site(), &access, future, 23).err(),
        Some(retire::Error::Compromise)
    );
}

/// Contract: with a time of compromise, a session that a sign-in established before it keeps its validity, and a
/// session of a sign-in after it ends.
#[test]
fn a_session_from_before_the_time_of_compromise_stays_valid() {
    let mut grantor = Grantor::new();
    let (before, _) = grantor.world.session();
    let after = grantor.sign_in_at(25).expect("a sign-in");
    let compromise = Retirement {
        primitive: Primitive::Ed25519,
        compromise: Some(time(20)),
    };
    assert!(matches!(
        grantor.retire(&site(), &before, compromise, 30),
        Ok(Outcome::Accepted(_))
    ));

    // The sign-in of `before` was at 11, with a bound of one second.
    assert_eq!(grantor.confirm(&before, 31), Ok(()));
    assert_eq!(
        grantor.confirm(&after, 31),
        Err(session::Error::Retired(Primitive::Ed25519))
    );
}

/// Contract: the composite key of an agent serves while one of its components is accepted, and the scope names the
/// remaining guarantee. After a retirement of both components, the agent refuses.
#[test]
fn a_composite_with_one_retired_component_serves_and_names_its_remaining_guarantee() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    grantor.issue(&fresh, &[permission("repo-x", "repo.read")], time(3600), 30);
    let agents = super::authority();
    let scope = grantor.check(API, "repo-x", "repo.read", 31).expect("a use");
    assert_eq!(scope.authentication(), Some(Authentication::Hybrid));

    let ed25519 = retirement(Primitive::Ed25519);
    assert!(matches!(
        grantor.retire(&agents, &access, ed25519, 32),
        Ok(Outcome::Accepted(_))
    ));
    let scope = grantor
        .check(API, "repo-x", "repo.read", 33)
        .expect("a use under ML-DSA-65");
    assert_eq!(scope.authentication(), Some(Authentication::PostQuantum));

    let ml_dsa = retirement(Primitive::MlDsa65);
    let second = grantor.retire(&agents, &access, ml_dsa, 34);
    assert!(matches!(second, Ok(Outcome::Accepted(_))), "{second:?}");
    // The issue of a credential refuses first: its holder key and its issuer key have only retired components.
    assert_eq!(
        grantor.check(API, "repo-x", "repo.read", 35).err(),
        Some(Error::Retired(Primitive::MlDsa65))
    );
}

/// Contract: after a retirement of Ed25519, the recovery options offer no Ed25519 key, a recovery with an Ed25519
/// passkey refuses, and a recovery with a passkey of an accepted algorithm installs it. Its session depends on no
/// signature algorithm, so it serves.
#[test]
fn a_recovery_code_installs_a_passkey_of_an_accepted_algorithm() {
    let mut grantor = Grantor::new();
    let (access, fresh) = grantor.world.session();
    let code = grantor.world.site.new_code(&fresh, 13);
    let ed25519 = retirement(Primitive::Ed25519);
    assert!(matches!(
        grantor.retire(&site(), &access, ed25519, 20),
        Ok(Outcome::Accepted(_))
    ));

    let site_of = &mut grantor.world.site;
    let name = Name::new("alice@app.example").expect("a name");
    let alice = alice();
    let user = User {
        account: &alice,
        handle: UserHandle::from_bytes(HANDLE),
        name: &name,
        display_name: "Alice",
    };
    let parsed = Code::parse(&code).expect("a code");
    let options = site_of
        .rp
        .recovery_options(&mut site_of.node.memory, &user, &parsed, at(21), &mut site_of.random);
    let options = String::from_utf8(ready(options).expect("the options")).expect("JSON");
    assert!(
        !options.contains(r#""alg":-8"#) && options.contains(r#""alg":-7"#),
        "{options}"
    );

    let challenge = site_of
        .recovery_challenge(&alice, &code, 22)
        .expect("a recovery challenge");
    let retired = Passkey::new(Algorithm::Ed25519, -8, 7);
    assert_eq!(
        site_of.attempt(&retired, challenge.clone(), 23, Passkeys::Keep).err(),
        Some(passkey::Error::Retired(Primitive::Ed25519))
    );
    let accepted = Passkey::new(Algorithm::Es256, -7, 8);
    let attempt = site_of
        .attempt(&accepted, challenge, 23, Passkeys::Keep)
        .expect("a recovery");
    let (proposal, plan, opening) = attempt.propose(&[]).expect("a recovery proposal");
    let opened = opening
        .release(&site_of.node.commit(proposal, plan))
        .expect("the session of the recovery");
    let check = site_of
        .sessions
        .check(&mut site_of.node.memory, opened.session.identifier(), at(24));
    assert!(matches!(ready(check), Ok(session::Check::Active(_))));
}

/// Contract: a restore from a snapshot before a retirement keeps the retirement, so the retired passkey still refuses.
#[test]
fn a_restore_from_an_older_snapshot_keeps_each_retirement() {
    let mut grantor = Grantor::new();
    let (access, _) = grantor.world.session();
    let snapshot = grantor.world.site.node.memory.snapshot();
    let ed25519 = retirement(Primitive::Ed25519);
    assert!(matches!(
        grantor.retire(&site(), &access, ed25519, 20),
        Ok(Outcome::Accepted(_))
    ));

    let node = &mut grantor.world.site.node;
    node.memory.restore(&snapshot);
    node.driver.restore(at(0)).expect("a restore");
    node.run();
    let retired = ready(Retirements::new(site(), Limits::default()).read(&mut node.memory)).expect("the set");
    assert_eq!(retired.retirements(), [ed25519]);
    assert_eq!(
        grantor.sign_in_at(30).err(),
        Some(passkey::Error::Retired(Primitive::Ed25519))
    );
    // The set keeps its order across a restore, so a later retirement adds to it.
    let p256 = retirement(Primitive::EcdsaP256);
    assert!(matches!(
        grantor.retire(&site(), &access, p256, 31),
        Ok(Outcome::Accepted(_))
    ));
}
