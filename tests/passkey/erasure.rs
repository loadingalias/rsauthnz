//! The erasure of an account against a change of another server (A735).

use rsauthnz::account::{Fresh, Records};
use rsauthnz::crypto::Algorithm;
use rsauthnz::grant::Grants;
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::passkey::{Decision, UserHandle};
use rsauthnz::transition::Outcome;
use rsauthnz_conformance::suite::Subject as _;

use super::authenticator::{self, Passkey, Registration};
use super::person::held;
use super::{HANDLE, ORIGIN, RP_ID, Site, at, ready};

impl Site {
    /// Erases alice at `seconds` with the verification `fresh`: the end of her account, and then each commit of the
    /// deletion.
    fn erase(&mut self, fresh: &Fresh, seconds: u64) {
        let grants = Grants::new(Id::new("acme", "agents").expect("an identifier"), Limits::default());
        let records = Records {
            rp: &self.rp,
            sessions: &self.sessions,
            clis: Id::new("acme", "cli").expect("an identifier"),
            grants: &grants,
        };
        let (node, random) = (&mut self.node, &mut self.random);
        let erasure = records.erase(&mut node.memory, fresh, at(seconds), random, &mut node.driver);
        let mut next = Some(ready(erasure).expect("an erasure"));
        while let Some((proposal, plan)) = next {
            assert!(matches!(node.commit(proposal, plan), Outcome::Accepted(_)));
            let handle = UserHandle::from_bytes(HANDLE);
            let deletion = records.purge(&mut node.memory, Some(&handle), at(seconds), random);
            next = ready(deletion).expect("a deletion");
        }
    }
}

/// Contract: a server read an account for the finish of a second passkey, and then another server erased the account. The
/// first server stops before it commits the passkey. A restore from a snapshot before the erasure gives no record of
/// either passkey.
#[test]
fn a_restore_completes_no_passkey_of_an_erased_account() {
    let mut site = Site::new();
    let first = site.register(Algorithm::Ed25519, -8, 1, 0);
    let fresh = site.fresh(&first);
    let options = site.add_options(&fresh);
    let late = Passkey::new(Algorithm::Es256, -7, 2);
    let json = Registration::new(&late, RP_ID, ORIGIN, authenticator::challenge(&options)).json();
    let snapshot = site.node.memory.snapshot();

    let mut stopped = site.node.peer(38);
    core::mem::swap(&mut site.node, &mut stopped);
    let registration = site.finish(&json, at(13)).expect("a finish");
    let (proposal, plan) = registration.propose(Decision::Add(&fresh, &[])).expect("a proposal");
    core::mem::swap(&mut site.node, &mut stopped);
    site.erase(&fresh, 13);
    let (_, _) = stopped.until_commit(proposal, plan);
    drop(stopped);

    site.node.memory.restore(&snapshot);
    site.node.driver.restore(at(0)).expect("a restore");
    site.node.run();
    let passkeys = [("first", &first.id[..]), ("late", &late.id)];
    assert_eq!(ready(held(&site.node.memory, &passkeys)), [""; 0]);
}
