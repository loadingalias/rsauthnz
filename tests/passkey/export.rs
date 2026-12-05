//! The move of a site to another store through an authority export: each passkey signs in, each signed-out session and
//! used recovery code refuses, each session keeps serving, each ceremony from before the export refuses, and the
//! stream holds no secret.

use rsauthnz::account::{FRESH_MAX, Fresh};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::id::{Human, Id};
use rsauthnz::passkey::{Error, Response};
use rsauthnz::recovery::Passkeys;
use rsauthnz::session::{self, Check, Identifier, Revoker};
use rsauthnz::transition::Outcome;
use rscodec::base64::Profile::Url;
use rscrypto::auth::MlDsa65Ed25519;

use super::authenticator::{self, Get, Passkey, Registration};
use super::moved::{Source, moved};
use super::{HANDLE, ORIGIN, RP_ID, Site, alice, at, authority, hex, ready, refused};

impl Site {
    /// Moves the store of the site to a new memory binding: the cut-over and the export at `cut`, and the import at
    /// `seconds`. Gives the stream.
    pub(super) fn moved(&mut self, cut: u64, seconds: u64) -> Vec<u8> {
        let (public, secret) = MlDsa65Ed25519::generate_keypair(|out| {
            out.fill(6);
            Ok(())
        })
        .expect("a fixed filler makes a key pair");
        let key = Handle::new(
            KeyId::from_bytes([6; 16]),
            Algorithm::MlDsa65Ed25519,
            &public.to_bytes(),
        )
        .expect("a composite public key makes a handle");
        let sign = |message: &[u8]| {
            secret
                .sign_deterministic(message, &[])
                .expect("a composite key signs with an empty context")
                .as_bytes()
                .to_vec()
        };
        let source = Source {
            memory: &mut self.node.memory,
            driver: &mut self.node.driver,
            authority: authority(),
            rp: &self.rp,
        };
        moved(source, &key, sign, at(cut), at(seconds)).0
    }

    /// The check of the session `identifier` at `seconds`.
    fn checked(&mut self, identifier: &Identifier, seconds: u64) -> Result<Check, session::Error> {
        match ready(self.sessions.check(&mut self.node.memory, identifier, at(seconds))) {
            Ok(check) => Ok(check),
            Err(session::Failure::Refused(error)) => Err(error),
            Err(session::Failure::Store(error)) => panic!("the memory binding reads with no failure: {error}"),
        }
    }
}

/// The secret bytes of a session identifier: the bytes of its cookie value after its locator of 16 bytes.
fn secret(identifier: &Identifier) -> Vec<u8> {
    let text = identifier.encode().expect("the cookie value");
    let mut bytes = [0; session::IDENTIFIER_BYTES];
    Url.decode(text.as_bytes(), &mut bytes).expect("base64url");
    bytes[16..].to_vec()
}

#[test]
fn a_moved_site_signs_in_with_each_passkey_and_refuses_each_ended_value_and_ceremony() {
    let mut site = Site::new();
    let first = site.register(Algorithm::Ed25519, -8, 1, 0);
    // A recovery code that a recovery uses, with a second passkey.
    let opened = site.signed_in_with(&first, 11);
    let Ok(Check::Active(access)) = site.checked(opened.session.identifier(), 12) else {
        panic!("the session serves");
    };
    let fresh = Fresh::check(&access, FRESH_MAX, at(12)).expect("a fresh verification");
    let text = site.new_code(&fresh, 12);
    let challenge = site.recovery_challenge(&alice(), &text, 13).expect("the options");
    let second = Passkey::new(Algorithm::Ed25519, -8, 2);
    let attempt = site
        .attempt(&second, challenge, 14, Passkeys::Keep)
        .expect("a recovery");
    let (proposal, plan, opening) = attempt.propose(&[]).expect("a proposal");
    assert!(opening.release(&site.node.commit(proposal, plan)).is_some());
    // A session that signs out, and a session that stays.
    let out = site.session_of(&first, HANDLE, 21, None).session;
    let kept = site.session_of(&second, HANDLE, 23, None).session;
    let Ok(Check::Active(access)) = site.checked(out.identifier(), 24) else {
        panic!("the session serves");
    };
    let (proposal, plan) = site
        .sessions
        .revoke(access.session(), Revoker::Own(&access), &[], at(24), &mut site.random)
        .expect("a revocation");
    assert!(matches!(site.node.commit(proposal, plan), Outcome::Accepted(_)));
    // Two ceremonies in progress at the cut-over: a sign-in and the registration of a new account.
    let sign_in = Get::new(&first, RP_ID, ORIGIN, site.options(at(25)), HANDLE).json();
    let carol = Id::<Human>::new("acme", "carol").expect("an identifier");
    let options = site.options_of(&carol, [7; 32]);
    let registration = Registration::new(
        &Passkey::new(Algorithm::Ed25519, -8, 3),
        RP_ID,
        ORIGIN,
        authenticator::challenge(&options),
    )
    .json();

    let stream = site.moved(30, 40);

    for passkey in [&first, &second] {
        site.session_of(passkey, HANDLE, 51, None);
    }
    assert!(matches!(site.checked(kept.identifier(), 52), Ok(Check::Active(_))));
    assert_eq!(site.checked(out.identifier(), 52).err(), Some(session::Error::Unknown));
    assert_eq!(site.recovery_challenge(&alice(), &text, 53).err(), Some(Error::Code));
    assert_eq!(site.sign_in(&sign_in, at(54)).err(), Some(Error::Challenge));
    let response = Response::parse(&registration).expect("a response");
    let finish = site
        .rp
        .finish(&mut site.node.memory, &response, at(55), &mut site.node.driver);
    assert_eq!(ready(finish).map_err(refused).err(), Some(Error::Challenge));

    let holds = |needle: &[u8]| stream.windows(needle.len()).any(|window| window == needle);
    // The positive control: the stream holds the records of alice, which hold her user handle.
    assert!(holds(&HANDLE));
    let digits: Vec<u8> = text.iter().copied().filter(|byte| *byte != b'-').collect();
    let code = hex(str::from_utf8(&digits).expect("ASCII"));
    for needle in [
        &text,
        &digits,
        &code,
        &secret(out.identifier()),
        &secret(kept.identifier()),
    ] {
        assert!(!holds(needle));
    }
}
