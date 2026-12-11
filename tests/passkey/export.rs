//! The move of a site to another store through an authority export: each passkey signs in, each signed-out session and
//! used recovery code refuses, each session keeps serving, each ceremony from before the export refuses, and the
//! stream holds no secret.

use rsauthnz::account::{FRESH_MAX, Fresh};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::export::{Checked, Exporter};
use rsauthnz::id::{Human, Id};
use rsauthnz::passkey::{Error, Response};
use rsauthnz::recovery::Methods;
use rsauthnz::session::{self, Check, Identifier, Revoker};
use rsauthnz::transition::Outcome;
use rscodec::base64::Profile::Url;
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey};

use super::authenticator::{self, Get, Passkey, Registration};
use super::moved::{Source, moved};
use super::{HANDLE, ORIGIN, RP_ID, Site, alice, at, authority, hex, ready, refused};

impl Site {
    /// Moves the store of the site to a new memory binding: the cut-over and the export at `cut`, with the items of the
    /// custody keys that `keys` adds, and the import at `seconds`. Gives the stream and the checked import.
    pub(super) fn moved(
        &mut self,
        cut: u64,
        seconds: u64,
        keys: impl FnOnce(&mut Exporter) -> Vec<u8>,
    ) -> (Vec<u8>, Checked) {
        let (key, secret) = export_key();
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
        moved(source, &key, sign, keys, at(cut), at(seconds))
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

/// The key that signs the manifest of each move of the site, the key of `rsauthnz_fuzz::EXPORT`, and its secret key.
fn export_key() -> (Handle, MlDsa65EcdsaP256SecretKey) {
    let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
        out.fill(6);
        Ok(())
    })
    .expect("a fixed filler makes a key pair");
    let key = Handle::new(
        KeyId::from_bytes([6; 16]),
        Algorithm::MlDsa65EcdsaP256,
        &public.to_bytes(),
    )
    .expect("a composite public key makes a handle");
    (key, secret)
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
    let attempt = site.attempt(&second, challenge, 14, Methods::Keep).expect("a recovery");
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

    let (stream, _) = site.moved(30, 40, |_| Vec::new());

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

/// A move carries each custody key and secret that can leave its custody, and names each one that stays behind.
#[cfg(all(feature = "native-custody", any(target_os = "linux", target_os = "macos", windows)))]
#[test]
fn a_move_carries_each_sealed_key_and_names_each_key_that_stays() {
    use core::mem::DropGuard;

    use rsauthnz::auth::{issuer_key, site_secret};
    use rsauthnz::custody::{Custody, FileCustody, Isolation, Item};
    use rsauthnz::export;
    use rsauthnz_conformance::memory::{Memory, Schedule};
    use rscrypto::ChaCha20Rng;

    let custody = |name: &str| {
        let dir = std::env::temp_dir().join(format!("rsauthnz-export-{}-{name}", std::process::id()));
        std::fs::create_dir(&dir).expect("a new directory");
        let custody = FileCustody::open(&dir, Isolation::User).expect("a custody");
        (
            custody,
            DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).unwrap_or_default()),
        )
    };
    let ((source, _source_dir), (destination, _destination_dir)) = (custody("source"), custody("destination"));
    let mut random = ChaCha20Rng::from_seed([14; 32]);
    let secret = ready(source.secret(site_secret(RP_ID), &mut random)).expect("the site secret");
    let issuer =
        ready(source.key(issuer_key(RP_ID), Algorithm::MlDsa65EcdsaP256, &mut random)).expect("the issuer key");
    let with = KeyId::from_bytes([15; 16]);
    let recipient = ready(destination.recipient(with, &mut random)).expect("a recipient");
    let carried = [
        (site_secret(RP_ID), Item::Secret),
        (issuer_key(RP_ID), Item::Key(Algorithm::MlDsa65EcdsaP256)),
    ];
    // A key of a Secure Enclave cannot leave its custody, so the stream only names it.
    let enclave = (KeyId::from_bytes([16; 16]), Item::Key(Algorithm::MlDsa65EcdsaP256));
    let mut site = Site::new();
    let passkey = site.register(Algorithm::Ed25519, -8, 1, 0);
    site.session_of(&passkey, HANDLE, 11, None);
    let mut last = Vec::new();
    let (stream, checked) = site.moved(30, 40, |exporter| {
        let mut items = Vec::new();
        for (id, item) in carried {
            let sealed = ready(source.seal(id, item, &recipient, &mut random)).expect("a sealed key");
            last = exporter.sealed(&sealed).expect("the export takes the key");
            items.extend(&last);
        }
        items.extend(exporter.stays(enclave.0, enclave.1).expect("the export names the key"));
        items
    });
    assert_eq!(checked.report().sealed, carried);
    assert_eq!(checked.report().stayed, [enclave]);
    for sealed in checked.sealed() {
        ready(destination.open(sealed, with, &mut random)).expect("the destination opens the key");
    }
    let opened = ready(destination.secret(site_secret(RP_ID), &mut random)).expect("the site secret");
    assert_eq!(opened.as_bytes(), secret.as_bytes());
    let opened =
        ready(destination.key(issuer_key(RP_ID), Algorithm::MlDsa65EcdsaP256, &mut random)).expect("the issuer key");
    assert_eq!(opened.public_key(), issuer.public_key());
    let holds = |needle: &[u8]| stream.windows(needle.len()).any(|window| window == needle);
    // The positive control: the stream holds the records of alice, which hold her user handle.
    assert!(holds(&HANDLE) && !holds(secret.as_bytes()));
    // A changed sealed key refuses at the manifest, which holds the count and the digest of the key items.
    let start = stream
        .windows(last.len())
        .position(|window| window == last)
        .expect("the item of the issuer key");
    let mut changed = stream.clone();
    changed[start + last.len() - 1] ^= 1;
    let mut destination = Memory::new(Schedule::None);
    let imported = super::moved::import(&mut destination, &changed, &site.rp, &export_key().0, at(40));
    assert_eq!(imported.err(), Some(export::Error::Keys));
}
