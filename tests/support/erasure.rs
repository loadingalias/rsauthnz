//! The erasure of an account through the short path, on a binding that supports a restore. The tests of the memory
//! binding, the file binding, and the PostgreSQL binding run [`journey`].

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::assert_matches;
use std::sync::Arc;

use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, Error};
use rsauthnz::cbor::{self, Value};
use rsauthnz::crypto::Algorithm;
use rsauthnz::limits::Limits;
use rsauthnz::passkey::{self, Assertion, Response};
use rsauthnz::session::Opened;
use rsauthnz::store::driver::Driver;
use rsauthnz::store::{Journal, Kind, Profile, Sequence, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::suite::Subject;
use rscrypto::ChaCha20Rng;

use super::authenticator::{self, Get, Passkey, Registration};
use super::person::{held, present};
use super::vault::Vault;

const ORIGIN: &str = "https://app.example";
const RP_ID: &str = "app.example";
const START: u64 = 1_800_000_000;

/// Contract (A735): an erasure leaves no record in the store that holds a name, a display name, the name of a passkey, a
/// credential ID, or a public key of the account. Its session ends, a sign-in with an erased passkey asks the provider
/// to forget it, and another person can take the name. A restore from a snapshot before the erasure applies the
/// erasure again from the journal. Then the operator can delete the journal entries that no kept snapshot needs, which
/// hold data of the account too, and the site still serves.
pub(crate) async fn journey<S: Subject>(store: S) {
    let custody = Vault::default();
    let seconds = Arc::new(AtomicU64::new(START));
    let clock = {
        let seconds = Arc::clone(&seconds);
        move || {
            Reading::new(
                Duration::from_secs(seconds.load(Ordering::SeqCst)),
                Some(Duration::from_secs(1)),
                ReadingSource::Caller,
            )
        }
    };
    let advance = |time: u64| {
        seconds.fetch_add(time, Ordering::SeqCst);
        store.set_clock(clock());
    };
    let server = async |seed: u8| {
        let builder = Auth::builder(ORIGIN, "Example").random(ChaCha20Rng::from_seed([seed; 32]));
        builder
            .build(store.clone(), &custody, clock.clone())
            .await
            .expect("a server")
    };
    advance(0);
    let auth = server(1).await;
    // The first sign-in challenge comes after the replay floor of the start.
    advance(10);

    let (phone, laptop) = (
        Passkey::new(Algorithm::Ed25519, -8, 0xa1),
        Passkey::new(Algorithm::Es256, -7, 0xa2),
    );
    let (first, name) = (
        Name::new("alice@example.com").expect("a name"),
        Name::new("alice@work.example").expect("a name"),
    );
    sign_up(&auth, &first, &phone).await;
    let listed = auth.relying_party().find(&mut auth.store(), &first).await;
    let handle = listed.expect("a read").expect("the account").handle().to_bytes();
    let opened = sign_in(&auth, &phone, handle).await.expect("a sign-in");
    let (access, account) = auth.session(opened.session.identifier()).await.expect("the session");
    let options = auth.add_passkey_options(&access, &account).await.expect("the options");
    let added = response(&laptop, &options);
    auth.add_passkey(&access, &added).await.expect("the second passkey");
    let renamed = auth.rename_passkey(&access, &account, &laptop.id, "Alice's laptop");
    renamed.await.expect("the name of the passkey");
    let renamed = auth.rename_account(&access, &account, &name, "Alice Liddell");
    renamed.await.expect("the name of the account");
    let (_, account) = auth.session(opened.session.identifier()).await.expect("the session");
    drop(auth.recovery_code(&access, &account).await.expect("a recovery code"));

    let person = [
        ("name", name.as_str().as_bytes()),
        ("display name", b"Alice Liddell"),
        ("name of a passkey", b"Alice's laptop"),
        ("credential ID", &phone.id),
        ("other credential ID", &laptop.id),
        ("public key", public(&phone)),
        ("other public key", public(&laptop)),
    ];
    assert_eq!(held(&store, &person).await, person.map(|(what, _)| what));
    let snapshot = store.snapshot();

    auth.erase_account(&access, &account).await.expect("the erasure");
    assert_eq!(held(&store, &person).await, [""; 0]);
    let ended = auth.session(opened.session.identifier()).await;
    assert_matches!(ended, Err(Error::SignedOut));
    for passkey in [&phone, &laptop] {
        let refused = sign_in(&auth, passkey, handle).await;
        assert_matches!(refused, Err(Error::Passkey(passkey::Error::Removed)));
    }
    drop(auth);

    store.restore(&snapshot);
    assert_eq!(
        held(&store, &person).await.len(),
        person.len(),
        "the snapshot has the person"
    );
    let profile = Profile::new(store.declaration()).expect("a profile");
    let mut random = ChaCha20Rng::from_seed([2; 32]);
    let mut driver = Driver::new(profile, Limits::default(), &mut random).expect("a driver");
    driver.restore(clock()).expect("a restore");
    driver.run(&mut store.clone()).await.expect("the activation");
    drop(driver);
    let auth = server(3).await;
    assert_eq!(held(&store, &person).await, [""; 0], "the journal repeats the erasure");
    advance(60);
    for passkey in [&phone, &laptop] {
        let refused = sign_in(&auth, passkey, handle).await;
        assert_matches!(refused, Err(Error::Passkey(passkey::Error::Removed)));
    }

    // The rule for the entries of `docs/content/restore.md`, with a snapshot of the store as it is now.
    assert_ne!(journaled(&store, &person).await, [""; 0], "the journal has the person");
    let mark = Store::read(&mut store.clone(), &Kind::Mark.key(&[]).expect("a key")).await;
    let mark = mark.expect("a read").expect("the mark record");
    let Ok(Value::Array(items)) = cbor::decode(&mark.data, Limits::default()) else {
        panic!("a CBOR array");
    };
    let Some(Value::Unsigned(sequence)) = items.get(1) else {
        panic!("the sequence of the mark");
    };
    store.lose(..=Sequence(*sequence));
    assert_eq!(journaled(&store, &person).await, [""; 0]);
    drop(auth);
    let auth = server(4).await;
    advance(60);

    let other = Passkey::new(Algorithm::Ed25519, -8, 0xa3);
    sign_up(&auth, &name, &other).await;
    let listed = auth.relying_party().find(&mut auth.store(), &name).await;
    let handle = listed.expect("a read").expect("the account").handle().to_bytes();
    sign_in(&auth, &other, handle)
        .await
        .expect("the sign-in of the next holder of the name");
}

/// The names of the values of `person` that an entry of the restore journal of `store` holds.
async fn journaled<'a, S: Subject>(store: &S, person: &[(&'a str, &[u8])]) -> Vec<&'a str> {
    const PAGE: NonZeroUsize = NonZeroUsize::new(1_024).expect("the page is not empty");
    let entries = Journal::read(&mut store.clone(), Sequence(0), PAGE).await;
    let entries = entries.expect("the entries of the journal");
    assert!(entries.len() < PAGE.get(), "one page has each entry");
    let bytes: Vec<_> = entries.into_iter().map(|entry| entry.data).collect();
    present(&bytes, person)
}

/// The last coordinate of the public key of `passkey`. A record names the algorithm of the key in another form than the
/// authenticator, so the store does not hold the bytes of its `COSE_Key`.
pub(crate) fn public(passkey: &Passkey) -> &[u8] {
    passkey.cose_key.last_chunk::<32>().expect("a COSE_Key")
}

/// The response of `navigator.credentials.create()` with `passkey` for `options`.
fn response(passkey: &Passkey, options: &[u8]) -> Response {
    let json = Registration::new(passkey, RP_ID, ORIGIN, authenticator::challenge(options)).json();
    Response::parse(&json).expect("a registration response")
}

/// The sign-up of `name` with `passkey`.
pub(crate) async fn sign_up<S: Store + Journal + Clone>(auth: &Auth<S>, name: &Name, passkey: &Passkey) {
    let options = auth.sign_up_options(name).await.expect("the options");
    auth.sign_up(&response(passkey, &options)).await.expect("the sign-up");
}

/// The sign-in with `passkey` of the account with the user handle `handle`.
async fn sign_in<S: Store + Journal + Clone>(
    auth: &Auth<S>,
    passkey: &Passkey,
    handle: [u8; 32],
) -> Result<Opened, Error<<S as Store>::Error>> {
    let options = auth.sign_in_options()?;
    let json = Get::new(passkey, RP_ID, ORIGIN, authenticator::challenge(&options), handle).json();
    auth.sign_in(Assertion::parse(&json).expect("an assertion"), None).await
}
