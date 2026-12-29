//! The replacement of the lost keys of a site, on a binding that supports a restore. The tests of the memory binding and
//! the PostgreSQL binding run [`journey`].

use core::mem::DropGuard;
use std::assert_matches;
use std::path::Path;
use std::sync::Arc;

use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, Error};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::passkey;
use rsauthnz::store::{Journal, Store};
use rsauthnz_conformance::suite::Subject;
use rscrypto::ChaCha20Rng;

use super::authenticator::Passkey;
use super::clock::Clock;
use super::erasure::{sign_in, sign_up};

/// The persons of the site: one more than a page of the replacement has.
pub(crate) const PERSONS: usize = 64;

/// Contract: after the loss of both site keys, a start refuses. After the replacement, each person signs in, and no other
/// person takes a used name. A restore from a snapshot before the loss keeps the new keys, and a server with the lost
/// keys refuses.
pub(crate) async fn journey<S: Subject>(store: S) {
    let dirs = ["lost", "next"].map(|name| {
        let dir = std::env::temp_dir().join(format!("rsauthnz-keys-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("a custody directory");
        DropGuard::new(dir, |dir| std::fs::remove_dir_all(dir).expect("remove test custody"))
    });
    let custody = |dir: &Path| Arc::new(FileCustody::open(dir, Isolation::User).expect("a custody"));
    let [lost, next] = [custody(&dirs[0]), custody(&dirs[1])];
    let clock = Clock::new();
    let advance = |seconds: u64| {
        clock.advance(seconds);
        store.set_clock(clock.now());
    };
    let builder = |seed: u8, custody: &Arc<FileCustody>| {
        let builder = Auth::builder("https://app.example", "Example").issuer(Arc::clone(custody));
        builder.random(ChaCha20Rng::from_seed([seed; 32]))
    };
    let server = async |seed: u8, custody: &Arc<FileCustody>| {
        let build = builder(seed, custody).build(store.clone(), &**custody, clock.reading());
        build.await
    };
    advance(0);
    let auth = server(1, &lost).await.expect("the site");
    // The first sign-in challenge comes after the replay floor of the start.
    advance(10);
    sign_up_each(&auth).await;
    drop(auth);
    let snapshot = store.snapshot();

    assert_matches!(server(2, &next).await.map(drop), Err(Error::Secret));
    let replaced = builder(3, &next).replace_lost_keys(store.clone(), &*next, clock.reading());
    let auth = replaced.await.expect("the site with new keys");
    advance(60);
    keeps_each(&auth).await;
    drop(auth);

    store.restore(&snapshot);
    let activation = builder(4, &next).restore(&mut store.clone(), clock.now()).await;
    activation.expect("the journal repeats the replacement");
    assert_matches!(server(5, &lost).await.map(drop), Err(Error::Secret));
    let auth = server(6, &next).await.expect("the site with the new keys");
    advance(60);
    keeps_each(&auth).await;
}

/// The name and the passkey of the person `number`.
fn person(number: usize) -> (Name, Passkey) {
    let name = Name::new(&format!("person-{number}")).expect("a name");
    let seed = u8::try_from(number + 1).expect("a small number");
    (name, Passkey::new(Algorithm::Ed25519, -8, seed))
}

/// Signs up each person.
pub(crate) async fn sign_up_each<S: Store + Journal + Clone>(auth: &Auth<S>) {
    for (name, passkey) in (0..PERSONS).map(person) {
        sign_up(auth, &name, &passkey).await;
    }
}

/// Checks that no sign-up takes the name of a person, and that the person signs in.
pub(crate) async fn keeps_each<S: Store + Journal + Clone>(auth: &Auth<S>) {
    for (name, passkey) in (0..PERSONS).map(person) {
        let taken = auth.sign_up_options(&name).await;
        assert_matches!(taken, Err(Error::Passkey(passkey::Error::Taken)));
        let account = auth.relying_party().find(&mut auth.store(), &name).await;
        let handle = account.expect("a read").expect("the account").handle().to_bytes();
        sign_in(auth, &passkey, handle).await.expect("a sign-in");
    }
}
