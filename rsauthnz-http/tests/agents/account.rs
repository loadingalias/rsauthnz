//! The erasure of an account by its owner (A735).

use rsauthnz::local;

use super::*;

/// Contract: an erasure needs a fresh user verification and the name of the account. It signs the browser out, ends the
/// agents and the CLIs of the account, and leaves no record with the name or the key of one of them. Another account
/// stays. A restore from a snapshot before the erasure applies it again.
#[test]
fn an_erasure_ends_the_agents_and_the_clis_of_the_account_also_after_a_restore() {
    let site = Site::new("erase");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let (mut bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    let (key, laptop) = (AgentKey::new(9), AgentKey::new(10));
    let read = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;
    let (agent, _) = site.granted(&mut alice, &key, read);
    let (cli, credential) = site.cli(&alice, &laptop);
    assert_eq!(site.call(&cli, &laptop, &credential), Ok(()));
    let person: [(&str, &[u8]); 5] = [
        ("name", b"alice"),
        ("name of an agent", b"build-agent"),
        ("key of an agent", &key.public),
        ("name of a CLI", b"laptop"),
        ("key of a CLI", &laptop.public),
    ];
    let store = site.routes.auth().store();
    assert_eq!(ready(person::held(&store, &person)), person.map(|(what, _)| what));
    let snapshot = store.snapshot();

    let erase = |browser: &mut Browser, name: &str| {
        let body = format!(r#"{{"name":"{name}"}}"#);
        let (status, answer) = site.send(browser, "POST", "/account/erase", body.as_bytes());
        (status.as_u16(), answer)
    };
    site.advance(301);
    assert_eq!(erase(&mut alice, "alice"), (403, r#"{"recovery":"verify"}"#.into()));
    site.sign_in(&mut alice, &passkey, handle);
    assert_eq!(erase(&mut alice, "bob"), (403, r#"{"recovery":"refuse"}"#.into()));
    let erased = format!(r#"{{"rpId":"app.example","userId":"{}"}}"#, base64url(&handle));
    assert_eq!(erase(&mut alice, "alice"), (200, erased));
    assert_eq!(alice.0, None, "the browser signs out");

    let ended = |site: &Site| {
        assert_eq!(ready(person::held(&store, &person)), [""; 0]);
        let call = site.call(&cli, &laptop, &credential);
        assert_eq!(call, Err(auth::Error::Local(local::Error::NotEnrolled)));
        let refused = (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#.into());
        assert_eq!(site.credential(&key, &agent, 6), refused);
    };
    ended(&site);
    let restored = site.restored(&snapshot, |build| build);
    restored.advance(60);
    ended(&restored);
    let (status, account) = restored.send(&mut bob, "GET", "/session", b"");
    assert_eq!(status, StatusCode::OK, "{account}");
}
