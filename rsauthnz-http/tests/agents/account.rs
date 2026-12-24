//! The export and the erasure of an account by its owner (A735).

use rscrypto::Sha256;

use rsauthnz::local;

use super::*;

const READ: &str = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;

/// Contract: an export needs a fresh user verification. It has the documented form with each item of the account: the
/// names, the passkeys, the connected CLIs, the sessions, and the agents with their grants. It holds no other member,
/// so no secret of the account, such as its recovery code.
#[test]
fn an_export_has_each_item_of_the_account_and_no_secret() {
    let site = Site::new("export");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let (key, laptop) = (AgentKey::new(9), AgentKey::new(10));
    let (agent, _) = site.granted(&mut alice, &key, READ);
    let (cli, _) = site.cli(&alice, &laptop);
    site.post(&mut alice, "/recovery-code", b"{}");
    let access = access(&site, &alice);
    // The last use of a passkey is a day. The start of a session is the earliest time of a clock with a bound of 1 s.
    let (start, day, opened) = (START + 10, START / 86_400 * 86_400, START + 9);

    let export = site.post(&mut alice, "/account/export", b"{}");
    let expected = [
        format!(
            r#"{{"form":"rsauthnz.account.export.1","accountId":"{}","#,
            access.session().account()
        ),
        format!(r#""rpId":"app.example","userId":"{}","#, base64url(&handle)),
        r#""name":"alice","displayName":"alice","#.into(),
        format!(r#""passkeys":[{{"id":"{}","name":"","#, base64url(&passkey.id)),
        r#""provider":null,"client":"A browser","#.into(),
        format!(r#""created":{start},"used":{day},"synced":true}}],"links":[],"#),
        format!(r#""clis":[{{"serial":"{}","#, base64url(&cli.serial.0.to_bytes())),
        format!(
            r#""name":"laptop","fingerprint":"{}","#,
            base64url(&Sha256::digest(&laptop.public))
        ),
        format!(r#""expires":{}}}],"#, start + 365 * 86_400),
        format!(
            r#""sessions":[{{"key":"{}","current":true,"client":"A browser","#,
            base64url(access.session().key().as_bytes())
        ),
        format!(r#""started":{opened},"used":{opened}}}],"#),
        format!(r#""agents":[{{"agent":"{agent}","name":"build-agent","route":"loopback","created":{start},"#),
        r#""grant":{"permissions":[{"resource":"test:doc-1","action":"test:doc.read","approval":false,"budget":null}],"#
            .into(),
        format!(r#""deadline":{},"issued":{start},"lastUse":null,"spent":[]}}}}],"next":null}}"#, START + 3_600),
    ];
    assert_eq!(export, expected.concat());

    site.advance(301);
    let (status, stale) = site.send(&mut alice, "POST", "/account/export", b"{}");
    let verify = r#"{"recovery":"verify"}"#;
    assert_eq!((status, stale.as_str()), (StatusCode::FORBIDDEN, verify));
}

/// Contract: the pages of an export give each session and each agent of the account one time. A cursor of another
/// account gives none of the records of that account.
#[test]
fn the_pages_of_an_export_give_each_session_and_agent_of_the_account_once() {
    let site = Site::new("export-pages");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    for _ in 0..70 {
        site.sign_in(&mut Browser::default(), &passkey, handle);
    }
    let agents: Vec<String> = (10..50)
        .map(|seed| site.granted(&mut alice, &AgentKey::new(seed), READ).0)
        .collect();

    let mut pages = vec![site.post(&mut alice, "/account/export", b"{}")];
    while let Some(page) = pages.last().filter(|page| page.contains(r#""next":""#)) {
        assert!(pages.len() < 8, "the pages end");
        let next = format!(r#"{{"after":"{}"}}"#, member(page, "next"));
        pages.push(site.post(&mut alice, "/account/export", next.as_bytes()));
    }
    assert!(
        pages.len() > 2,
        "the sessions and the agents take more than one page each"
    );
    let all = pages.concat();
    assert_eq!(all.matches(r#""started":"#).count(), 71);
    assert!(agents.iter().all(|agent| all.matches(agent.as_str()).count() == 1));
    assert_eq!(all.matches(r#""synced":"#).count(), 1);

    let (mut bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    for page in &pages[..pages.len() - 1] {
        let next = format!(r#"{{"after":"{}"}}"#, member(page, "next"));
        let other = site.post(&mut bob, "/account/export", next.as_bytes());
        assert!(other.contains(r#""name":"bob""#) && other.ends_with(r#""agents":[],"next":null}"#));
        assert!(!other.contains(r#""current":false"#), "{other}");
    }
}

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
    let (agent, _) = site.granted(&mut alice, &key, READ);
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
