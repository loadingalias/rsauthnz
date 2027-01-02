//! The account of a person: its lists, its export, its erasure, and the CLI request that its owner declines.

use rsauthnz::account::FRESH_MAX;
use rsauthnz::local;
use rsauthnz::oidc::Config;

use super::broker::{GITHUB, Provider, connect};
use super::thumbprint::thumbprint;
use super::*;

const READ: &str = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;

/// Contract: an export needs a fresh user verification. It has the documented form with each item of the account: the
/// names, the passkeys, the connected CLIs, the sessions, the agents with their grants, and the activity. It holds no
/// other member, so no secret of the account, such as its recovery code.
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

    let print = |key: &AgentKey| base64url(&thumbprint(&key.public));
    let export = site.post(&mut alice, "/account/export", b"{}");
    let revision = member(&export, "revision");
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
        format!(r#""name":"laptop","fingerprint":"{}","#, print(&laptop)),
        format!(r#""expires":{}}}],"#, start + 365 * 86_400),
        format!(
            r#""sessions":[{{"key":"{}","current":true,"client":"A browser","#,
            base64url(access.session().key().as_bytes())
        ),
        format!(r#""started":{opened},"used":{opened}}}],"#),
        format!(
            r#""agents":[{{"agent":"{agent}","workload":null,"name":"build-agent","fingerprint":"{}","#,
            print(&key)
        ),
        format!(r#""route":"loopback","created":{start},"grant":{{"revision":"{revision}","parent":null,"#),
        r#""permissions":[{"resource":"test:doc-1","action":"test:doc.read","approval":false,"budget":null}],"#.into(),
        r#""allowance":null,"#.into(),
        format!(
            r#""deadline":{},"issued":{start},"lastUse":null,"spent":[],"alone":{{"most":{{}},"#,
            START + 3_600
        ),
        r#""unlimited":[{"resource":"test:doc-1","action":"test:doc.read"}]}}}],"#.into(),
    ];
    let (items, activity) = export.split_once(r#""activity":["#).expect("the activity");
    assert_eq!(items, expected.concat());
    // The clock of this journey stands still, so its changes have no order.
    let activity = activity.strip_suffix(r#"}],"next":null}"#).expect("the last page");
    let changes = activity
        .split("},")
        .map(|item| item.split_once(r#"","#).expect("a key").1);
    let mut activity: Vec<_> = changes.collect();
    activity.sort_unstable();
    let (browser, none, of) = (r#""A browser""#, "null", format!(r#""{agent}","name":"build-agent""#));
    let nobody = r#"null,"name":null"#;
    let changes = [
        ("agent.enroll", none, of.as_str()),
        ("cli.bind", none, nobody),
        ("grant.issue", browser, &of),
        ("passkey.register", browser, nobody),
        ("passkey.sign-in", browser, nobody),
        ("recovery.issue", browser, nobody),
    ];
    let changes = changes.map(|(action, client, agent)| {
        format!(r#""action":"rsauthnz:{action}","time":{start},"client":{client},"agent":{agent},"decision":null"#)
    });
    assert_eq!(activity, changes);

    site.advance(301);
    let (status, stale) = site.send(&mut alice, "POST", "/account/export", b"{}");
    let verify = r#"{"recovery":"verify"}"#;
    assert_eq!((status, stale.as_str()), (StatusCode::FORBIDDEN, verify));
}

/// Each page of a list. `page` gives the page after a cursor, or the first one.
fn pages(mut page: impl FnMut(Option<&str>) -> String) -> Vec<String> {
    let mut pages = vec![page(None)];
    while let Some(last) = pages.last().filter(|page| page.contains(r#""next":""#)) {
        assert!(pages.len() < 8, "the pages end");
        let next = page(Some(member(last, "next")));
        pages.push(next);
    }
    pages
}

/// Contract: the pages of an export, of the sessions, of the agents, and of the activity give each session, each agent,
/// and each change of the account one time. A cursor of another account gives none of the records of that account. The
/// account can end a session of each page, and another account cannot.
#[test]
fn the_pages_of_each_list_give_each_item_of_the_account_once() {
    let site = Site::new("export-pages");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    for _ in 0..70 {
        site.sign_in(&mut Browser::default(), &passkey, handle);
    }
    let agents: Vec<String> = (10..50)
        .map(|seed| site.granted(&mut alice, &AgentKey::new(seed), READ).0)
        .collect();

    let export = |browser: &mut Browser, after: Option<&str>| {
        let body = after.map_or_else(|| "{}".into(), |after| format!(r#"{{"after":"{after}"}}"#));
        site.post(browser, "/account/export", body.as_bytes())
    };
    let get = |browser: &mut Browser, path: &str, after: Option<&str>| {
        let query = after.map_or(String::new(), |after| format!("?after={after}"));
        site.send(browser, "GET", &format!("{path}{query}"), b"").1
    };
    let count = |pages: &[String], text: &str| pages.iter().map(|page| page.matches(text).count()).sum::<usize>();
    let exported = pages(|after| export(&mut alice, after));
    assert_eq!(count(&exported, r#""synced":"#), 1);
    let sessions = pages(|after| get(&mut alice, "/sessions", after));
    let listed = pages(|after| get(&mut alice, "/agents", after));
    let activity = pages(|after| get(&mut alice, "/activity", after));
    assert!(
        exported.len() > 3 && sessions.len() > 1 && listed.len() > 1 && activity.len() > 1,
        "each list takes more than one page"
    );
    for pages in [&exported, &sessions] {
        assert_eq!(count(pages, r#""started":"#), 71);
    }
    for pages in [&exported, &activity] {
        assert_eq!(count(pages, r#""action":"rsauthnz:passkey.sign-in""#), 71);
    }
    for pages in [&exported, &listed] {
        assert!(
            agents
                .iter()
                .all(|agent| count(pages, &format!(r#""agent":"{agent}","workload""#)) == 1)
        );
    }

    let (mut bob, _) = site.signed_in("bob", &Passkey::new(Algorithm::Ed25519, -8, 2));
    let mut items = sessions.last().expect("a page").split(r#"{"key":""#);
    let other = items.find(|item| item.contains(r#""current":false"#));
    let (other, _) = other.and_then(|item| item.split_once('"')).expect("another session");
    let revoke = format!(r#"{{"key":"{other}"}}"#);
    let (status, _) = site.send(&mut bob, "POST", "/sessions/revoke", revoke.as_bytes());
    assert_eq!(status, StatusCode::FORBIDDEN);
    site.post(&mut alice, "/sessions/revoke", revoke.as_bytes());
    let left = pages(|after| get(&mut alice, "/sessions", after));
    assert_eq!(count(&left, r#""started":"#), 70);
    assert_eq!(count(&left, other), 0);
    for page in &exported[..exported.len() - 1] {
        let other = export(&mut bob, Some(member(page, "next")));
        assert!(other.contains(r#""name":"bob""#) && other.ends_with(r#""next":null}"#));
        assert!(!other.contains(r#""current":false"#) && !other.contains(r#""agent":""#));
    }
}

/// Contract: an erasure needs a fresh user verification and the name of the account. It signs the browser out, ends the
/// agents and the CLIs of the account, and leaves no activity, no name of one of them, and no fingerprint of a CLI. Another
/// account stays. A restore from a snapshot before the erasure applies it again, and the other account signs in.
#[test]
fn an_erasure_ends_the_agents_and_the_clis_of_the_account_also_after_a_restore() {
    let site = Site::new("erase");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let (mut alice, handle) = site.signed_in("alice", &passkey);
    let other = Passkey::new(Algorithm::Ed25519, -8, 2);
    let (mut bob, bob_handle) = site.signed_in("bob", &other);
    let (key, laptop) = (AgentKey::new(9), AgentKey::new(10));
    let (agent, _) = site.granted(&mut alice, &key, READ);
    let (cli, credential) = site.cli(&alice, &laptop);
    assert_eq!(site.call(&cli, &laptop, &credential), Ok(()));
    let fingerprint = thumbprint(&laptop.public);
    let person: [(&str, &[u8]); 4] = [
        ("name", b"alice"),
        ("name of an agent", b"build-agent"),
        ("name of a CLI", b"laptop"),
        ("fingerprint of a CLI", &fingerprint),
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
        let activity = rsauthnz::store::Kind::Activity.key(&[]).expect("a prefix");
        let left = ready(store.clone().range(&activity, None, NonZeroUsize::MAX)).expect("the activity");
        assert_eq!(left.len(), 2, "the sign-up and the sign-in of bob");
        let call = site.call(&cli, &laptop, &credential);
        assert_eq!(call, Err(auth::Error::Local(local::Error::NotEnrolled)));
        let refused = (StatusCode::FORBIDDEN, r#"{"recovery":"refuse"}"#.into());
        assert_eq!(site.credential(&key, &agent, 6), refused);
    };
    ended(&site);
    let restored = site.restored(&snapshot, |build| build);
    restored.advance(60);
    ended(&restored);
    restored.sign_in(&mut bob, &other, bob_handle);
    let (status, account) = restored.send(&mut bob, "GET", "/session", b"");
    assert_eq!(status, StatusCode::OK, "{account}");
}

/// Contract: a person who makes an account with a provider that states no user verification adds the first passkey in the
/// 5 minutes after a sign-in there. That sign-in permits no other change, and no second passkey. Then the passkey
/// permits each change.
#[test]
fn a_sign_in_at_a_provider_permits_the_first_passkey_and_the_passkey_permits_the_rest() {
    let provider = Provider::new(GITHUB);
    let host = Arc::clone(&provider);
    let site = Site::with("first-passkey", |build| {
        let keys = FileCustody::open(directory("first-passkey"), Isolation::User).expect("the custody of the site");
        let config = Config::github("client", "https://app.example/provider/callback/github", "secret");
        let build = build.identity_providers(&[config], keys, move |request| {
            let reply = host.lock().expect("the provider").send(request, START);
            Box::pin(async { reply })
        });
        build.expect("the provider")
    });
    let mut alice = Browser::default();
    assert_eq!(
        connect(&site, &provider, &mut alice, "/provider/sign-up"),
        StatusCode::OK
    );
    let (key, handle) = (AgentKey::new(9), site.handle("alice"));
    let send = |browser: &mut Browser, path: &str, body: &str| {
        let (status, answer) = site.send(browser, "POST", path, body.as_bytes());
        (status.as_u16(), answer)
    };

    let enroll = format!(
        r#"{{"name":"agent","key":"{}","loopback":"{LOOPBACK}"}}"#,
        base64url(&key.public)
    );
    let (_, asked) = site.machine("/agents/enroll", "application/json", enroll.as_bytes());
    let (agent, code) = (member(&asked, "agent"), member(&asked, "user_code"));
    let id = access(&site, &alice).session().account().to_string();
    let needs = (
        403,
        format!(
            r#"{{"type":"{}passkey-required","recovery":"verify"}}"#,
            rsauthnz_http::TYPES
        ),
    );
    for (path, body) in [
        ("/provider/link", format!(r#"{{"issuer":"{GITHUB}"}}"#)),
        ("/provider/unlink", format!(r#"{{"issuer":"{GITHUB}","subject":"42"}}"#)),
        ("/recovery-code", "{}".into()),
        ("/agents/approve", format!(r#"{{"code":"{code}","accountId":"{id}"}}"#)),
        (
            "/grants",
            format!(
                r#"{{"agent":"{agent}","deadline":{},"permissions":[{READ}]}}"#,
                START + 3_600
            ),
        ),
        ("/account/erase", r#"{"name":"alice"}"#.into()),
    ] {
        assert_eq!(send(&mut alice, path, &body), needs, "{path}");
    }

    let options = "/passkeys/add/options";
    let old = (403, r#"{"recovery":"verify"}"#.to_owned());
    site.advance(FRESH_MAX.as_secs());
    assert_eq!(send(&mut alice, options, "{}"), old);
    assert_eq!(
        connect(&site, &provider, &mut alice, "/provider/sign-in"),
        StatusCode::OK
    );
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let challenge = authenticator::challenge(site.post(&mut alice, options, b"{}").as_bytes());
    let json = Registration::new(&passkey, RP_ID, ORIGIN, challenge).json();
    site.post(&mut alice, "/passkeys/add/finish", &json);
    assert_eq!(send(&mut alice, options, "{}"), old, "a second passkey");

    site.sign_in(&mut alice, &passkey, handle);
    site.granted(&mut alice, &key, READ);
    assert_eq!(send(&mut alice, "/account/erase", r#"{"name":"alice"}"#).0, 200);
}

/// Contract: a person ends the request of a CLI that they did not start, with its code and no fresh user verification.
/// Then the CLI gets no account. A wrong code and a browser with no session end nothing.
#[test]
fn a_person_ends_a_cli_request_that_they_did_not_start() {
    let site = Site::new("decline");
    let (mut alice, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let auth = site.routes.auth();
    let (code, device) = ready(auth.cli_enroll(&AgentKey::new(9).public, "laptop", None)).expect("a CLI request");
    let device = DeviceCode::from_bytes((*device).try_into().expect("a device code of 32 bytes"));
    site.advance(FRESH_MAX.as_secs() + 1);

    let text = code.text();
    let (locator, check) = text.split_once('-').expect("two groups");
    let other = if check.starts_with('B') { "CCCC" } else { "BBBB" };
    let decline = |browser: &mut Browser, code: &str| {
        let body = format!(r#"{{"code":"{code}"}}"#);
        site.send(browser, "POST", "/cli/decline", body.as_bytes()).1
    };
    assert_eq!(decline(&mut Browser::default(), &text), r#"{"recovery":"verify"}"#);
    let wrong = format!("{locator}-{other}");
    assert_eq!(decline(&mut alice, &wrong), r#"{"recovery":"restart"}"#);
    assert_eq!(ready(auth.cli_poll(&code, &device, None)), Ok(None));
    assert_eq!(decline(&mut alice, &text), "{}");
    let ended = Err(auth::Error::Local(local::Error::Request));
    assert_eq!(ready(auth.cli_poll(&code, &device, None)), ended);
}
