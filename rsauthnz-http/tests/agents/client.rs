//! The contracts of the client of a native program: an agent and a CLI enroll their key, prove it at each request, and
//! go on after a lost answer. The listener brings one approval to the program.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::TcpStream;
use std::thread;

use http::Response;
use rsauthnz::agent::UserCode;
use rsauthnz::custody::Handle;
use rsauthnz::id::Agent;
use rsauthnz::transition::Cause;
use rsauthnz_http::client::{Cli, Client, Listener};

use super::*;

/// A client of `site` with a new key. The answer to each request for a path of `lost` does not reach it. The
/// application has the CLI route `/deploy`, which gives the account and the input of the call.
fn client(site: &Site, lost: &'static [&'static str]) -> Client {
    with_web_key(site, lost).0
}

/// The client of [`client`], and an Ed25519 key of its custody for other sites.
pub(super) fn with_web_key(site: &Site, lost: &'static [&'static str]) -> (Client, Handle) {
    let dir = site.dir.join("client");
    std::fs::create_dir(&dir).expect("a directory");
    let custody = Arc::new(FileCustody::open(&dir, Isolation::User).expect("a custody"));
    let mut random = ChaCha20Rng::from_seed([8; 32]);
    let [handle, web] = [Algorithm::MlDsa65EcdsaP256, Algorithm::Ed25519].map(|algorithm| {
        let id = KeyId::random(&mut random);
        ready(custody.enroll(id, algorithm, &mut random)).expect("a key")
    });
    let routes = site.routes.clone();
    let send = move |request: Request<Vec<u8>>| {
        let routes = routes.clone();
        async move {
            let path = request.uri().path().to_owned();
            let response = match &*path {
                "/deploy" => match routes.cli(&request).await {
                    Ok((admitted, input)) => Response::new(format!("{} {input:?}", admitted.subject()).into_bytes()),
                    Err(problem) => problem.response(routes.site()),
                },
                _ => routes.serve(request).await,
            };
            (!lost.contains(&&*path)).then_some(response)
        }
    };
    let clock = clock(&site.seconds);
    let client = Client::new(ORIGIN, custody, handle, clock, rsauthnz::random::system, send);
    (client, web)
}

/// The query that a browser brings to `listener` from `location`.
fn bring(listener: Listener, location: &str) -> String {
    let (host, target) = location
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('/'))
        .expect("a loopback address");
    let (host, target) = (host.to_owned(), target.to_owned());
    let browser = thread::spawn(move || {
        let mut stream = TcpStream::connect(&host).expect("the listener");
        write!(stream, "GET /{target} HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("the request");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("the answer");
        answer
    });
    let query = listener.receive(Duration::from_secs(30)).expect("the query");
    let answer = browser.join().expect("the browser");
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    query
}

/// Contract: an agent enrolls with the approval that the browser brings to its listener. With a grant, it signs
/// requests that the site accepts, also after the end of its first credential. It gets a short secret for a program that
/// cannot sign. After a new grant, [`Client::renew`] gets a credential of that grant. After its owner ends it, the same
/// program pairs again and signs as the new agent.
#[test]
fn an_agent_enrolls_with_a_browser_and_signs_with_a_current_credential() {
    let site = Site::new("client-agent");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let client = client(&site, &[]);
    let listener = Listener::bind().expect("a listener");
    let request = ready(client.enroll_agent("build-agent", Some(listener.address()))).expect("a request");
    let code = &request.user_code;
    assert_eq!(request.page, format!("{ORIGIN}/agent?code={code}"));
    let shown = site.post(
        &mut browser,
        "/agents/request",
        format!(r#"{{"code":"{code}"}}"#).as_bytes(),
    );
    assert_eq!(member(&shown, "fingerprint"), client.handle().fingerprint());
    let approve = format!(r#"{{"code":"{code}","accountId":"{}"}}"#, member(&shown, "accountId"));
    let approved = site.post(&mut browser, "/agents/approve", approve.as_bytes());
    let query = bring(listener, member(&approved, "redirect"));
    assert!(ready(client.finish_agent(&request, Some(&query))).expect("the end of the enrollment"));

    let agent = &request.agent;
    let refused = kind(ready(client.credential(agent)).map(|_| ()));
    assert_eq!(
        refused,
        Err(ProblemKind::Caused(Recovery::Refuse, Cause::GrantEnded)),
        "no grant"
    );
    let grant = format!(
        r#""deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]"#,
        START + 3_600
    );
    let draft = format!(r#"{{"agent":"{agent}",{grant}}}"#);
    let read = |agent: &Id<Agent>| {
        let mut request = Request::get(format!("{ORIGIN}/docs/doc-1"))
            .body(Vec::new())
            .expect("a request");
        ready(client.sign(agent, &mut request)).expect("a signed request");
        site.agent(&request)
    };
    site.post(&mut browser, "/grants", draft.as_bytes());
    // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
    site.advance(60);
    assert_eq!(read(agent), Ok(()));
    let (action, resource) = (id("test:doc.read"), id("test:doc-1"));
    let (secret, end) = ready(client.short_secret(agent, &[(&action, &resource)])).expect("a short secret");
    assert_eq!(end, site.now().estimate() + grant::SECRET_LIFETIME);
    let bearer = format!("Bearer {}", secret.as_str());
    site.standard(&bearer, "test:doc.read").unwrap();
    site.post(&mut browser, "/grants", draft.as_bytes());
    assert!(read(agent).is_err(), "the credential of the earlier grant");
    client.renew();
    assert_eq!(read(agent), Ok(()));

    let ended = format!(r#"{{"agent":"{agent}"}}"#);
    site.revoke(&mut browser, "/agents/revoke", ended.as_bytes());
    let offered = site.post(&mut browser, "/agents/offer", format!("{{{grant}}}").as_bytes());
    let agent = &ready(client.pair(member(&offered, "code"), "build-agent")).expect("the new agent");
    assert_eq!(read(agent), Ok(()), "the same key as a new agent");
    site.advance(grant::LIFETIME_DEFAULT.as_secs());
    assert_eq!(read(agent), Ok(()), "a new credential in place of the ended one");
}

/// Contract: an agent whose pairing loses its answer gets its identity from the lookup.
#[test]
fn an_agent_pairs_also_after_a_lost_answer() {
    let site = Site::new("client-pair");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let client = client(&site, &["/agents/pair"]);
    let offered = site.post(&mut browser, "/agents/offer", b"{}");
    let agent = ready(client.pair(member(&offered, "code"), "build-agent")).expect("the paired agent");
    let (_, list) = site.send(&mut browser, "GET", "/agents", b"");
    assert_eq!(member(&list, "agent"), agent.to_string());
}

/// Contract: a CLI whose finish loses its answer gets its credential. The bytes that it saves give the same CLI, and
/// the site admits its call.
#[test]
fn a_cli_connects_after_a_lost_answer_and_calls_the_application() {
    let site = Site::new("client-cli");
    let (browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let client = client(&site, &["/cli/finish"]);
    let request = ready(client.enroll_cli("laptop", None)).expect("a request");
    assert_eq!(ready(client.finish_cli(&request, None)).expect("a poll"), None);
    let (auth, access) = (site.routes.auth(), access(&site, &browser));
    let code = UserCode::parse(&request.user_code).expect("a user code");
    ready(auth.cli_request(&access, &code)).expect("the review");
    ready(auth.cli_approve(&access, &code)).expect("the approval");
    let connected = ready(client.finish_cli(&request, None))
        .expect("a poll")
        .expect("a CLI");
    assert_eq!(connected.account, "alice");
    let saved = Cli::from_bytes(&connected.to_bytes());
    assert_eq!(saved.as_ref(), Some(&connected));
    let input = Value::Text("staging");
    let answer = ready(client.call(&connected, "/deploy", &[7; 32], input.clone())).expect("the answer");
    assert_eq!(answer, format!("{} {input:?}", connected.id.account).into_bytes());
}

/// Contract: a connection that closes with no request does not count. The listener answers the first request and
/// closes, so no second request can bring another code.
#[test]
fn a_listener_takes_one_request_and_then_refuses_connections() {
    let listener = Listener::bind().expect("a listener");
    let address = format!("{}?code=abc", listener.address());
    let (host, _) = address
        .trim_prefix("http://")
        .split_once('/')
        .expect("a loopback address");
    drop(TcpStream::connect(host).expect("a connection with no request"));
    assert_eq!(bring(listener, &address), "code=abc");
    TcpStream::connect(host).expect_err("a closed listener");
}

/// Contract: with no request, the listener ends at its deadline.
#[test]
fn a_listener_ends_at_its_deadline() {
    let listener = Listener::bind().expect("a listener");
    let error = listener.receive(Duration::from_millis(100)).expect_err("no request");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
}
