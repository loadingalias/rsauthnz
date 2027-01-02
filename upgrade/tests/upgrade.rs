//! An operator upgrades the servers of a site with no stop. The release before this one is its published package, so each
//! test runs what the servers of that operator read and write.
#![cfg(any(target_os = "macos", target_os = "linux"))]

// `cfg(test)` marks the shared test module as test code for Clippy.
#[cfg(test)]
#[path = "../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "a person uses a part of the test authenticator of the core")]
mod authenticator;
#[path = "../../rspostgres/tests/cluster/mod.rs"]
#[expect(dead_code, reason = "the servers make their own connections")]
mod cluster;

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use authenticator::{Get, Passkey, Registration, challenge};
use cluster::{CA, Cluster, ECDSA, PASSWORD};
use http::{Request, StatusCode};
use rsauthnz::auth::{Auth, Builder};
use rsauthnz::cbor::Value;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody as _, FileCustody, Isolation, KeyId};
use rsauthnz::id::{Agent, Id};
use rsauthnz::limits::Limits;
use rsauthnz::random::system;
use rsauthnz::store::driver::{Driver, Status, execute};
use rsauthnz::store::{Entry, Journal, Kind, Profile, Record, Sequence, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::Key;
use rsauthnz_conformance::memory::Memory;
use rsauthnz_conformance::suite::Subject as _;
use rsauthnz_http::client::{Cli, Client};
use rsauthnz_site::host::Host;
use rscodec::base64::Profile::Url;
use upgrade::{Answer, Failure, ORIGIN, Server};

const RP_ID: &str = "app.example";
const START: u64 = 1_800_000_000;

/// The seconds from the start of a new store to the first request of an agent. The replay floor refuses an earlier one.
const FLOOR: u64 = 70;

/// The first item of each record in a form of the release before this one: the mark, and the bindings of a CLI and of an
/// administrator.
const EARLIER: [&str; 3] = [
    "rsauthnz.store.mark.8",
    "rsauthnz.local.cli.4",
    "rsauthnz.local.administrator.5",
];

/// A site: its servers behind a balancer, which gives each request to the next one, its keys, and its clock.
struct Site {
    servers: Mutex<Vec<Server>>,
    next: AtomicUsize,
    keys: PathBuf,
    seconds: Arc<AtomicU64>,
}

impl Site {
    fn new(name: &str) -> Arc<Self> {
        let keys = std::env::temp_dir().join(format!("rsauthnz-upgrade-{name}-{}", std::process::id()));
        fs::create_dir(&keys).expect("a directory");
        Arc::new(Self {
            servers: Mutex::default(),
            next: AtomicUsize::new(0),
            keys,
            seconds: Arc::new(AtomicU64::new(START)),
        })
    }

    /// Gives the next requests to `servers`.
    fn run(&self, servers: impl Into<Vec<Server>>) {
        *self.servers.lock().unwrap_or_else(PoisonError::into_inner) = servers.into();
    }

    fn send(&self, request: Request<Vec<u8>>) -> Answer {
        let servers = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        servers[self.next.fetch_add(1, Ordering::SeqCst) % servers.len()](request)
    }

    fn advance(&self, seconds: u64) {
        self.seconds.fetch_add(seconds, Ordering::SeqCst);
    }

    fn now(&self) -> Reading {
        let now = Duration::from_secs(self.seconds.load(Ordering::SeqCst));
        Reading::new(now, Some(Duration::from_secs(1)), ReadingSource::Caller)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.keys);
    }
}

/// A person with a passkey, the session cookie of their browser, a key with a CLI and an agent, and the number of the
/// open hold of the agent.
struct Person {
    site: Arc<Site>,
    name: &'static str,
    passkey: Passkey,
    handle: [u8; 32],
    cookie: String,
    client: Client,
    cli: Option<Cli>,
    agent: Option<Id<Agent>>,
    hold: usize,
}

impl Person {
    /// `name` joins the site: the sign-up, the sign-in, the approval of a CLI, and an agent with a grant and a hold.
    async fn join(site: &Arc<Site>, name: &'static str, seed: u8) -> Self {
        let dir = site.keys.join(name);
        fs::create_dir(&dir).expect("a directory");
        let custody = Arc::new(FileCustody::open(&dir, Isolation::User).expect("a custody"));
        let id = KeyId::random(&mut system());
        let key = custody.enroll(id, Algorithm::MlDsa65EcdsaP256, &mut system()).await;
        let (to, at) = (Arc::clone(site), Arc::clone(site));
        let send = move |request| {
            let answer = to.send(request);
            async move { Some(answer.await) }
        };
        let client = Client::new(ORIGIN, custody, key.expect("a key"), move || at.now(), system, send);
        site.next.store(seed.into(), Ordering::SeqCst);
        let mut person = Self {
            site: Arc::clone(site),
            name,
            passkey: Passkey::new(Algorithm::Ed25519, -8, seed),
            handle: [0; 32],
            cookie: String::new(),
            client,
            cli: None,
            agent: None,
            hold: seed.into(),
        };
        let options = person.post("/sign-up/options", format!(r#"{{"name":"{name}"}}"#)).await;
        let registration = Registration::new(&person.passkey, RP_ID, ORIGIN, challenge(options.as_bytes())).json();
        person.post("/sign-up/finish", registration).await;
        let (_, user) = options.split_once(r#""user":"#).expect("the user of the options");
        let handle = Url.decode(member(user, "id").as_bytes(), &mut person.handle);
        assert_eq!(handle.expect("a user handle").len(), 32);
        person.sign_in().await;

        let request = person.client.enroll_cli("laptop", None).await.expect("a request");
        let code = &request.user_code;
        let shown = person.post("/cli/request", format!(r#"{{"code":"{code}"}}"#)).await;
        let approval = format!(r#"{{"code":"{code}","accountId":"{}"}}"#, member(&shown, "accountId"));
        person.post("/cli/approve", approval).await;
        person.cli = person.client.finish_cli(&request, None).await.expect("the approval");
        let offer = format!(
            r#"{{"deadline":{},"permissions":[{{"resource":"test:doc-1","action":"test:doc.read"}}]}}"#,
            START + 86_400
        );
        let offered = person.post("/agents/offer", offer).await;
        let agent = person.client.pair(member(&offered, "code"), "build-agent").await;
        person.agent = Some(agent.expect("an agent"));
        person.signed("/publish").await;
        person
    }

    /// Uses each credential of the person with no new approval: the session, the passkey, which gives the next session,
    /// the CLI, and the agent with its grant. The application captures the open hold, and the agent takes the next one.
    /// The person reads the activity, which has the changes of each server. The next time, another server answers each
    /// request.
    async fn act(&mut self) {
        self.site.next.store(self.hold, Ordering::SeqCst);
        let session = self.request("GET", "/session", "").await;
        assert_eq!(member(&session, "name"), self.name);
        self.sign_in().await;
        self.request("GET", "/activity", "").await;
        assert!(self.call().await);
        self.signed("/doc-1").await;
        self.post("/published", self.operation()).await;
        self.hold += 1;
        self.signed("/publish").await;
    }

    /// Signs in with the passkey.
    async fn sign_in(&mut self) {
        let options = self.post("/sign-in/options", "{}").await;
        let challenge = challenge(options.as_bytes());
        let assertion = Get::new(&self.passkey, RP_ID, ORIGIN, challenge, self.handle).json();
        self.post("/sign-in/finish", assertion).await;
    }

    /// Calls the application with the CLI, and gives whether the server served it.
    async fn call(&self) -> bool {
        let mut operation = [0; 32];
        system().fill_bytes(&mut operation);
        let cli = self.cli.as_ref().expect("a CLI");
        self.client.call(cli, "/status", &operation, Value::Null).await.is_ok()
    }

    /// The name of the open hold.
    fn operation(&self) -> String {
        format!("{}-{}", self.name, self.hold)
    }

    /// The agent signs a request for `path` that names the open hold.
    async fn signed(&self, path: &str) {
        let request = Request::post(format!("{ORIGIN}{path}")).body(self.operation().into());
        let mut request = request.expect("a request");
        let agent = self.agent.as_ref().expect("an agent");
        self.client.sign(agent, &mut request).await.expect("a signature");
        served(path, self.site.send(request)).await;
    }

    async fn post(&mut self, path: &str, body: impl Into<Vec<u8>>) -> String {
        self.request("POST", path, body).await
    }

    /// The body of the answer to a request of a page of the site. The browser keeps the cookie.
    async fn request(&mut self, method: &str, path: &str, body: impl Into<Vec<u8>>) -> String {
        let request = self.page(method, path, body);
        let answer = self.site.send(request);
        let (text, cookie) = served(path, answer).await;
        if let Some(cookie) = cookie {
            self.cookie = cookie;
        }
        text
    }

    fn page(&self, method: &str, path: &str, body: impl Into<Vec<u8>>) -> Request<Vec<u8>> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .header("cookie", &self.cookie);
        request.body(body.into()).expect("a request")
    }
}

/// The body and the new cookie of `answer`, which serves the request for `path`.
async fn served(path: &str, answer: Answer) -> (String, Option<String>) {
    let answer = answer.await;
    let cookie = answer.headers().get("set-cookie").map(|cookie| {
        let cookie = cookie.to_str().expect("a cookie");
        cookie.split(';').next().unwrap_or_default().to_owned()
    });
    let status = answer.status();
    let text = String::from_utf8(answer.into_body()).expect("text");
    assert_eq!(status, StatusCode::OK, "{path} gives {text}");
    (text, cookie)
}

/// The string member `name` of the JSON text `json`, which holds no escape in it.
fn member<'a>(json: &'a str, name: &str) -> &'a str {
    let (_, rest) = json.split_once(&format!(r#""{name}":""#)).expect("the member");
    rest.split_once('"').expect("the end of the member").0
}

/// Each record of `store`, and each entry of its journal.
async fn contents<S: Store + Journal + Clone>(store: &S) -> (Vec<(Key, Record)>, Vec<Entry>) {
    const PAGE: NonZeroUsize = NonZeroUsize::new(1_024).expect("the page is not empty");
    let mut store = store.clone();
    let mut records = Vec::new();
    for kind in Kind::ALL {
        let page = store.range(&kind.key(&[]).expect("a prefix"), None, PAGE).await;
        records.extend(page.expect("the records of the kind"));
    }
    let entries = Journal::read(&mut store, Sequence(0), PAGE).await;
    (records, entries.expect("the journal"))
}

/// The number of the records of `store` in one of `forms`.
async fn count<S: Store + Journal + Clone>(store: &S, forms: &[&str]) -> usize {
    let (records, _) = contents(store).await;
    let has = |data: &[u8], form: &str| data.windows(form.len()).any(|part| part == form.as_bytes());
    let named = |(_, record): &&(Key, Record)| forms.iter().any(|form| has(&record.data, form));
    records.iter().filter(named).count()
}

fn builder() -> Builder {
    Auth::builder(ORIGIN, "Example")
}

/// A new driver for `store`.
fn driver(store: &impl Store) -> Driver {
    let profile = Profile::new(store.declaration()).expect("a profile");
    Driver::new(profile, Limits::default(), &mut system()).expect("a driver")
}

/// Runs `test` on a thread with more stack than a test thread has. In a debug build, a function keeps each future that it
/// awaits in its own frame.
fn run(test: impl AsyncFnOnce() + Send) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let test = || runtime.expect("a runtime").block_on(test());
    thread::scope(|scope| {
        let thread = thread::Builder::new().stack_size(16 << 20).spawn_scoped(scope, test);
        thread.expect("a thread").join().expect("the test ran to its end");
    });
}

/// Contract: the servers of two releases serve one store, and each one reads what the other one wrote. A server of the
/// release before this one starts again, also after this release opened the store again. The upgrade fails no request of
/// a running server, and each person continues with no new approval. Then a server of the release before this one
/// refuses, writes nothing, and does not start.
#[test]
fn two_releases_serve_one_store_and_its_upgrade_stops_no_request() {
    let cluster = Cluster::start(19, ECDSA);
    let site = Site::new("postgres");
    let (address, keys, seconds) = (cluster.address(), &site.keys, &site.seconds);
    let earlier = async || {
        let store = earlier::connect(address, PASSWORD, CA, seconds).await?;
        earlier::serve(store, keys, seconds, |routes, request| {
            Box::pin(earlier::answer(routes, request))
        })
        .await
    };
    run(async || {
        let first = earlier().await.expect("a server of the release before");
        site.run([Arc::clone(&first)]);
        site.advance(FLOOR);
        let mut alice = Person::join(&site, "alice", 0).await;
        let store = upgrade::connect(address, PASSWORD, CA, seconds).await.expect("a store");
        let current = async || {
            let server = upgrade::serve(store.clone(), keys, seconds, |routes, request| {
                Box::pin(upgrade::answer(routes, request))
            });
            server.await.expect("a server of this release")
        };
        site.run([first, current().await]);
        let mut bob = Person::join(&site, "bob", 1).await;
        let mut carol = Person::join(&site, "carol", 2).await;
        for _ in 0..2 {
            for person in [&mut alice, &mut bob, &mut carol] {
                person.act().await;
            }
        }

        // The operator stops a move of the site, and opens the store again with this release.
        let mut operator = driver(&store);
        operator.cut_over(site.now());
        operator.run(&mut store.clone()).await.expect("the cut-over");
        let reopened = builder().reopen(&mut store.clone(), site.now()).await;
        reopened.expect("the store opens again");
        let old = earlier().await.expect("the release before starts again");
        let server = current().await;
        site.run([Arc::clone(&old), Arc::clone(&server)]);
        for _ in 0..2 {
            for person in [&mut alice, &mut bob, &mut carol] {
                person.act().await;
            }
        }
        assert_eq!(count(&store, &EARLIER).await, 4, "the mark and three CLIs");

        site.run([Arc::clone(&server)]);
        let builder = builder();
        let upgrade = async {
            builder
                .upgrade(&mut store.clone(), site.now())
                .await
                .expect("the upgrade")
        };
        tokio::join!(upgrade, alice.act(), bob.act(), carol.act());
        assert_eq!(count(&store, &EARLIER).await, 0);

        let before = contents(&store).await;
        let sign_out = old(alice.page("POST", "/sign-out", "{}")).await;
        assert_ne!(sign_out.status(), StatusCode::OK);
        site.run([old]);
        assert!(!alice.call().await);
        let refused = earlier().await.err().expect("the release before does not start");
        assert_eq!(refused.to_string(), "a storage record has an invalid form or version");
        assert_eq!(contents(&store).await, before);
        site.run([server, current().await]);
        for person in [&mut alice, &mut bob, &mut carol] {
            person.act().await;
        }
        let clis = alice.request("GET", "/clis", "").await;
        let serial = member(&clis, "serial");
        alice
            .post("/clis/disconnect", format!(r#"{{"serial":"{serial}"}}"#))
            .await;
    });
}

/// Contract: an import takes a stream of the release before this one. The upgrade of its store stops at any effect: a
/// running server serves each request in that state, and the next start completes the upgrade that began. A restore of a
/// snapshot from before the upgrade keeps the CLI that a person connected after it, and its next start completes the
/// upgrade again.
#[test]
fn a_stopped_upgrade_refuses_no_request_and_the_next_start_completes_it() {
    let site = Site::new("memory");
    let (seconds, next) = (&site.seconds, site.keys.join("next"));
    run(async || {
        let source = earlier::memory(seconds);
        let server = earlier::serve(source.clone(), &site.keys, seconds, |routes, request| {
            Box::pin(earlier::answer(routes, request))
        });
        site.run([server.await.expect("a server of the release before")]);
        site.advance(FLOOR);
        let mut alice = Person::join(&site, "alice", 0).await;
        fs::create_dir(&next).expect("a directory");
        let custody = Arc::new(FileCustody::open(&next, Isolation::User).expect("a custody"));
        let with = KeyId::from_bytes([1; 16]);
        let recipient = custody.recipient(with, &mut system()).await.expect("a recipient");
        let export = earlier::export(source, &site.keys, seconds, recipient.as_bytes()).await;
        let (stream, pin) = export.expect("an export");

        let import = async || {
            site.advance(FLOOR);
            let store = upgrade::memory(seconds);
            let builder = builder().issuer(Arc::clone(&custody));
            let mut import = builder.import(store.clone(), &*custody, with, pin);
            import.read(&stream).await.expect("the stream of the release before");
            let at = Arc::clone(&site);
            import.finish(move || at.now()).await.expect("the import");
            assert_eq!(count(&store, &EARLIER).await, 2, "the mark and one CLI");
            store
        };
        // Each activation of a memory store sets a new replay floor.
        let start = async |store: &Memory| {
            let server = upgrade::serve(store.clone(), &next, seconds, |routes, request| {
                Box::pin(upgrade::answer(routes, request))
            });
            let server = server.await.expect("a server of this release");
            site.advance(FLOOR);
            server
        };
        for effects in 0.. {
            let mut store = import().await;
            let running = start(&store).await;
            let mut operator = driver(&store);
            operator.upgrade(site.now());
            let mut done = 0;
            while done < effects
                && let Some(effect) = operator.effect()
            {
                let output = execute(&mut store, effect).await.expect("a primitive");
                operator.give(output).expect("the upgrade continues");
                done += 1;
            }
            site.run([Arc::clone(&running)]);
            site.advance(FLOOR);
            alice.hold = 0;
            alice.sign_in().await;
            alice.act().await;
            let began = count(&store, &EARLIER[..1]).await == 0;
            site.run([running, start(&store).await]);
            alice.act().await;
            let left = count(&store, &EARLIER).await;
            assert_eq!(left, if began { 0 } else { 2 }, "after {effects} effects");
            if done < effects {
                break;
            }
        }

        let mut store = import().await;
        let snapshot = store.snapshot();
        builder().upgrade(&mut store, site.now()).await.expect("the upgrade");
        site.run([start(&store).await]);
        let mut bob = Person::join(&site, "bob", 1).await;
        store.restore(&snapshot);
        builder().restore(&mut store, site.now()).await.expect("the restore");
        site.run([start(&store).await]);
        assert_eq!(count(&store, &EARLIER).await, 0);
        alice.hold = 0;
        for person in [&mut alice, &mut bob] {
            person.sign_in().await;
            assert!(person.call().await);
        }
        alice.act().await;
    });
}

/// Contract: a headless host keeps each administrator across its releases. The two releases use its files in turn, and
/// each one admits the administrator that the other one bound. After the upgrade, the release before this one refuses.
#[test]
fn a_headless_host_keeps_its_administrators_across_the_upgrade() {
    let site = Site::new("files");
    let (dir, seconds) = (&site.keys, &site.seconds);
    fs::create_dir(dir.join("keys")).expect("a directory");
    run(async || {
        let alice = earlier::host(dir, seconds, "alice", None).await.expect("a first run");
        let bob = upgrade::host(dir, seconds, "bob", None)
            .await
            .expect("a run of this release");
        let mut people = [("alice", alice), ("bob", bob)];
        for (name, credential) in &people {
            for _ in 0..2 {
                let run = earlier::host(dir, seconds, name, Some(credential.clone())).await;
                run.expect("a run of the release before");
                let run = upgrade::host(dir, seconds, name, Some(credential.clone())).await;
                run.expect("a run of this release");
            }
        }
        let mut store = upgrade::files(dir, seconds);
        let mut operator = driver(&store);
        operator.upgrade(site.now());
        operator.run(&mut store).await.expect("the upgrade");
        assert_eq!(operator.status(), Status::Serving);
        assert_eq!(count(&store, &EARLIER).await, 0);
        // The files have one writer.
        drop(store);
        for (name, credential) in &mut people {
            let run = earlier::host(dir, seconds, name, Some(credential.clone())).await;
            run.expect_err("the release before refuses");
            let run = upgrade::host(dir, seconds, name, Some(core::mem::take(credential))).await;
            run.expect("a run of this release");
        }
    });
}

/// Contract: the operator of the program upgrades its store in a directory with one command, and the site serves. Until
/// then, the release before this one can start again on the same files. After it, that release refuses. The site had a
/// policy in its code before, and now has the rules of its file.
#[test]
fn one_command_of_the_program_upgrades_its_store() {
    let site = Site::new("program");
    let (dir, seconds) = (&site.keys, &site.seconds);
    // The program reads the clock of the computer.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("a time").as_secs();
    seconds.store(now, Ordering::SeqCst);
    let earlier = || {
        earlier::serve(earlier::files(dir, seconds), dir, seconds, |routes, request| {
            Box::pin(earlier::answer(routes, request))
        })
    };
    let path = dir.display();
    let host = format!(
        r#"{{ "listen": "127.0.0.1:0", "keys": "{path}", "store": "{path}/store", "journal": "{path}/journal",
              "audit": "2d", "clockBound": "1s" }}"#
    );
    let host = Arc::new(Host::read(&host).expect("a host file"));
    let program = async |operator: fn(&Host) -> Result<(), Failure>| {
        let site = format!(r#"{{ "origin": "{ORIGIN}", "name": "Example" }}"#);
        let site = rsauthnz_site::Site::read(&site).expect("a site file");
        let command = Arc::clone(&host);
        // The program stops after the command of its operator.
        let stop = async move {
            let done = tokio::task::spawn_blocking(move || operator(&command).map_err(|error| error.to_string()));
            done.await.expect("the command ran to its end").expect("the command");
        };
        host.serve(site, |_| {}, |_| {}, stop)
            .await
            .expect("the program serves");
    };
    run(async || {
        drop(earlier().await.expect("a server of the release before"));
        program(|_| Ok(())).await;
        drop(earlier().await.expect("the release before starts again"));
        program(Host::upgrade).await;
        let refused = earlier().await.err().expect("the release before does not start");
        assert_eq!(refused.to_string(), "a storage record has an invalid form or version");
        program(|_| Ok(())).await;
    });
}
