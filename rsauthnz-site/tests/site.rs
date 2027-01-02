//! The program serves a complete site from its file: a person makes an account, and has it after a restart. An operator
//! invites a person. A wrong file names its field, and the log holds no secret.

// `cfg(test)` marks the shared test authenticator as test code for Clippy.
#[cfg(test)]
#[path = "../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the journeys use a part of the test authenticator of the core")]
mod authenticator;

#[path = "../../rspostgres/tests/cluster/mod.rs"]
#[expect(dead_code, reason = "the program makes its own connections")]
mod cluster;
#[path = "site/hosts.rs"]
mod hosts;
#[path = "site/mcp.rs"]
mod mcp;

use core::future::pending;
use core::mem::DropGuard;
use core::net::Ipv4Addr;
use core::time::Duration;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::mpsc;
use std::{env, fs, process, thread};

use authenticator::{Get, Passkey, Registration};
use rsauthnz::crypto::Algorithm;
use rsauthnz_site::Site;
use rsauthnz_site::host::Host;
use rscodec::base64::Profile::Url;
use tokio::runtime::Builder;

const EXAMPLE: &str = include_str!("../www/site.jsonc");

const OK: &str = "HTTP/1.1 200";

/// A new empty directory for the test `name`, which the guard removes.
fn scratch(name: &str) -> DropGuard<PathBuf, impl FnOnce(PathBuf) + use<>> {
    let dir = env::temp_dir().join(format!("rsauthnz-site-program-{}-{name}", process::id()));
    fs::create_dir_all(&dir).expect("the test can make its directory");
    DropGuard::new(dir, |dir| {
        fs::remove_dir_all(dir).expect("the test can remove its directory")
    })
}

/// A run of the program.
struct Program {
    child: Child,
    log: Option<BufReader<ChildStderr>>,
    browser: Browser,
}

impl Drop for Program {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

impl Program {
    /// Serves the site of the file `site` in `directory` on `port`, or the example. It returns when the program serves.
    fn dev(directory: &Path, site: Option<&str>, port: u16) -> Self {
        let mut command = command(directory);
        command.arg("dev").args(site).args(["--port", &port.to_string()]);
        Self::start(command, Browser::new(port))
    }

    /// Runs `command`. It returns when the program serves the site of `browser`.
    fn start(mut command: Command, browser: Browser) -> Self {
        let mut child = command.stderr(Stdio::piped()).spawn().expect("the program runs");
        let log = child.stderr.take().map(BufReader::new);
        let mut program = Self { child, log, browser };
        let mut first = String::new();
        program
            .log
            .as_mut()
            .expect("its log")
            .read_line(&mut first)
            .expect("a line");
        assert_eq!(first, format!("Example runs at {}\n", program.browser.origin));
        program
    }

    /// Stops the program as a service manager does, and gives the rest of its log.
    fn stop(mut self) -> String {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").arg(pid).status().expect("a signal").success());
        assert!(self.child.wait().expect("its end").success());
        let mut rest = String::new();
        let log = self.log.take().map(|mut log| log.read_to_string(&mut rest));
        log.transpose().expect("a text");
        rest
    }
}

/// The browser of a person at the site `origin`, whose server has a port of this computer.
struct Browser {
    port: u16,
    origin: String,
}

impl Browser {
    /// The browser at the site of the server on `port`.
    fn new(port: u16) -> Self {
        let origin = format!("http://localhost:{port}");
        Self { port, origin }
    }

    /// Waits until the site gives a challenge. It gives none that it can have given before its restart, so the first one
    /// comes some seconds after its start.
    fn wait(&self) {
        while !self.send("POST", "/sign-in/options", "", b"{}").0.starts_with(OK) {
            thread::sleep(Duration::from_millis(200));
        }
    }

    /// The head and the body of the answer to a request from a page of the site.
    fn send(&self, method: &str, path: &str, cookie: &str, body: &[u8]) -> (String, Vec<u8>) {
        let fields = format!(
            "origin: {}\r\nsec-fetch-site: same-origin\r\ncontent-type: application/json\r\ncookie: {cookie}\r\n",
            self.origin
        );
        request(self.port, &format!("{method} {path}"), &fields, body)
    }

    /// The head and the body of an accepted request.
    fn post(&self, path: &str, body: &[u8]) -> (String, Vec<u8>) {
        let (head, answer) = self.send("POST", path, "", body);
        assert!(
            head.starts_with(OK),
            "{path}: {head}{}",
            String::from_utf8_lossy(&answer)
        );
        (head, answer)
    }

    /// Makes the account that `wanted` asks for at `path` with `passkey`, and gives its user handle.
    fn register(&self, path: &str, wanted: &str, passkey: &Passkey) -> [u8; 32] {
        let (_, options) = self.post(&format!("{path}/options"), wanted.as_bytes());
        let challenge = authenticator::challenge(&options);
        let registration = Registration::new(passkey, "localhost", &self.origin, challenge).json();
        self.post(&format!("{path}/finish"), &registration);
        let options = String::from_utf8(options).expect("a text");
        let (_, user) = options.split_once(r#""user":{"id":""#).expect("a user");
        let (id, _) = user.split_once('"').expect("its end");
        let mut handle = [0; 32];
        Url.decode(id.as_bytes(), &mut handle).expect("a user handle");
        handle
    }

    /// The session cookie of a sign-in with `passkey`.
    fn sign_in(&self, passkey: &Passkey, handle: [u8; 32]) -> String {
        let (_, options) = self.post("/sign-in/options", b"{}");
        let challenge = authenticator::challenge(&options);
        let assertion = Get::new(passkey, "localhost", &self.origin, challenge, handle).json();
        let (head, _) = self.send("POST", "/sign-in/finish", "", &assertion);
        let (_, cookie) = head.split_once("set-cookie: ").expect("a cookie");
        cookie.split_once(';').expect("its attributes").0.into()
    }
}

/// The head and the body of the answer on `port` to the request `line`, such as `GET /`, with the lines `fields`.
fn request(port: u16, line: &str, fields: &str, body: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("a connection");
    let length = body.len();
    let head = format!(
        "{line} HTTP/1.1\r\nhost: localhost:{port}\r\n{fields}content-length: {length}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(&[head.as_bytes(), body].concat()).expect("a request");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("an answer");
    let end = answer.array_windows().position(|end| end == b"\r\n\r\n");
    let body = answer.split_off(end.expect("a head") + 4);
    (String::from_utf8(answer).expect("a text head"), body)
}

/// The program in `directory`.
fn command(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rsauthnz-site"));
    command.current_dir(directory);
    command
}

/// A free port of this computer.
fn port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a free port");
    listener.local_addr().expect("its address").port()
}

/// Contract: `rsauthnz-site dev` needs no file, no database, and no other setup. A restart keeps each account.
#[test]
fn a_person_makes_an_account_with_one_command_and_has_it_after_a_restart() {
    let directory = scratch("restart");
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 1);
    let program = Program::dev(&directory, None, port());
    let (_, page) = program.browser.send("GET", "/", "", b"");
    assert!(String::from_utf8(page).expect("a text").contains("<rsauthnz-agents>"));
    let handle = program.browser.register("/sign-up", r#"{"name":"alice"}"#, &passkey);
    let port = program.browser.port;
    program.stop();

    let program = Program::dev(&directory, None, port);
    program.browser.wait();
    let cookie = program.browser.sign_in(&passkey, handle);
    let (head, account) = program.browser.send("GET", "/account", &cookie, b"");
    assert!(head.starts_with(OK), "{head}");
    assert!(
        String::from_utf8(account)
            .expect("a text")
            .contains(r#""name":"alice""#)
    );
    program.stop();
}

/// Contract: an operator gives the first person of a closed site a link that works one time. The log names each refused
/// request, and no secret of it. A log that nobody reads any more stops no request.
#[test]
fn an_operator_invites_the_first_person_and_the_log_holds_no_secret() {
    let directory = scratch("invite");
    let site = EXAMPLE.replacen(
        "\"name\": \"Example\"",
        "\"name\": \"Example\", \"signUp\": \"invitation\"",
        1,
    );
    fs::write(directory.join("site.jsonc"), site).expect("a site file");
    let mut program = Program::dev(&directory, Some("site.jsonc"), port());
    let (refused, _) = program
        .browser
        .send("POST", "/sign-up/options", "", br#"{"name":"alice"}"#);
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");

    let invited = command(&directory)
        .args(["invite", "alice"])
        .output()
        .expect("the program runs");
    let invited = String::from_utf8(invited.stdout).expect("a text");
    let (_, invitation) = invited
        .split_once(&format!("\n{}/join#", program.browser.origin))
        .expect("a link");
    let invitation = invitation.trim_end();
    let wanted = format!(r#"{{"invitation":"{invitation}"}}"#);
    program
        .browser
        .register("/invitation", &wanted, &Passkey::new(Algorithm::Ed25519, -8, 2));
    let (used, _) = program
        .browser
        .send("POST", "/invitation/options", "", wanted.as_bytes());
    assert!(used.starts_with("HTTP/1.1 403"), "{used}");

    let account = |program: &Program| {
        program
            .browser
            .send("GET", "/account?code=secret-code", "a=secret-cookie", b"")
            .0
    };
    assert!(account(&program).starts_with("HTTP/1.1 403"));
    let mut log = String::new();
    while !log.contains("GET /account: ") {
        let reader = program.log.as_mut().expect("its log");
        assert_ne!(reader.read_line(&mut log).expect("a line"), 0, "{log}");
    }
    assert!(log.contains("POST /invitation/options: "), "{log}");
    assert!(!log.contains(invitation) && !log.contains("secret"), "{log}");

    program.log = None;
    assert!(account(&program).starts_with("HTTP/1.1 403"));
}

/// Contract: a reader checks the proof of a person on their own computer, with no trust in the page of the site, and also
/// after the end of the site. The keys come from the address that the reader names or from the file that they kept.
#[test]
fn a_reader_checks_a_proof_on_their_own_computer_also_after_the_end_of_the_site() {
    let directory = scratch("proof");
    let passkey = Passkey::new(Algorithm::Es256, -7, 1);
    let program = Program::dev(&directory, None, port());
    let browser = &program.browser;
    let handle = browser.register("/sign-up", r#"{"name":"alice"}"#, &passkey);
    let cookie = browser.sign_in(&passkey, handle);
    let text = |(_, body)| String::from_utf8(body).expect("a text");
    let changes = text(browser.send("GET", "/activity", &cookie, b""));
    let wanted = format!(r#"{{"key":"{}"}}"#, mcp::member(&changes, "key"));
    let saved = text(browser.send("POST", "/activity/proof", &cookie, wanted.as_bytes()));
    let shown = text(browser.post("/activity/check", saved.as_bytes()));
    assert!(shown.contains(r#""name":"alice""#), "{shown}");
    let proof = mcp::member(&saved, "proof").replace("\\n", "\n");
    let keys = browser.send("GET", "/audit/keys", "", b"").1;
    // Another letter in the third signed line.
    let mut changed = proof.clone().into_bytes();
    changed[200] = if changed[200] == b'A' { b'B' } else { b'A' };
    for (name, content) in [
        ("proof.txt", proof.as_bytes()),
        ("changed.txt", &changed),
        ("keys.cbor", &keys),
    ] {
        fs::write(directory.join(name), content).expect("a file");
    }

    let read = |arguments: &[&str]| {
        let mut command = command(&directory);
        let output = command.arg("proof").args(arguments).output().expect("the program runs");
        (
            output.status.success(),
            String::from_utf8(output.stdout).expect("a text"),
        )
    };
    let (holds, refused) = ((true, format!("{shown}\n")), (false, String::new()));
    let (site, other) = (browser.origin.clone(), format!("http://localhost:{}", port()));
    assert_eq!(read(&[&site, "proof.txt"]), holds);
    assert_eq!(read(&[&site, "changed.txt"]), refused);
    assert_eq!(read(&[&other, "proof.txt"]), refused);
    program.stop();
    assert_eq!(read(&[&site, "proof.txt"]), refused);
    assert_eq!(read(&[&site, "proof.txt", "keys.cbor"]), holds);
    assert_eq!(read(&[&site, "changed.txt", "keys.cbor"]), refused);
    assert_eq!(read(&[&other, "proof.txt", "keys.cbor"]), refused);
}

/// Contract: one process serves two sites, each from its own file, and a session of one site refuses at the other.
#[test]
fn one_process_serves_two_sites_and_a_session_of_one_refuses_at_the_other() {
    let directory = scratch("two");
    let (ready, started) = mpsc::channel();
    let [one, two] = [1, 2].map(|seed| {
        let (browser, ready, data) = (Browser::new(port()), ready.clone(), directory.join(seed.to_string()));
        let site = Site::local(EXAMPLE, browser.port).expect("a site");
        let host = Host::local(browser.port, &data);
        thread::spawn(move || {
            let runtime = Builder::new_current_thread().enable_all().build().expect("a runtime");
            let ready = |_| ready.send(()).expect("the test waits");
            let served = host.serve(site, ready, |problem| println!("{problem}"), pending());
            runtime.block_on(served).expect("a site");
        });
        (browser, Passkey::new(Algorithm::Ed25519, -8, seed))
    });
    started.iter().take(2).for_each(drop);
    let [first, second] = [one, two].map(|(browser, passkey)| {
        let handle = browser.register("/sign-up", r#"{"name":"alice"}"#, &passkey);
        let cookie = browser.sign_in(&passkey, handle);
        (browser, cookie)
    });
    let account = |browser: &Browser, cookie: &str| browser.send("GET", "/account", cookie, b"").0;
    for ((browser, cookie), (_, other)) in [(&first, &second), (&second, &first)] {
        assert!(account(browser, cookie).starts_with(OK));
        assert!(account(browser, other).starts_with("HTTP/1.1 403"));
    }
}

/// Contract: each refusal of a file names the field and what it must be, so the operator finds the error with no guide.
#[test]
fn a_wrong_site_file_names_its_field() {
    assert_eq!(
        Site::read(EXAMPLE).expect("the example").origin(),
        "https://auth.example.com"
    );
    let cases = [
        (
            "\"https://auth.example.com\"",
            "\"auth.example.com\"",
            "origin: it must be the address of the site",
        ),
        (
            "\"origin\": \"https://auth.example.com\",",
            "",
            "origin: the field is missing",
        ),
        (
            "\"name\": \"Example\"",
            "\"name\": \"Example\", \"domain\": \"ample.com\"",
            "domain: it must be the host",
        ),
        (
            "\"name\": \"Example\"",
            "\"name\": \"Example\", \"signup\": \"open\"",
            "signup: no field has this name",
        ),
        (
            "\"name\": \"Example\"",
            "\"name\": \"Example\", \"language\": \"en_US\"",
            "language: it must be the tag of a language",
        ),
        (
            "\"name\": \"Example\"",
            "\"name\": \"Example\", \"color\": \"#12345\"",
            "color: it must be a color such as",
        ),
        (
            "\"name\": \"Example\"",
            "\"name\": \"Example\", \"name\": \"Two\"",
            "line 4, column 22: the name is there two",
        ),
        (
            "{ \"action\": \"shop:order.place\" }",
            "{ \"action\": \"order\" }",
            "rules[0].action: it must be an identifier",
        ),
        (
            "\"shop:order.place\" }",
            "\"shop:order.place\", \"path\": \"a/b/c/d/e\" }",
            "rules[0].path: it must be at most 4",
        ),
        (
            "\"shop:order.place\" }",
            "\"shop:order.place\", \"maxAge\": \"5\" }",
            "rules[0].maxAge: it must be a time",
        ),
        (
            "\"action\": \"shop:order.place\",\n",
            "\"action\": \"shop:order.ship\",\n",
            "permissions[0].action: no rule has",
        ),
        (
            "\"kind\": \"text\"",
            "\"kind\": \"texts\"",
            "operations[0].fields[0].kind: it must be \"amount\"",
        ),
        ("\"cost\": \"price\"", "\"cost\": \"article\"", "operations[0]: "),
        (
            "\"cost\": \"price\"",
            "\"cost\": \"price\", \"wait\": \"25h\"",
            "operations[0]: the wait is",
        ),
        (
            "\"limit\": 5000",
            "\"limit\": -1",
            "permissions[0].budget.limit: it must be a whole number",
        ),
        (
            "\"limit\": 5000",
            "\"limit\": \"5000\"",
            "permissions[0].budget.limit: it must be a whole number",
        ),
        (
            "\"words\"",
            "\"backends\": [{ \"name\": \"acme:shop\", \"fingerprint\": \"A\" }], \"words\"",
            "backends[0].fingerprint: it",
        ),
        (
            "\"words\"",
            "\"receivers\": [{ \"audience\": \"a\", \"digest\": \"A\" }], \"words\"",
            "receivers[0].digest: it must be",
        ),
    ];
    for (right, wrong, cause) in cases {
        assert!(EXAMPLE.contains(right), "{right}");
        let error = Site::read(&EXAMPLE.replacen(right, wrong, 1))
            .expect_err(wrong)
            .to_string();
        assert!(error.starts_with(cause), "{wrong} gives {error:?}");
    }
}

/// Contract: each page has the language, the words, and the name of the file. A name that looks like markup stays a text.
#[test]
fn each_page_has_the_language_the_words_and_the_name_of_the_file() {
    let file = EXAMPLE
        .replacen(
            "\"name\": \"Example\"",
            r#""name": "<b>Muster</b>", "language": "de""#,
            1,
        )
        .replacen("\"words\": {", r#""words": { "Account": "Konto","#, 1);
    let page = Site::read(&file)
        .expect("a site file")
        .page("/settings")
        .expect("a page");
    let page = String::from_utf8(page.into_body()).expect("a text");
    for part in [
        r#"<html lang="de">"#,
        "<title>Konto – &#60;b&#62;Muster&#60;/b&#62;</title>",
        r#"<a href="/settings" aria-current="page">Konto</a>"#,
        "<h1>Konto</h1>",
    ] {
        assert!(page.contains(part), "no {part} in {page}");
    }
}

/// Contract: the page of the account has the form of an invitation only when a rule permits one. Else the form always
/// refuses.
#[test]
fn the_page_offers_an_invitation_only_when_a_rule_permits_it() {
    let page = |file: &str| {
        let page = Site::read(file)
            .expect("a site file")
            .page("/settings")
            .expect("a page");
        String::from_utf8(page.into_body())
            .expect("a text")
            .contains("<rsauthnz-invite>")
    };
    assert!(!page(EXAMPLE));
    let rule = "{ \"action\": \"rsauthnz:account.invite\" }";
    assert!(page(&EXAMPLE.replacen(
        "\"rules\": [",
        &format!("\"rules\": [{rule},"),
        1
    )));
}

/// Contract: each file that the guide shows is a file that the program reads.
#[test]
fn the_program_reads_each_file_of_the_guide() {
    let guides = [
        include_str!("../../docs/content/site.md"),
        include_str!("../../docs/content/mcp.md"),
    ];
    let blocks = guides.iter().flat_map(|guide| guide.split("```jsonc\n").skip(1));
    let blocks: Vec<_> = blocks.filter_map(|text| text.split_once("```")).collect();
    let [(site, _), (directory, _), (databases, _), (tool, _)] = *blocks else {
        panic!("the guides have {} files", blocks.len());
    };
    Site::read(site).expect("the site file of the guide");
    Host::read(directory).expect("the host file with a directory");
    Host::read(databases).expect("the host file with two databases");
    Site::read(tool).expect("the site file before an MCP server");
}
