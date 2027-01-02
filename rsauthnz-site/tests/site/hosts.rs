//! The operator of a site runs it on PostgreSQL with more than one server. One command each restores it, moves it, and
//! replaces its lost keys. The crate `upgrade` has the command of an upgrade.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use rsauthnz::crypto::Algorithm;
use rsauthnz_site::host::Host;

use super::authenticator::Passkey;
use super::cluster::{CA, Cluster, ECDSA, PASSWORD};
use super::{Browser, EXAMPLE, OK, Program, command, port, scratch};

/// The store in a directory of the host.
const DIRECTORY: &str = r#""store": "store""#;

/// The start of the log of a command that refuses.
const REFUSED: &str = "rsauthnz-site: ";

/// Writes the file `name` of the site at `origin` to `directory`.
fn site(directory: &Path, name: &str, origin: &str) {
    let file = EXAMPLE.replacen("https://auth.example.com", origin, 1);
    fs::write(directory.join(name), file).expect("a site file");
}

/// Writes the host file `name` to `directory`, for a server on `port` with the directory `keys` and the fields `store`.
fn host(directory: &Path, name: &str, port: u16, keys: &str, store: &str) {
    let file = format!(
        r#"{{ "listen": "127.0.0.1:{port}", "keys": "{keys}", {store}, "audit": "1d", "clockBound": "100ms" }}"#
    );
    fs::write(directory.join(name), file).expect("a host file");
}

/// The fields of a store in `cluster`, with a file for the password of each database.
fn databases(cluster: &Cluster, store: &str, journal: &str) -> String {
    let database = |name: &str, password: &str| {
        format!(
            r#""host": "127.0.0.1", "port": {}, "database": "{name}", "user": "postgres", "passwordFile": "{password}""#,
            cluster.address().port()
        )
    };
    format!(
        r#""store": {{ {}, "clockBound": "100ms" }}, "journal": {{ {} }}, "databaseRoots": "ca.pem""#,
        database("postgres", store),
        // Each new cluster has this second database.
        database("template1", journal)
    )
}

/// What the program prints for `arguments`, or the text of its refusal.
fn run(directory: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = command(directory).args(arguments).output().expect("the program runs");
    let (printed, log) = [output.stdout, output.stderr]
        .map(|text| String::from_utf8(text).expect("a text"))
        .into();
    match log.strip_prefix(REFUSED) {
        Some(refusal) if !output.status.success() => Err(refusal.into()),
        _ => {
            assert!(output.status.success() && log.is_empty(), "{arguments:?}: {log}");
            Ok(printed)
        }
    }
}

/// Makes sure that the site does not start on the host of the file `host`, for a cause with the text `cause`.
fn refuses(directory: &Path, host: &str, cause: &str) {
    let refusal = run(directory, &["serve", "site.jsonc", host]).expect_err("a site that does not start");
    assert!(refusal.contains(cause), "{host}: {refusal}");
    assert!(!refusal.contains(PASSWORD), "{refusal}");
}

/// A server of the site `site.jsonc`, whose origin has the port `origin`, on the host of the file `host` with `port`.
fn serve(directory: &Path, host: &str, port: u16, origin: u16) -> Program {
    let mut command = command(directory);
    command.args(["serve", "site.jsonc", host]);
    let browser = Browser {
        port,
        ..Browser::new(origin)
    };
    let program = Program::start(command, browser);
    program.browser.wait();
    program
}

/// The status of the account page for a session.
fn account(program: &Program, cookie: &str) -> String {
    let (head, _) = program.browser.send("GET", "/account", cookie, b"");
    head.lines().next().expect("a status").into()
}

/// A person with a passkey of their own.
struct Person(Passkey, [u8; 32]);

impl Person {
    /// Makes the account `name` at the site of `program`.
    fn new(program: &Program, name: &str, seed: u8) -> Self {
        let passkey = Passkey::new(Algorithm::Ed25519, -8, seed);
        let wanted = format!(r#"{{"name":"{name}"}}"#);
        let handle = program.browser.register("/sign-up", &wanted, &passkey);
        Self(passkey, handle)
    }

    fn sign_in(&self, program: &Program) -> String {
        let cookie = program.browser.sign_in(&self.0, self.1);
        assert!(account(program, &cookie).starts_with(OK));
        cookie
    }
}

/// Contract: two servers of one site share its store on PostgreSQL, so a sign-in at one serves at the other, and so does a
/// sign-out. A restart keeps each account. Two sites can share the databases: a session of one refuses at the other, and a
/// command for one changes nothing of the other. A password reaches no log.
fn two_servers_share_one_site(version: u32) {
    let directory = scratch(&format!("postgresql-{version}"));
    let cluster = Cluster::start(version, ECDSA);
    let (one, two, three) = (port(), port(), port());
    for (name, text) in [("password", PASSWORD), ("other-password", "a wrong password")] {
        fs::write(directory.join(name), format!("{text}\n")).expect("a password file");
    }
    fs::write(directory.join("ca.pem"), CA).expect("the authority of the cluster");
    site(&directory, "site.jsonc", &format!("http://localhost:{one}"));
    let store = databases(&cluster, "password", "password");
    host(&directory, "one.jsonc", one, "keys", &store);
    host(&directory, "two.jsonc", two, "keys-2", &store);

    let first = serve(&directory, "one.jsonc", one, one);
    let alice = Person::new(&first, "alice", 1);
    let cookie = alice.sign_in(&first);
    fs::create_dir(directory.join("keys-2")).expect("a directory");
    for file in fs::read_dir(directory.join("keys")).expect("the keys") {
        let file = file.expect("a file");
        // The socket of the first server stays there.
        if file.file_type().expect("its type").is_file() {
            fs::copy(file.path(), directory.join("keys-2").join(file.file_name())).expect("a copy of a key");
        }
    }
    let second = serve(&directory, "two.jsonc", two, one);
    assert!(account(&second, &cookie).starts_with(OK));
    let (out, _) = second.browser.send("POST", "/sign-out", &cookie, b"{}");
    assert!(out.starts_with(OK), "{out}");
    assert!(account(&first, &cookie).starts_with("HTTP/1.1 403"));
    let cookie = alice.sign_in(&second);
    let mut logs = vec![first.stop(), second.stop()];
    let first = serve(&directory, "one.jsonc", one, one);
    assert!(account(&first, &cookie).starts_with(OK));

    site(&directory, "other.jsonc", "https://other.example");
    host(&directory, "three.jsonc", three, "keys-3", &store);
    let mut other = command(&directory);
    other.args(["serve", "other.jsonc", "three.jsonc"]);
    let origin = "https://other.example".into();
    let other = Program::start(other, Browser { port: three, origin });
    assert!(account(&other, &cookie).starts_with("HTTP/1.1 403"));
    logs.push(other.stop());
    // A restore ends each session of its site.
    run(&directory, &["restore", "other.jsonc", "three.jsonc"]).expect("a restore of the other site");
    assert!(account(&first, &cookie).starts_with(OK));
    logs.push(first.stop());

    host(&directory, "other-keys.jsonc", one, "keys-4", &store);
    refuses(
        &directory,
        "other-keys.jsonc",
        "\"keys\" does not have the keys of this site",
    );
    for (database, store, journal) in [
        ("the store database: ", "other-password", "password"),
        ("the journal database: ", "password", "other-password"),
    ] {
        host(
            &directory,
            "wrong.jsonc",
            one,
            "keys",
            &databases(&cluster, store, journal),
        );
        let cause = format!("{database}the server refused the password or the role\n");
        refuses(&directory, "wrong.jsonc", &cause);
    }
    assert!(logs.iter().all(|log| !log.contains(PASSWORD)), "{logs:?}");
}

#[test]
fn two_servers_of_one_site_share_its_store_on_postgresql_15() {
    two_servers_share_one_site(15);
}

#[test]
fn two_servers_of_one_site_share_its_store_on_postgresql_19() {
    two_servers_share_one_site(19);
}

/// Contract: one command moves a site from a directory to PostgreSQL on one computer, and three move it to another computer.
/// Each session and each passkey serves after the move, and the old store serves no more. A move that refuses changes
/// nothing, and a move that stopped can go back. Only the operator can read the file of a move.
#[test]
fn a_site_moves_from_a_directory_to_postgresql_and_to_another_computer() {
    let (directory, cluster, port) = (scratch("move"), Cluster::start(19, ECDSA), port());
    fs::write(directory.join("password"), PASSWORD).expect("a password file");
    fs::write(directory.join("ca.pem"), CA).expect("the authority of the cluster");
    site(&directory, "site.jsonc", &format!("http://localhost:{port}"));
    host(&directory, "directory.jsonc", port, "keys", DIRECTORY);
    host(
        &directory,
        "postgresql.jsonc",
        port,
        "keys",
        &databases(&cluster, "password", "password"),
    );
    let first = serve(&directory, "directory.jsonc", port, port);
    let alice = Person::new(&first, "alice", 1);
    let cookie = alice.sign_in(&first);

    let to_postgresql = ["move", "site.jsonc", "directory.jsonc", "postgresql.jsonc"];
    let running = run(&directory, &to_postgresql).expect_err("a server runs");
    assert!(running.contains("stop"), "{running}");
    assert!(account(&first, &cookie).starts_with(OK));
    first.stop();
    let moved = run(&directory, &to_postgresql).expect("a move");
    assert!(moved.starts_with("The site is in its new store, with "), "{moved}");
    refuses(&directory, "directory.jsonc", "rsauthnz-site reopen SITE HOST");
    let second = serve(&directory, "postgresql.jsonc", port, port);
    assert!(account(&second, &cookie).starts_with(OK));
    alice.sign_in(&second);
    second.stop();
    let again = run(
        &directory,
        &["move", "site.jsonc", "postgresql.jsonc", "directory.jsonc"],
    );
    assert_eq!(again, Err("the store of the new host file is not new\n".into()));
    // The command never says that it put a backup back, which PostgreSQL restores.
    let backup = run(&directory, &["restore", "site.jsonc", "postgresql.jsonc", "password"]);
    assert!(
        backup
            .expect_err("a file for a database")
            .starts_with("PostgreSQL restores its own backup")
    );

    // The other computer has a store and keys of its own.
    host(
        &directory,
        "other.jsonc",
        port,
        "other/keys",
        r#""store": "other/store""#,
    );
    let recipient = run(&directory, &["recipient", "other.jsonc"]).expect("a recipient");
    fs::write(directory.join("recipient"), recipient).expect("a file");
    let export = ["export", "site.jsonc", "postgresql.jsonc", "recipient", "stream"];
    run(
        &directory,
        &["export", "site.jsonc", "postgresql.jsonc", "password", "stream"],
    )
    .expect_err("no recipient");
    run(&directory, &export).expect("an export");
    let stream = fs::metadata(directory.join("stream")).expect("the stream");
    assert_eq!(stream.permissions().mode() & 0o777, 0o600);
    fs::remove_file(directory.join("stream")).expect("the lost stream");
    run(&directory, &["reopen", "site.jsonc", "postgresql.jsonc"]).expect("the site is back");
    let second = serve(&directory, "postgresql.jsonc", port, port);
    assert!(account(&second, &cookie).starts_with(OK));
    second.stop();

    let printed = run(&directory, &export).expect("an export");
    let fingerprint = printed.trim_end().rsplit('\n').next().expect("a line");
    assert!(
        run(&directory, &export)
            .expect_err("the file exists")
            .starts_with("stream: ")
    );
    let import = ["import", "site.jsonc", "other.jsonc", "stream", fingerprint];
    run(&directory, &import).expect("an import");
    run(&directory, &import).expect_err("a store that is not new");
    let third = serve(&directory, "other.jsonc", port, port);
    assert!(account(&third, &cookie).starts_with(OK));
    alice.sign_in(&third);
    third.stop();
}

/// Contract: a copy of one file is a backup, also of a store that serves. One command puts it back, also after the loss of
/// the directory: each account stays, and each session ends. A site never starts on a backup that somebody put back by
/// hand, or with no store beside its journal, and a wrong file changes nothing.
#[test]
fn one_command_restores_a_backup_and_keeps_each_later_account() {
    let (directory, port) = (scratch("restore"), port());
    site(&directory, "site.jsonc", &format!("http://localhost:{port}"));
    host(
        &directory,
        "host.jsonc",
        port,
        "keys",
        r#""store": "store", "journal": "journal""#,
    );
    let store = directory.join("store").join("store");
    let first = serve(&directory, "host.jsonc", port, port);
    let alice = Person::new(&first, "alice", 1);
    let cookie = alice.sign_in(&first);
    fs::copy(&store, directory.join("backup")).expect("a backup");
    let bob = Person::new(&first, "bob", 2);

    let restore = |file: &str| run(&directory, &["restore", "site.jsonc", "host.jsonc", file]);
    assert!(restore("backup").expect_err("a server runs").contains("stop"));
    bob.sign_in(&first);
    first.stop();
    let before = fs::read(&store).expect("the store");
    restore("journal/journal").expect_err("a file that is no backup");
    restore("no-file").expect_err("no file");
    assert_eq!(fs::read(&store).expect("the store"), before);

    fs::copy(directory.join("backup"), &store).expect("a backup in its place");
    refuses(&directory, "host.jsonc", "rsauthnz-site restore SITE HOST");
    fs::remove_dir_all(directory.join("store")).expect("the store is lost");
    refuses(&directory, "host.jsonc", "rsauthnz-site restore SITE HOST FILE");
    restore("backup").expect("a restore");
    let second = serve(&directory, "host.jsonc", port, port);
    assert!(account(&second, &cookie).starts_with("HTTP/1.1 403"));
    alice.sign_in(&second);
    bob.sign_in(&second);
    second.stop();
}

/// Contract: after a journal loss only an explicit replacement permits sign-in. Each passkey stays, each session ends,
/// and only a new backup restores. The command warns the operator about the limits of a backup.
#[test]
fn a_replacement_journal_keeps_passkeys_and_refuses_an_earlier_backup() {
    let (directory, port) = (scratch("replacement"), port());
    site(&directory, "site.jsonc", &format!("http://localhost:{port}"));
    host(
        &directory,
        "host.jsonc",
        port,
        "keys",
        r#""store": "store", "journal": "journal""#,
    );
    let store = directory.join("store/store");
    let first = serve(&directory, "host.jsonc", port, port);
    let alice = Person::new(&first, "alice", 1);
    let bob = Person::new(&first, "bob", 2);
    let cookie = alice.sign_in(&first);
    first.stop();
    fs::copy(&store, directory.join("before")).expect("an early backup");
    fs::remove_dir_all(directory.join("journal")).expect("the loss of the journal disk");
    refuses(&directory, "host.jsonc", "rsauthnz-site replace-journal SITE HOST");
    let replaced = run(&directory, &["replace-journal", "site.jsonc", "host.jsonc"]).expect("a new journal");
    assert!(
        replaced.contains("revocations") && replaced.contains("new backup"),
        "{replaced}"
    );
    let second = serve(&directory, "host.jsonc", port, port);
    assert!(account(&second, &cookie).starts_with("HTTP/1.1 403"));
    alice.sign_in(&second);
    bob.sign_in(&second);
    second.stop();
    fs::copy(&store, directory.join("after")).expect("a new backup");
    let restore = |file: &str| run(&directory, &["restore", "site.jsonc", "host.jsonc", file]);
    restore("before").expect_err("the backup has no link to the new journal");
    restore("after").expect("the new backup restores");
    let third = serve(&directory, "host.jsonc", port, port);
    alice.sign_in(&third);
    bob.sign_in(&third);
    third.stop();
}

/// Contract: one command replaces the keys of a lost directory, and each passkey and each session still serves.
#[test]
fn one_command_replaces_lost_keys_and_each_passkey_still_signs_in() {
    let (directory, port) = (scratch("keys"), port());
    site(&directory, "site.jsonc", &format!("http://localhost:{port}"));
    host(&directory, "host.jsonc", port, "keys", DIRECTORY);
    let first = serve(&directory, "host.jsonc", port, port);
    let alice = Person::new(&first, "alice", 1);
    let cookie = alice.sign_in(&first);
    first.stop();
    fs::remove_dir_all(directory.join("keys")).expect("the keys are lost");
    refuses(&directory, "host.jsonc", "rsauthnz-site replace-keys SITE HOST");
    run(&directory, &["replace-keys", "site.jsonc", "host.jsonc"]).expect("new keys");
    let second = serve(&directory, "host.jsonc", port, port);
    assert!(account(&second, &cookie).starts_with(OK));
    alice.sign_in(&second);
    second.stop();
}

/// Contract: each refusal of a host file names the field and what it must be.
#[test]
fn a_wrong_host_file_names_its_field() {
    let file = r#"{
        "listen": "[::]:443", "keys": "keys", "audit": "365d",
        "store": { "host": "db.example", "database": "auth", "user": "auth", "passwordFile": "a", "clockBound": "50ms" },
        "journal": { "host": "journal.example", "database": "auth", "user": "auth", "passwordFile": "b" },
        "databaseRoots": "ca.pem",
    }"#;
    Host::read(file).expect("a host file");
    for (right, wrong, cause) in [
        (
            r#""[::]:443""#,
            r#""443""#,
            "listen: it must be an address with its port",
        ),
        (
            r#", "clockBound": "50ms""#,
            "",
            "store.clockBound: the field is missing",
        ),
        (
            r#""passwordFile": "a""#,
            r#""password": "a""#,
            "store.passwordFile: the field is missing",
        ),
        (
            r#""user": "auth", "passwordFile": "b""#,
            r#""passwordFile": "b""#,
            "journal.user: the field",
        ),
        (
            r#""host": "db.example","#,
            r#""host": "db.example", "port": 65536,"#,
            "store.port: the number",
        ),
        (r#""journal": {"#, r#""log": {"#, "journal: the field is missing"),
        (r#""databaseRoots""#, r#""roots""#, "roots: no field has this name"),
    ] {
        assert!(file.contains(right), "{right}");
        let error = Host::read(&file.replacen(right, wrong, 1))
            .expect_err(wrong)
            .to_string();
        assert!(error.starts_with(cause), "{wrong} gives {error:?}");
    }
}
