//! The program of one site. `rsauthnz-site dev` serves it on the computer of its developer.

use core::error::Error;
use core::fmt;
use core::future::poll_fn;
use core::task::Poll;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::ExitCode;
use std::{env, io, thread};

use rsauthnz::bridge::introspection_secret;
use rsauthnz::custody::Item;
use rsauthnz::export::Report;
use rsauthnz::random::system;
use rsauthnz_site::host::{Failure, Host};
use rsauthnz_site::{Site, proof};
use rscodec::base64::Profile::Url;
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "\
Use:
  rsauthnz-site dev [SITE] [--port PORT]  Serve a site on this computer, with no other setup
  rsauthnz-site check SITE [HOST]         Check the file of a site, and the file of its host
  rsauthnz-site serve SITE HOST           Serve a site
  rsauthnz-site invite [HOST] NAME        Invite a person to the site that runs here
  rsauthnz-site upgrade [HOST]            Upgrade the store, when each server of the site has this release
  rsauthnz-site secret                    Make a secret for another service, and its digest for the file SITE
  rsauthnz-site example                   Show an example of the file SITE
  rsauthnz-site tools NAME ADDRESS        Make the file SITE for an MCP server, from the list of its tools
  rsauthnz-site proof ADDRESS FILE [KEYS] Check a proof that a person saved at the site with this address

Stop each server of the site before these ones:
  rsauthnz-site restore SITE HOST [FILE]  Put the backup FILE back, and end what ended after it
  rsauthnz-site replace-journal SITE HOST  Replace a lost journal. A backup can lack later revocations
  rsauthnz-site replace-keys SITE HOST    Make new keys for lost ones
  rsauthnz-site move SITE HOST NEW        Move the site to the new store of the host file NEW
  rsauthnz-site recipient HOST            Make a recipient, for a move from another computer to this one
  rsauthnz-site export SITE HOST RECIPIENT FILE
                                          Close the store, and write the site to FILE for the file RECIPIENT
  rsauthnz-site import SITE HOST FILE FINGERPRINT
                                          Read the site from FILE into a new store
  rsauthnz-site reopen SITE HOST          Open the store again, when its move stopped

The guide: https://github.com/loadingalias/rsauthnz/blob/main/docs/content/site.md";

/// What an operator does for a site key that stayed behind.
const STAYED: &str = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/export.md#keys-that-stay-behind";

/// The site of `dev` with no file, and the file that `example` shows.
const EXAMPLE: &str = include_str!("../www/site.jsonc");

/// The data of `dev`, in the directory where it runs.
const DATA: &str = ".rsauthnz";

fn main() -> ExitCode {
    let arguments: Vec<_> = env::args().skip(1).collect();
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    match run(&arguments) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            log(format_args!("{USAGE}"));
            ExitCode::from(2)
        }
        Err(error) => {
            log(format_args!("rsauthnz-site: {error}"));
            ExitCode::FAILURE
        }
    }
}

/// Runs the command of `arguments`, or gives `false` when they are no command.
fn run(arguments: &[&str]) -> Result<bool, Failure> {
    let (site_of, host_of) = (|path| read(path, Site::read), |path| read(path, Host::read));
    let local = || Host::local(0, Path::new(DATA));
    match *arguments {
        ["dev"] => dev(None, 8080)?,
        ["dev", "--port", port] => dev(None, number(port)?)?,
        ["dev", site] => dev(Some(site), 8080)?,
        ["dev", site, "--port", port] | ["dev", "--port", port, site] => dev(Some(site), number(port)?)?,
        ["check", site] => drop(site_of(site)?),
        ["check", site, host] => drop((site_of(site)?, host_of(host)?)),
        ["serve", site, host] => serve(site_of(site)?, &host_of(host)?, "")?,
        ["invite", name] => invite(&local(), name)?,
        ["invite", host, name] => invite(&host_of(host)?, name)?,
        ["upgrade"] => upgrade(&local())?,
        ["upgrade", host] => upgrade(&host_of(host)?)?,
        ["secret"] => secret()?,
        ["example"] => print(EXAMPLE)?,
        ["tools", server, address] => print(&wait(local().draft(server, address))?)?,
        ["proof", address, file] => proof(address, file, None)?,
        ["proof", address, file, keys] => proof(address, file, Some(keys))?,
        ["restore", site, host] => restore(&site_of(site)?, &host_of(host)?, None)?,
        ["replace-journal", site, host] => {
            wait(host_of(host)?.replace_journal(&site_of(site)?))?;
            print(
                "The site has a new journal. All sessions ended. A backup can lack later revocations. Take a new backup now.\n",
            )?;
        }
        ["restore", site, host, file] => restore(&site_of(site)?, &host_of(host)?, Some(Path::new(file)))?,
        ["replace-keys", site, host] => {
            let (site, host) = (site_of(site)?, host_of(host)?);
            wait(host.replace_keys(&site))?;
            print(&format!("The site has each key. For each new one, see {STAYED}\n"))?;
        }
        ["move", site, host, new] => {
            let (site, host, new) = (site_of(site)?, host_of(host)?, host_of(new)?);
            moved(&wait(host.move_to(&site, &new))?)?;
        }
        ["recipient", host] => print(&format!("{}\n", wait(host_of(host)?.recipient())?))?,
        ["export", site, host, recipient, file] => export(&site_of(site)?, &host_of(host)?, recipient, file)?,
        ["import", site, host, file, fingerprint] => {
            let (site, host) = (site_of(site)?, host_of(host)?);
            let mut stream = File::open(file).map_err(|error| format!("{file}: {error}"))?;
            moved(&wait(host.import(&site, fingerprint, &mut stream))?)?;
        }
        ["reopen", site, host] => {
            let (site, host) = (site_of(site)?, host_of(host)?);
            wait(host.reopen(&site))?;
            print("The store is open. Start each server of the site.\n")?;
        }
        ["--version"] => print(concat!(env!("CARGO_PKG_VERSION"), "\n"))?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn number(port: &str) -> Result<u16, Failure> {
    port.parse().map_err(|_| format!("{port:?} is no port").into())
}

fn print(text: &str) -> Result<(), Failure> {
    Ok(io::stdout().write_all(text.as_bytes())?)
}

/// Writes `line` to the log. A log that nobody reads any more stops no request.
fn log(line: fmt::Arguments<'_>) {
    drop(writeln!(io::stderr(), "{line}"));
}

fn invite(host: &Host, name: &str) -> Result<(), Failure> {
    print(&format!(
        "Send this link to {name}. It works one time, for 24 hours:\n{}\n",
        host.invite(name)?
    ))
}

fn upgrade(host: &Host) -> Result<(), Failure> {
    host.upgrade()?;
    print("The store has the forms of this release.\n")
}

fn restore(site: &Site, host: &Host, backup: Option<&Path>) -> Result<(), Failure> {
    wait(host.restore(site, backup))?;
    print("The store has each change of its journal. Start each server of the site.\n")
}

/// Writes the site to the new file `file`, which only this user can read.
fn export(site: &Site, host: &Host, recipient: &str, file: &str) -> Result<(), Failure> {
    let recipient = text(recipient)?;
    let stream = OpenOptions::new().write(true).create_new(true).mode(0o600).open(file);
    let mut stream = stream.map_err(|error| format!("{file}: {error}"))?;
    let fingerprint = wait(host.export(site, &recipient, &mut stream)).inspect_err(|_| drop(fs::remove_file(file)))?;
    stream.sync_all()?;
    print(&format!(
        "The store is closed. {file} has the site, with personal data. Its fingerprint:\n{fingerprint}\n"
    ))
}

fn moved(report: &Report) -> Result<(), Failure> {
    let records: u64 = report.records.iter().map(|(_, count)| count).sum();
    print(&format!("The site is in its new store, with {records} records.\n"))?;
    for (_, item) in &report.stayed {
        let key = match item {
            Item::Secret => "site secret",
            Item::Key(_) => "issuer key",
        };
        print(&format!(
            "The {key} stayed behind, and the site has a new one. See {STAYED}\n"
        ))?;
    }
    Ok(())
}

/// The output of `work` on a runtime of its own.
fn wait<T>(work: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(work)
}

fn proof(address: &str, file: &str, keys: Option<&str>) -> Result<(), Failure> {
    let keys = keys.map(|path| fs::read(path).map_err(|error| format!("{path}: {error}")));
    let proof = wait(proof::check(address, &text(file)?, keys.transpose()?, log))?;
    print(&format!("{}\n", str::from_utf8(&proof)?))
}

fn secret() -> Result<(), Failure> {
    let (secret, digest) = introspection_secret(&mut system())?;
    let mut text = [0; 43];
    Url.encode(&digest, &mut text)?;
    let digest = str::from_utf8(&text)?;
    print(&format!(
        "Secret, for the other service:     {}\nDigest, for the file of the site:  {digest}\n",
        secret.as_str()
    ))
}

/// The text of the file `path`, whose error names the file.
fn text(path: &str) -> Result<String, Failure> {
    fs::read_to_string(path).map_err(|error| format!("{path}: {error}").into())
}

/// The value of the file `path`, whose errors name the file.
fn read<T, E: Error>(path: &str, read: impl FnOnce(&str) -> Result<T, E>) -> Result<T, Failure> {
    read(&text(path)?).map_err(|error| format!("{path}: {error}").into())
}

/// Serves the site of the file `site`, or the example, on this computer alone.
fn dev(site: Option<&str>, port: u16) -> Result<(), Failure> {
    let site = match site {
        Some(path) => read(path, |text| Site::local(text, port))?,
        None => Site::local(EXAMPLE, port)?,
    };
    let data = Path::new(DATA);
    fs::create_dir_all(data)?;
    fs::write(data.join(".gitignore"), "*\n")?;
    let host = Host::local(port, data);
    serve(
        site,
        &host,
        "\nThe directory .rsauthnz keeps the data. Delete it to start again. Stop with Ctrl-C.",
    )
}

/// Serves `site` on `host` until a signal stops the program.
fn serve(site: Site, host: &Host, note: &str) -> Result<(), Failure> {
    // One worker waits for the disk, and the others serve.
    let workers = thread::available_parallelism()?.get() + 1;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let agents = site
            .mcp()
            .map(|address| format!("\nAn agent connects to {address} with MCP."));
        let agents = agents.unwrap_or_default();
        let started = format!("{} runs at {}{agents}{note}", site.name(), site.origin());
        let stop = stop()?;
        host.serve(site, |_| log(format_args!("{started}")), log, stop).await
    })
}

/// Completes at the first signal that stops a program: Ctrl-C, or the one of a service manager.
fn stop() -> io::Result<impl Future<Output = ()>> {
    let (mut interrupt, mut terminate) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    Ok(poll_fn(move |cx| {
        let stopped = interrupt.poll_recv(cx).is_ready() || terminate.poll_recv(cx).is_ready();
        if stopped { Poll::Ready(()) } else { Poll::Pending }
    }))
}
