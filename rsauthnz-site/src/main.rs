//! The program of one site. `rsauthnz-site dev` serves it on the computer of its developer.

use core::error::Error;
use core::fmt;
use core::future::poll_fn;
use core::task::Poll;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::{env, fs, io, thread};

use rsauthnz::bridge::introspection_secret;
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
  rsauthnz-site secret                    Make a secret for another service, and its digest for the file SITE
  rsauthnz-site example                   Show an example of the file SITE
  rsauthnz-site tools NAME ADDRESS        Make the file SITE for an MCP server, from the list of its tools
  rsauthnz-site proof ADDRESS FILE [KEYS] Check a proof that a person saved at the site with this address

The guide: https://github.com/loadingalias/rsauthnz/blob/main/docs/content/site.md";

/// The site of `dev` with no file, and the file that `example` shows.
const EXAMPLE: &str = include_str!("../www/site.jsonc");

/// The data of `dev`, in the directory where it runs.
const DATA: &str = ".rsauthnz";

fn main() -> ExitCode {
    let arguments: Vec<_> = env::args().skip(1).collect();
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    let done = match *arguments {
        ["dev"] => dev(None, 8080),
        ["dev", "--port", port] => number(port).and_then(|port| dev(None, port)),
        ["dev", site] => dev(Some(site), 8080),
        ["dev", site, "--port", port] | ["dev", "--port", port, site] => {
            number(port).and_then(|port| dev(Some(site), port))
        }
        ["check", site] => read(site, Site::read).map(drop),
        ["check", site, host] => read(site, Site::read).and_then(|_| read(host, Host::read)).map(drop),
        ["serve", site, host] => read(site, Site::read).and_then(|site| serve(site, &read(host, Host::read)?, "")),
        ["invite", name] => invite(&Host::local(0, Path::new(DATA)), name),
        ["invite", host, name] => read(host, Host::read).and_then(|host| invite(&host, name)),
        ["secret"] => secret(),
        ["example"] => print(EXAMPLE),
        ["tools", server, address] => {
            let host = Host::local(0, Path::new(DATA));
            wait(host.draft(server, address)).and_then(|file| print(&file))
        }
        ["proof", address, file] => proof(address, file, None),
        ["proof", address, file, keys] => proof(address, file, Some(keys)),
        ["--version"] => print(concat!(env!("CARGO_PKG_VERSION"), "\n")),
        _ => {
            log(format_args!("{USAGE}"));
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log(format_args!("rsauthnz-site: {error}"));
            ExitCode::FAILURE
        }
    }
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
