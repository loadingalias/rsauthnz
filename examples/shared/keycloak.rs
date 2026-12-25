//! A disposable Keycloak realm. The HTTPS host and form client exchange secrets only on private pipes.

use core::time::Duration;
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

use rsauthnz::auth::{Builder, ProviderReply, ProviderRequest};
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::oidc::{Config, FetchError};
use rsauthnz::trust::Freshness;

pub(crate) const ISSUER: &str = "https://127.0.0.1:8443/realms/example";
pub(crate) const FRESHNESS: Freshness = Freshness {
    max_age: Duration::from_secs(300),
    uncertainty: Duration::from_secs(1),
    propagation: Duration::from_secs(301),
    retry: Duration::from_secs(5),
};
const LIMIT: usize = 128 * 1024;

struct Pipe {
    child: Child,
    replies: BufReader<ChildStdout>,
}

impl Drop for Pipe {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        // Also close the host on early return. The normal path checks its exit status.
        drop(self.child.wait());
    }
}

impl Pipe {
    fn call(&mut self, operation: &str, url: &str, body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        let input = self.child.stdin.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        writeln!(input, "{operation} {} {}", url.len(), body.len())?;
        input.write_all(url.as_bytes())?;
        input.write_all(body)?;
        input.flush()?;
        let invalid = || io::Error::other("Invalid Keycloak host response.");
        let mut line = String::new();
        self.replies.by_ref().take(32).read_line(&mut line)?;
        let (status, size) = line
            .strip_suffix('\n')
            .and_then(|s| s.split_once(' '))
            .ok_or_else(invalid)?;
        let size = size.parse::<usize>().ok().filter(|&n| n <= LIMIT).ok_or_else(invalid)?;
        let mut bytes = vec![0; size];
        self.replies.read_exact(&mut bytes)?;
        Ok((status.parse().map_err(|_| invalid())?, bytes))
    }
}

pub(crate) struct Host(Arc<Mutex<Pipe>>);

impl Host {
    pub(crate) fn start(script: &str) -> io::Result<Self> {
        let mut child = Command::new("python3")
            .args(["-I", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let replies = BufReader::new(child.stdout.take().expect("stdout is piped"));
        Ok(Self(Arc::new(Mutex::new(Pipe { child, replies }))))
    }

    pub(crate) fn act(&self, operation: &str, address: &str, body: &[u8]) -> io::Result<String> {
        let (status, output) = self.0.lock().expect("exclusive pipe").call(operation, address, body)?;
        if status != 200 {
            return Err(io::Error::other("Keycloak host refused the operation."));
        }
        String::from_utf8(output).map_err(|_| io::ErrorKind::InvalidData.into())
    }

    pub(crate) fn configure(
        &self,
        builder: Builder,
        config: Config<'_>,
        custody: FileCustody,
    ) -> Result<Builder, rsauthnz::oidc::Error> {
        let pipe = Arc::clone(&self.0);
        builder.identity_providers(&[config], custody, move |request| {
            let pipe = Arc::clone(&pipe);
            Box::pin(async move {
                let mut host = pipe.lock().map_err(|_| FetchError::Transport)?;
                let (status, body) = match request {
                    ProviderRequest::Get(url) => host.call("GET", url, &[]),
                    ProviderRequest::Post(request) => {
                        if request.tls_identity().is_some() {
                            return Err(FetchError::TlsIdentity);
                        }
                        if request.authorization().is_some() || request.dpop().is_some() {
                            return Err(FetchError::Transport);
                        }
                        host.call("POST", request.url(), request.body())
                    }
                    ProviderRequest::UserInfo(_) | ProviderRequest::Api(..) => return Err(FetchError::Transport),
                }
                .map_err(|_| FetchError::Transport)?;
                Ok(ProviderReply::new(status, body, None))
            })
        })
    }

    pub(crate) fn custody(&self) -> Result<FileCustody, Box<dyn core::error::Error>> {
        let path = self.act("custody", "", &[])?;
        Ok(FileCustody::open(Path::new(&path), Isolation::User)?)
    }

    pub(crate) fn stop(self) -> io::Result<()> {
        let mut pipe = Arc::into_inner(self.0)
            .ok_or_else(|| io::Error::other("The provider is still in use."))?
            .into_inner()
            .expect("exclusive pipe");
        drop(pipe.child.stdin.take());
        pipe.child
            .wait()?
            .success()
            .then_some(())
            .ok_or_else(|| io::Error::other("Keycloak teardown failed."))
    }
}
