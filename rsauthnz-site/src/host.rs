//! The host of one site: its file, and the server.

use core::fmt;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::time::Duration;
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use http::{Method, Request, Response};
use rsasync::clock::PhysicalClock;
use rsauthnz::account::Name;
use rsauthnz::auth::Auth;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::store::{Capacity, Restore, Retention};
use rsauthnz_http::Routes;
use rsauthnz_rsnetwork::fetch::{Egress, Fetch};
use rsauthnz_rsnetwork::host::{self, Limits};
use rsnetwork::tls::{CertificateDer, Identity, PemObject as _, PrivateKeyDer};
use rsnetwork_tokio::client::Dialer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::time::{sleep, timeout};

use crate::config::{Field, Object};
use crate::files::{self, Files};
use crate::mcp::{self, Credential, Endpoint, Servers};
use crate::pages::JOIN;
use crate::{Error, Site, draft};

/// The cause of a server that does not start. It names the part of the host.
pub type Failure = Box<dyn core::error::Error + Send + Sync>;

/// The requests that the server completes at its stop have this time.
const STOP: Duration = Duration::from_secs(10);

/// The time in which a lost response can look up its outcome.
const OUTCOME: Duration = Duration::from_secs(24 * 60 * 60);

/// The socket of [`Host::invite`], in the directory of the keys. Only the user of the server can open that directory.
const CONTROL: &str = "control";

/// The commits at one time. They share the syncs of the store, so more of them cost no more time.
const DRIVERS: NonZeroUsize = NonZeroUsize::new(64).expect("not zero");

/// Where a site runs, as the file of its host describes it.
#[derive(Debug)]
pub struct Host {
    listen: SocketAddr,
    certificate: Option<Certificate>,
    keys: PathBuf,
    /// The directory with one file for each credential, which has the name of its MCP server.
    credentials: Option<PathBuf>,
    store: PathBuf,
    restore: Restore,
    audit: Duration,
    clock_bound: Option<Duration>,
}

/// The PEM files of a certificate with its chain, and of its key.
#[derive(Debug)]
struct Certificate {
    chain: PathBuf,
    key: PathBuf,
}

impl Host {
    /// The host of the host file `text`, which is JSON with comments and a last comma.
    ///
    /// # Errors
    ///
    /// The first field that is wrong, missing, or unknown.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut file = Object::file(text)?;
        let listen = file.need("listen")?;
        let listen = listen.parse("an address with its port, such as \"[::]:443\"", |listen| {
            listen.parse().ok()
        })?;
        let certificate = file.take("certificate").map(|certificate| {
            let mut files = certificate.object()?;
            let certificate = Certificate {
                chain: path(files.need("chain")?)?,
                key: path(files.need("key")?)?,
            };
            files.done().map(|()| certificate)
        });
        let journal = file.take("journal").map(|journal| {
            let mut journal = journal.object()?;
            let restore = Restore::Journal {
                location: journal.need("directory")?.text()?.into(),
                failure_domain: journal.need("failureDomain")?.text()?.into(),
            };
            journal.done().map(|()| restore)
        });
        let host = Self {
            listen,
            certificate: certificate.transpose()?,
            keys: path(file.need("keys")?)?,
            credentials: file.take("credentials").map(path).transpose()?,
            store: path(file.need("store")?)?,
            restore: journal.transpose()?.unwrap_or(Restore::Unsupported),
            audit: file.need("audit")?.duration()?,
            clock_bound: file.take("clockBound").map(Field::duration).transpose()?,
        };
        file.done().map(|()| host)
    }

    /// The host of a developer: it serves this computer alone, with no TLS, and keeps its data in `directory`.
    #[must_use]
    pub fn local(port: u16, directory: &Path) -> Self {
        Self {
            listen: (Ipv4Addr::LOCALHOST, port).into(),
            certificate: None,
            keys: directory.join("keys"),
            credentials: Some(directory.join("credentials")),
            store: directory.join("store"),
            restore: Restore::Unsupported,
            audit: Duration::from_secs(30 * 24 * 60 * 60),
            clock_bound: Some(Duration::from_secs(1)),
        }
    }

    /// The link of a new invitation of the person `name`, from the server that runs on this host. The link works one time.
    ///
    /// # Errors
    ///
    /// No server runs on this host, or it refuses the name.
    pub fn invite(&self, name: &str) -> Result<String, Failure> {
        let mut server = UnixStream::connect(self.keys.join(CONTROL)).map_err(|_| "no server runs on this host")?;
        server.write_all(name.as_bytes())?;
        server.shutdown(Shutdown::Write)?;
        let mut answer = String::new();
        server.read_to_string(&mut answer)?;
        match answer.split_at_checked(1) {
            Some(("+", link)) => Ok(link.into()),
            Some(("-", error)) => Err(error.into()),
            _ => Err("the server stopped before its answer".into()),
        }
    }

    /// A site file before the MCP server at `address`, with each tool of its list. `server` is the name of the server, and of
    /// the file with its credential in the directory of the credentials.
    ///
    /// # Errors
    ///
    /// A name or an address that is not valid, and a server that gives no list.
    pub async fn draft(&self, server: &str, address: &str) -> Result<String, Failure> {
        let site = Site::read(&draft::file(server, address, &[]))?;
        let problems = Arc::new(Mutex::new(String::new()));
        let mut fetch = fetch({
            let problems = Arc::clone(&problems);
            move |problem| *problems.lock().unwrap_or_else(PoisonError::into_inner) = format!(" ({problem})")
        })?;
        fetch.egress = Egress::Any;
        let servers = Servers {
            all: site.servers,
            fetch,
            credential: self.credential(),
        };
        let tools = servers.read(0).await.map_err(|error| {
            let problem = problems.lock().unwrap_or_else(PoisonError::into_inner);
            format!("{address} gave {error}{problem}")
        })?;
        let file = draft::file(server, address, &tools);
        Site::read(&file).map_err(in_part("the file for these tools"))?;
        Ok(file)
    }

    /// The function that reads the credential of an MCP server.
    fn credential(&self) -> Box<Credential> {
        let credentials = self.credentials.clone();
        Box::new(
            move |server| match credentials.as_ref().map(|all| fs::read_to_string(all.join(server))) {
                Some(Ok(credential)) => Ok(Some(credential.trim_end().to_owned())),
                Some(Err(error)) if error.kind() != ErrorKind::NotFound => Err(error),
                _ => Ok(None),
            },
        )
    }

    /// Serves `site` on the Tokio runtime of the caller until `stop` completes, and then completes each request that it
    /// took. It calls `ready` with its address when it serves, and gives each problem of a response and each failure of a
    /// background loop to `problems`.
    ///
    /// # Errors
    ///
    /// The part of the host that cannot start, with its cause.
    pub async fn serve(
        &self,
        site: Site,
        ready: impl FnOnce(SocketAddr),
        problems: impl Fn(fmt::Arguments<'_>) + Clone + Send + Sync + 'static,
        stop: impl Future<Output = ()>,
    ) -> Result<(), Failure> {
        let clock = PhysicalClock::new()?;
        let clock = self.clock_bound.map_or(clock, |bound| clock.with_bound(bound));
        let bound = clock.read().bound();
        bound.ok_or("the clock of this host is not synchronized: start its time service, or set \"clockBound\"")?;
        let retention = Retention {
            audit: self.audit,
            outcome: OUTCOME,
        };
        let restore = self.restore.clone();
        let store = Files::new(self.store.clone(), restore, retention, Capacity::default(), move || {
            clock.read()
        });

        files::make(&self.keys).map_err(in_part("the directory of the keys"))?;
        let custody = FileCustody::open(&self.keys, Isolation::User).map_err(in_part("the directory of the keys"))?;
        let custody = Arc::new(custody);
        let builder = site.builder(&fetch(problems.clone())?);
        let builder = builder.issuer(Arc::clone(&custody)).drivers(DRIVERS);
        let auth = builder.build(store, &*custody, move || clock.read()).await;
        let auth = auth.map_err(in_part("the site"))?;
        site.commit_rules(&auth).await.map_err(in_part("the rules"))?;

        let socket = self.keys.join(CONTROL);
        // The last server left its socket.
        drop(fs::remove_file(&socket));
        let operators = UnixListener::bind(&socket).map_err(in_part("the socket in the directory of the keys"))?;
        let operators = invitations(operators, format!("{}{JOIN}", site.origin()), auth.clone());
        let work = site.work().map(|work| {
            let (auth, problems) = (auth.clone(), problems.clone());
            tokio::spawn(async move {
                let failed = |error: &dyn fmt::Display| problems(format_args!("{work}: {error}"));
                work.run(&auth, sleep, failed).await;
            })
        });
        let mut work: Vec<_> = work.chain([tokio::spawn(operators)]).collect();
        let mut servers = fetch(problems.clone())?;
        servers.egress = Egress::Any;
        let endpoint = site
            .endpoint(servers, self.credential(), problems.clone())
            .map(Arc::new);
        if let Some(endpoint) = endpoint.clone() {
            work.push(tokio::spawn(async move { endpoint.check().await }));
        }

        let problems = move |method: &Method, path: &str, problem: &rsauthnz_http::Problem| {
            let cause = core::error::Error::source(problem);
            match cause {
                Some(cause) => problems(format_args!("{method} {path}: {problem}: {cause}")),
                None => problems(format_args!("{method} {path}: {problem}")),
            }
        };
        let host = match &self.certificate {
            Some(certificate) => {
                let identity = certificate.read().map_err(in_part("the certificate"))?;
                host::Host::tls(identity, Limits::DEFAULT, problems).map_err(in_part("the certificate"))?
            }
            None => host::Host::plain(Limits::DEFAULT, problems),
        };
        let routes = Routes::new(auth).map_err(in_part("the routes"))?.with_timer(sleep);
        let app = Arc::new((site, endpoint, routes));
        let server = host
            .tokio(self.listen, move |request| answer(Arc::clone(&app), request))
            .await;
        let server = server.map_err(|error| format!("the address {}: {error}", self.listen))?;
        ready(server.local_addr());
        stop.await;
        work.iter().for_each(tokio::task::JoinHandle::abort);
        server.close(STOP).await;
        Ok(())
    }
}

impl Certificate {
    fn read(&self) -> Result<Identity, Failure> {
        Ok(Identity {
            chain: CertificateDer::pem_file_iter(&self.chain)?.collect::<Result<_, _>>()?,
            key: PrivateKeyDer::from_pem_file(&self.key)?,
        })
    }
}

/// A site, its MCP endpoint, and its route set.
type App = (Site, Option<Arc<Endpoint>>, Routes<Files>);

/// The answer of a page of the site, of its MCP endpoint, or else of its route set.
async fn answer(app: Arc<App>, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
    let (site, endpoint, routes) = &*app;
    let page = matches!(*request.method(), Method::GET | Method::HEAD).then(|| site.page(request.uri().path()));
    match (page.flatten(), endpoint) {
        (Some(page), _) => page,
        (None, Some(endpoint)) if request.uri().path() == mcp::PATH => endpoint.serve(routes, &request).await,
        _ => routes.serve(request).await,
    }
}

/// Answers each operator who sends the name of a person with the link of an invitation at the page `join`.
async fn invitations(operators: UnixListener, join: String, auth: Auth<Files>) {
    loop {
        let Ok((mut operator, _)) = operators.accept().await else {
            sleep(Duration::from_secs(1)).await;
            continue;
        };
        let served = async {
            let mut name = String::new();
            (&mut operator).take(1024).read_to_string(&mut name).await?;
            let invitation = match Name::new(&name) {
                Ok(name) => auth.operator_invite(&name).await.map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            let answer = match invitation {
                Ok(invitation) => format!("+{join}#{}", invitation.as_str()),
                Err(error) => format!("-{error}"),
            };
            operator.write_all(answer.as_bytes()).await
        };
        // An operator who stops before the answer asks again.
        drop(timeout(STOP, served).await);
    }
}

/// The client of a host for the requests to other services. `problems` gets the cause of each failed connection.
pub(crate) fn fetch(problems: impl Fn(fmt::Arguments<'_>) + Send + Sync + 'static) -> Result<Fetch<Dialer>, Failure> {
    let fetch = Fetch::tokio(None, move |host, error| problems(format_args!("{host}: {error}")));
    fetch.map_err(in_part("the certificates that this host trusts"))
}

/// Puts the name of a part of the host before its error.
fn in_part<E: fmt::Display>(part: &str) -> impl Fn(E) -> Failure {
    move |error| format!("{part}: {error}").into()
}

fn path(field: Field) -> Result<PathBuf, Error> {
    field.parse("the path of a file or a directory", |path| {
        (!path.is_empty()).then(|| path.into())
    })
}
