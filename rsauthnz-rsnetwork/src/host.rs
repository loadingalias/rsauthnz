//! One server for the routes of an application, such as the route set [`Routes`](rsauthnz_http::Routes), over HTTP/1.1,
//! HTTP/2, and HTTP/3.
//! Use the `tokio` feature for Tokio or `rsasync` for the movable pool on Linux and macOS.

use core::alloc::Layout;
use core::fmt;
use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use core::pin::{Pin, pin};
use core::task::Poll;
use core::time::Duration;
use std::io;
use std::sync::Arc;

use rsauthnz::transition::Recovery;
use rsauthnz_http::routes::BACKEND_BYTES_MAX;
use rsauthnz_http::{Problem, ProblemKind, Refusal, problem};
use rsnetwork::bind::Share;
use rsnetwork::bind::quic::Socket;
use rsnetwork::bind::quic::http3::{Any, Settings};
use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::Lease;
use rsnetwork::capacity::{Budget, Permit};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::http::header::CONTENT_LENGTH;
use rsnetwork::http::{Adapter, Method, Request, Response};
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::{self, Http};
use rsnetwork::time::{ClockDomain, Deadline, Instant};
use rsnetwork::tls::{self, Identity, ServerConfig, ServerOptions};

const FULL: Error = Error::new(Kind::Overload, "the memory of the host is full");
const CUT: Error = Error::new(Kind::Partial, "the request body did not arrive whole and in time");

/// The limits of a [`Host`].
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The most memory of the connections, the request bodies, and the responses together, in MiB. Each MiB serves one
    /// connection on TCP and one on QUIC. One more on TCP waits. One more on QUIC gets no answer, so its client uses TCP.
    /// Give at least one MiB for each thread of the runtime.
    pub memory_mib_max: NonZeroU16,
    /// The most bytes of a request body. A longer one gets `413`, and the host does not wait for the rest of it.
    pub body_bytes_max: usize,
    /// The most time for a request body to arrive. Then its request ends with no response.
    pub body_time_max: Duration,
}

impl Limits {
    /// 512 MiB, and the largest body of the route set in 30 seconds.
    pub const DEFAULT: Self = Self {
        memory_mib_max: NonZeroU16::new(512).expect("positive memory"),
        body_bytes_max: BACKEND_BYTES_MAX,
        body_time_max: Duration::from_secs(30),
    };
}

const MIB: NonZeroU64 = NonZeroU64::new(1 << 20).expect("positive memory");
/// The memory of a QUIC connection. A handshake with a long certificate chain, and then 16 of the largest bodies of the
/// route set at one time, take 465 KiB. The connections on TCP share the other half of each MiB.
const QUIC_BYTES: NonZeroU64 = NonZeroU64::new(1 << 19).expect("positive memory");

type Problems = dyn Fn(&Method, &str, &Problem) + Send + Sync;

/// The TLS identity, the limits, and the memory of a server.
///
/// The host gives each [`Problem`] of a response to the function `problems` of the application, with the method and the
/// path of its request, because a library does not print. Its [`source`](core::error::Error::source) is the cause. A
/// response of the application that has no valid form, such as `204` with a body, gives one too, and its client gets no
/// response. The path has no query, which can hold a secret.
#[derive(Clone)]
pub struct Host {
    tls: Option<ServerConfig>,
    limits: Limits,
    budget: Budget,
    pools: Pools,
    problems: Arc<Problems>,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Host {
    /// A host that shows `identity` in TLS 1.3. It serves HTTP/1.1 and HTTP/2 on TCP and HTTP/3 on UDP, and each response on
    /// TCP advertises HTTP/3.
    ///
    /// # Errors
    ///
    /// Returns the cause if the key is not the key of the certificate.
    pub fn tls(
        identity: Identity,
        limits: Limits,
        problems: impl Fn(&Method, &str, &Problem) + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let mut host = Self::new(limits, QUIC_BYTES, Arc::new(problems));
        let options = ServerOptions::new(identity, &[b"h3", b"h2", b"http/1.1"], &host.budget);
        host.tls = Some(ServerConfig::new(options)?);
        Ok(host)
    }

    /// A host behind a proxy that has the certificate. It serves HTTP/1.1 on TCP with no TLS, so only the proxy may reach
    /// its address.
    #[must_use]
    pub fn plain(limits: Limits, problems: impl Fn(&Method, &str, &Problem) + Send + Sync + 'static) -> Self {
        Self::new(limits, MIB, Arc::new(problems))
    }

    /// The TLS configuration of a host with TLS. [`ServerConfig::rotate`] gives a new certificate to each later connection
    /// while the server runs.
    #[must_use]
    pub const fn config(&self) -> Option<&ServerConfig> {
        self.tls.as_ref()
    }

    /// A host whose connections on TCP share `part` of each MiB.
    fn new(limits: Limits, part: NonZeroU64, problems: Arc<Problems>) -> Self {
        let budget = Budget::new(part.saturating_mul(limits.memory_mib_max.into()));
        Self {
            tls: None,
            limits,
            pools: pools::<{ tls::RECORD_BYTES_MAX }>(&budget),
            budget,
            problems,
        }
    }

    /// The core of the next connection on TCP.
    fn connection(&self, clock: ClockDomain) -> Result<Http, Error> {
        let limits = server::Limits::DEFAULT;
        match &self.tls {
            Some(config) => Http::tls(config, (limits, tls::Limits::DEFAULT), clock, &self.budget),
            None => Http::plain(limits, clock, &self.budget),
        }
    }

    /// The core of the QUIC connections.
    fn endpoint(&self, config: &ServerConfig) -> Result<quic::Endpoint, Error> {
        let connections_max = self.limits.memory_mib_max.get();
        let limits = EndpointLimits::default();
        let limits = EndpointLimits {
            connections_max,
            handshakes_max: limits.handshakes_max.min(connections_max),
            retry_at: limits.retry_at.min(connections_max),
            connection_bytes_max: QUIC_BYTES,
            ..limits
        };
        let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT)?);
        quic::Endpoint::new(config, keys, 0, limits, quic::Limits::DEFAULT, &self.budget)
    }

    /// The body of the request and its charge, or the problem of a body over a limit.
    async fn body<B: Share<Connection = Http>, S: Socket>(
        &self,
        exchange: &mut Any<B, S>,
    ) -> Result<Result<(Vec<u8>, Option<Permit>), Problem>, Error> {
        let limit = self.limits.body_bytes_max;
        let declared = exchange.head().length();
        let size = declared.map_or(limit, |length| usize::try_from(length).unwrap_or(usize::MAX));
        if size > limit {
            return Ok(Err(Refusal::BodyBytes.into()));
        }
        let (mut bytes, mut charge) = (Vec::new(), None);
        loop {
            let part = match exchange.next().await? {
                Part::Data(part) => part,
                Part::End(Outcome::Complete(_)) => return Ok(Ok((bytes, charge))),
                Part::End(_) => return Err(CUT),
            };
            if charge.is_none() {
                match self.budget.reserve(size as u64) {
                    Ok(permit) => charge = Some(permit),
                    Err(full) => return Ok(Err(Problem::new(ProblemKind::Recovery(Recovery::Wait), full))),
                }
                bytes.try_reserve_exact(size).map_err(|_| FULL)?;
            }
            if part.as_ref().len() > limit - bytes.len() {
                return Ok(Err(Refusal::BodyBytes.into()));
            }
            bytes.extend_from_slice(part.as_ref());
        }
    }

    /// The bytes of a response with their charge, which a client that reads slowly holds.
    fn charged(&self, bytes: Vec<u8>) -> Result<Option<Lease>, Error> {
        struct Charged(
            Vec<u8>,
            #[expect(dead_code, reason = "the drop of the bytes ends the charge")] Permit,
        );
        impl AsRef<[u8]> for Charged {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        if bytes.is_empty() {
            return Ok(None);
        }
        let capacity = bytes.capacity();
        let size = capacity.saturating_add(Lease::owner_layout::<Charged>().size());
        let charge = self.budget.reserve(size as u64).map_err(|_| FULL)?;
        Lease::from_owner(Charged(bytes, charge), capacity)
            .map(Some)
            .map_err(|_| FULL)
    }
}

/// Serves one request: receives its body, runs the handler, and sends the response.
async fn serve<B, S, H, F>(shared: Arc<(Host, H)>, mut exchange: Any<B, S>) -> Result<(), Error>
where
    B: Share<Connection = Http>,
    S: Socket,
    H: Fn(Request<Vec<u8>>) -> F,
    F: Future<Output = Response<Vec<u8>>>,
{
    let (host, handler) = &*shared;
    let adapter = Adapter::new(server::Limits::DEFAULT.head, &host.budget);
    let request = adapter.request(exchange.head(), ())?;
    let (method, uri) = (request.method().clone(), request.uri().clone());
    let late = after(B::now(), host.limits.body_time_max);
    let body = {
        let (mut body, mut timer) = (pin!(host.body(&mut exchange)), pin!(B::Timer::default()));
        poll_fn(|cx| match body.as_mut().poll(cx) {
            Poll::Pending if B::expired(cx, late, timer.as_mut())? => Poll::Ready(Err(CUT)),
            body => body,
        })
        .await?
    };
    let response = match body {
        // The charge of the body ends with its handler.
        Ok((body, _charge)) => handler(request.map(|()| body)).await,
        Err(refused) => refusal(refused),
    };
    let (mut head, mut body) = response.into_parts();
    // A handler can answer `HEAD` as `GET`. The client gets the length, and no body.
    if method == Method::HEAD {
        head.headers.entry(CONTENT_LENGTH).or_insert(body.len().into());
        body.clear();
    }
    let (head, body) = match host.charged(body) {
        Ok(body) => (head, body),
        // The handler can have a commit, so the client looks up its state.
        Err(full) => {
            let lost = Problem::new(ProblemKind::Recovery(Recovery::Lookup), full);
            let (head, body) = refusal(lost).into_parts();
            (head, Some(Lease::from(body)))
        }
    };
    let report = |problem: &Problem| (host.problems)(&method, uri.path(), problem);
    if let Some(problem) = head.extensions.get() {
        report(problem);
    }
    let sent = adapter.respond(&mut exchange, Response::from_parts(head, body)).await;
    // The error of a client that left has another kind.
    if let Err(invalid) = sent
        && invalid.kind() == Kind::Misuse
    {
        report(&Problem::new(ProblemKind::Recovery(Recovery::Lookup), invalid));
    }
    sent
}

/// The response to a request that the host refuses.
fn refusal(refused: Problem) -> Response<Vec<u8>> {
    let mut response = match refused.kind() {
        ProblemKind::Refusal(refusal) => refusal.response(),
        ProblemKind::Recovery(recovery) => problem(recovery),
        _ => problem(Recovery::Lookup),
    };
    response.extensions_mut().insert(refused);
    response
}

/// Memory for the receives and the output of each thread that drives a connection. The server and the client copy each part
/// of a body at once, so a thread needs few slots.
pub(crate) fn pools<const BYTES: usize>(budget: &Budget) -> Pools {
    const SLOTS: NonZeroU32 = NonZeroU32::new(4).expect("positive slots");
    Pools::new(budget, SLOTS, Layout::new::<[u8; BYTES]>())
}

/// The deadline at `time` after `now`, or at the end of the clock.
pub(crate) fn after(now: Instant, time: Duration) -> Deadline {
    let late = now.checked_add(time);
    Deadline::at(late.unwrap_or_else(|_| Instant::new(now.domain(), u64::MAX)))
}

type Closed = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A server that runs. A drop before [`Self::close`] ends each connection at once.
pub struct Server {
    address: SocketAddr,
    close: Box<dyn FnOnce(Duration) -> Closed + Send + Sync>,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// The address on TCP, and on UDP with TLS. Port 0 of the start gives a free port.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Stops the server. It takes no new request, and completes each request that it took. After `grace`, it ends each
    /// connection that remains, for example the one of a slow client.
    pub async fn close(self, grace: Duration) {
        (self.close)(grace).await;
    }
}

/// The most bytes of the datagrams that one receive takes.
const DATAGRAMS_BYTES_MAX: usize = 64 * 1024;

/// The ports that a start tries. For port 0, TCP gets a free port that another socket can hold on UDP.
const fn attempts(address: SocketAddr) -> u32 {
    if address.port() == 0 { 8 } else { 1 }
}

#[cfg(feature = "tokio")]
impl Host {
    /// Serves `address` on the Tokio runtime of the caller, whose I/O and time are enabled. `handler` gives the response
    /// to each request, whose body is whole. An application matches its own paths first:
    ///
    /// ```no_run
    /// # async fn run(
    /// #     identity: rsnetwork::tls::Identity,
    /// #     routes: rsauthnz_http::Routes<rsauthnz_conformance::memory::Memory>,
    /// # ) -> Result<(), Box<dyn core::error::Error>> {
    /// use rsauthnz_rsnetwork::host::{Host, Limits};
    /// use rsnetwork::http::Response;
    ///
    /// let host = Host::tls(identity, Limits::DEFAULT, |method, path, problem| {
    ///     eprintln!("{method} {path}: {problem}");
    /// })?;
    /// let routes = std::sync::Arc::new(routes);
    /// let server = host.tokio("[::]:443".parse()?, move |request| {
    ///     let routes = routes.clone();
    ///     async move {
    ///         match request.uri().path() {
    ///             "/" => Response::new(b"Hello".to_vec()),
    ///             _ => routes.serve(request).await,
    ///         }
    ///     }
    /// });
    /// let server = server.await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the error of a socket that cannot bind.
    pub async fn tokio<H, F>(&self, address: SocketAddr, handler: H) -> io::Result<Server>
    where
        H: Fn(Request<Vec<u8>>) -> F + Send + Sync + 'static,
        F: Future<Output = Response<Vec<u8>>> + Send + 'static,
    {
        use rsnetwork_tokio::{Clock, quic::Endpoint, server::Server as Runs};

        let mut attempts = attempts(address);
        let (listener, address, datagrams) = loop {
            attempts -= 1;
            let listener = tokio::net::TcpListener::bind(address).await?;
            let bound = listener.local_addr()?;
            let datagrams = self.tls.as_ref().map(|_| std::net::UdpSocket::bind(bound));
            match datagrams.transpose() {
                Err(_) if attempts > 0 => {}
                datagrams => break (listener, bound, datagrams?),
            }
        };
        let shared = Arc::new((self.clone(), handler));
        let serve = move |exchange| serve(Arc::clone(&shared), exchange);
        let (host, pool) = (self.clone(), self.pools.clone());
        let make = move || host.connection(Clock.domain());
        let mut server = Runs::serve(listener, self.limits.memory_mib_max.into(), pool, make, serve.clone());
        if let (Some(config), Some(socket)) = (&self.tls, datagrams) {
            let pool = pools::<DATAGRAMS_BYTES_MAX>(&self.budget);
            let endpoint = self.endpoint(config);
            let endpoint = endpoint.and_then(|core| Endpoint::http3_server(socket, core, Settings::SERVER, pool));
            server.serve_http3(endpoint.map_err(io::Error::other)?, Duration::from_hours(24), serve);
        }
        Ok(Server {
            address,
            close: Box::new(|grace| {
                Box::pin(async move {
                    server.close(Clock.deadline(grace)).await;
                })
            }),
        })
    }
}

#[cfg(all(
    feature = "rsasync",
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl Host {
    /// Serves `address` on the movable pool of rsasync, as [`Self::tokio`] does on Tokio. Give the runtime receive buffers of
    /// [`tls::RECORD_BYTES_MAX`] bytes, so that it copies no TLS record:
    ///
    /// ```no_run
    /// use core::{alloc::Layout, num::NonZeroU32};
    /// use rsasync::runtime::{ReceiveBuffers, Runtime};
    ///
    /// let record = Layout::new::<[u8; rsnetwork::tls::RECORD_BYTES_MAX]>();
    /// let buffers = ReceiveBuffers::new(NonZeroU32::new(128).ok_or("no buffer")?, record);
    /// let runtime = Runtime::builder().movable_workers(4).receive_buffers(Some(buffers)).build()?;
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the error of a socket that cannot bind, or of a runtime with no room.
    pub async fn rsasync<H, F>(&self, address: SocketAddr, handler: H) -> io::Result<Server>
    where
        H: Fn(Request<Vec<u8>>) -> F + Send + Sync + 'static,
        F: Future<Output = Response<Vec<u8>>> + Send + 'static,
    {
        use rsasync::{driver::TcpOptions, movable::TcpListener};
        use rsnetwork_rsasync::{Clock, movable::Server as Runs, server::AnyExchange, server::Http3Listener};

        let shared = Arc::new((self.clone(), handler));
        let serve = move |exchange| serve(Arc::clone(&shared), exchange);
        let mut attempts = attempts(address);
        let server = loop {
            attempts -= 1;
            let listener = TcpListener::bind(address, TcpOptions::default()).map_err(io::Error::other)?;
            let listener = listener.await.map_err(io::Error::other)??;
            let (host, pool, serve) = (self.clone(), self.pools.clone(), serve.clone());
            let make = move || host.connection(Clock.domain());
            let connections_max = self.limits.memory_mib_max.into();
            let started = match &self.tls {
                Some(config) => {
                    let datagrams = pools::<DATAGRAMS_BYTES_MAX>(&self.budget);
                    let http3 = Http3Listener::new(Settings::SERVER, datagrams, |_| self.endpoint(config));
                    Runs::serve_all(listener, connections_max, pool, make, http3, serve).await
                }
                None => Runs::serve(listener, connections_max, pool, make, move |exchange| {
                    serve(AnyExchange::Stream(exchange))
                }),
            };
            match started {
                Err(_) if attempts > 0 => {}
                started => break started.map_err(io::Error::other)?,
            }
        };
        Ok(Server {
            address: server.local_addr(),
            close: Box::new(|grace| {
                Box::pin(async move {
                    server.close(Clock.deadline(grace)).await;
                })
            }),
        })
    }
}
