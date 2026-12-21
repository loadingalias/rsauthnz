//! The HTTPS fetch for [`Builder::documents`](rsauthnz::auth::Builder::documents).
//! Use the `tokio` feature for Tokio or `rsasync` for the movable pool on Linux and macOS.
//! The bridge checks the document and owns its cache.

mod cache;

use core::alloc::Layout;
use core::future::poll_fn;
use core::net::{IpAddr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::pin::pin;
use core::task::{Poll, ready};
use core::time::Duration;
use std::io;
use std::sync::Arc;

use rsauthnz::auth::DocumentBody;
use rsauthnz::bridge::{DOCUMENT_BYTES_MAX, URI_BYTES_MAX};
use rsnetwork::bind::{Transport, client::Http1};
use rsnetwork::body::Collect;
use rsnetwork::buffer::WriteLoan;
use rsnetwork::capacity::{Budget, Permit};
use rsnetwork::client::establish::{ConnectError, Dial, Step};
use rsnetwork::client::{self, Operation, Request};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::time::Deadline;
use rsnetwork::tls::{self, Anchors, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Resumption, Trust};
use rsnetwork::value::{Authority, Field, Method, Target};

/// Which destinations the fetch can reach. Each address of the answer must pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Egress {
    /// Public unicast addresses only. Refuse the special-purpose blocks of RFC 6890.
    #[default]
    Public,
    /// Loopback addresses only. Use this for a development server on the same host.
    Loopback,
}

impl Egress {
    fn accepts(self, ip: IpAddr) -> bool {
        if self == Self::Loopback {
            return ip.is_loopback();
        }
        // The IANA special-purpose registries include globally reachable assignments, too.
        match ip {
            IpAddr::V4(v4) => !matches!(
                v4.octets(),
                [0 | 10 | 127 | 224.., ..]
                    | [100, 64..=127, ..]
                    | [169, 254, ..]
                    | [172, 16..=31, ..]
                    | [192, 0, 0 | 2, _]
                    | [192, 31, 196, _]
                    | [192, 52, 193, _]
                    | [192, 88, 99, _]
                    | [192, 168, ..]
                    | [192, 175, 48, _]
                    | [198, 18 | 19, ..]
                    | [198, 51, 100, _]
                    | [203, 0, 113, _]
            ),
            // Only global unicast (2000::/3), less the special-purpose blocks inside it.
            IpAddr::V6(v6) => {
                let segments = v6.segments();
                matches!(segments[0], 0x2000..=0x3fff)
                    && !matches!(
                        segments,
                        [0x2001, 0..=0x1ff | 0xdb8, ..]
                            | [0x2002, ..]
                            | [0x2620, 0x4f, 0x8000, ..]
                            | [0x3fff, 0..=0xfff, ..]
                    )
            }
        }
    }
}

/// The TLS configuration and shared memory budget of the fetches of one bridge.
/// Each fetch makes one HTTPS GET. It sends no cookie and follows no redirect.
#[derive(Clone, Debug)]
pub struct Fetch {
    tls: ClientConfig,
    pools: Pools,
    #[cfg(feature = "tokio")]
    blocking: rsnetwork_tokio::Blocking,
    /// The allowed destinations. The default is [`Egress::Public`].
    pub egress: Egress,
    /// The time for lookup, connection, handshake, response and decoding together. The default is five seconds.
    pub timeout: Duration,
}

impl Fetch {
    /// Read the system roots once at startup. A failure to load trust or prepare TLS refuses construction.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    pub fn new() -> Result<Self, Error> {
        Self::with_trust(Trust::System(&Anchors::system()?))
    }

    /// Prepare TLS with the supplied trust anchors. [`Trust::Roots`] replaces the system roots.
    /// Invalid roots or insufficient memory refuse construction.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    pub fn with_trust(trust: Trust<'_>) -> Result<Self, Error> {
        // The budget bounds the connections and the per-thread record pools together.
        const MEMORY_BYTES_MAX: NonZeroU64 = NonZeroU64::new(32 << 20).expect("positive budget");
        const SLOTS: NonZeroU32 = NonZeroU32::new(16).expect("positive slots");
        let budget = Budget::new(MEMORY_BYTES_MAX);
        let tls = ClientConfig::new(ClientOptions {
            profile: tls::Profile::default(),
            trust,
            identity: None,
            protocols: &[b"http/1.1"],
            resumption: Resumption::Off,
            budget: &budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Default::default(),
        })?;
        Ok(Self {
            tls,
            pools: Pools::new(&budget, SLOTS, Layout::new::<[u8; tls::RECORD_BYTES_MAX]>()),
            #[cfg(feature = "tokio")]
            blocking: rsnetwork_tokio::Blocking::new(
                NonZeroUsize::new(rsauthnz::auth::DOCUMENT_FETCHES_MAX).expect("positive fetch limit"),
            ),
            egress: Egress::Public,
            timeout: Duration::from_secs(5),
        })
    }

    /// Fetch the client URL that the bridge gives, or give `None` on failure.
    /// Run on a Tokio runtime with I/O and time enabled.
    ///
    /// ```
    /// # let builder = rsauthnz::auth::Auth::builder("https://app.example", "Example");
    /// use rsauthnz_rsnetwork::documents::Fetch;
    /// let fetch = Fetch::new()?;
    /// let builder = builder.documents(move |url| fetch.tokio(url));
    /// # Ok::<(), rsnetwork::drive::Error>(())
    /// ```
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    #[cfg(feature = "tokio")]
    pub fn tokio(&self, url: &str) -> impl Future<Output = Option<DocumentBody>> + Send + use<> {
        let (fetch, url) = (self.clone(), self.url(url));
        async move {
            tokio::runtime::Handle::try_current().ok()?;
            fetch
                .get::<rsnetwork_tokio::Socket<client::Http1>, _, _>(
                    &url?.0,
                    |name, port, limit| fetch.blocking.lookup(name, port, limit),
                    tokio::net::TcpStream::connect,
                )
                .await
        }
    }
}

#[cfg(all(
    feature = "rsasync",
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl Fetch {
    /// Fetch the client URL that the bridge gives, or give `None` on failure.
    /// Run on the movable pool of rsasync with receive buffers and the blocking service for DNS.
    ///
    /// ```
    /// # let runtime = rsasync::runtime::Runtime::builder().build().expect("runtime");
    /// # let handle = runtime.handle().expect("handle");
    /// # let builder = rsauthnz::auth::Auth::builder("https://app.example", "Example");
    /// use rsauthnz_rsnetwork::documents::Fetch;
    /// let service = handle.blocking().ok_or("enable the rsasync blocking service")?.clone();
    /// let fetch = Fetch::new()?;
    /// let builder = builder.documents(move |url| fetch.rsasync(&service, url));
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    pub fn rsasync(
        &self,
        service: &rsasync::blocking::Submitter,
        url: &str,
    ) -> impl Future<Output = Option<DocumentBody>> + Send + use<> {
        use rsasync::movable::TcpStream;

        let blocking = rsnetwork_rsasync::Blocking::new(service.clone());
        let (fetch, url) = (self.clone(), self.url(url));
        async move {
            fetch
                .get::<rsnetwork_rsasync::Socket<TcpStream, client::Http1>, _, _>(
                    &url?.0,
                    |name, port, limit| blocking.lookup(name, port, limit),
                    Self::connect_movable,
                )
                .await
        }
    }

    async fn connect_movable(address: SocketAddr) -> io::Result<rsasync::movable::TcpStream> {
        rsasync::movable::TcpStream::connect(address, rsasync::driver::TcpOptions::default())
            .map_err(|_| io::ErrorKind::WouldBlock)?
            .await
            .map_err(|_| io::ErrorKind::Interrupted)?
    }
}

impl Fetch {
    // The future must own the URL after the fetch callback returns.
    fn url(&self, url: &str) -> Option<(String, Permit)> {
        (url.len() <= URI_BYTES_MAX).then_some(())?;
        let permit = self.reserve(Layout::array::<u8>(url.len()).ok()?)?;
        let mut owned = String::new();
        owned.try_reserve_exact(url.len()).ok()?;
        owned.push_str(url);
        Some((owned, permit))
    }

    fn reserve(&self, layout: Layout) -> Option<Permit> {
        self.pools.budget().reserve(u64::try_from(layout.size()).ok()?).ok()
    }

    async fn get<'a, B, L, F>(
        &self,
        url: &'a str,
        lookup: impl Fn(&'a str, u16, NonZeroUsize) -> L,
        connect: impl Fn(SocketAddr) -> F,
    ) -> Option<DocumentBody>
    where
        B: Transport<Connection = client::Http1>,
        L: Future<Output = Result<io::Result<Vec<SocketAddr>>, Error>>,
        F: Future<Output = io::Result<B::Stream>>,
    {
        let deadline = Deadline::at(B::now().checked_add(self.timeout).ok()?);
        let rest = url.strip_prefix("https://")?;
        let (host, path) = rest.split_at(rest.find('/')?);
        let authority = Authority::new(host.as_bytes()).ok()?;
        let port = authority.port().unwrap_or(443);
        let name = match host.strip_prefix('[') {
            Some(v6) => v6.split_once(']')?.0,
            None => host.split_once(':').map_or(host, |(name, _)| name),
        };
        let request = Request {
            method: Method::GET,
            target: Target::new(path.as_bytes()).ok()?,
            authority,
            fields: &[
                Field::new(b"accept", b"application/json").ok()?,
                Field::new(b"accept-encoding", b"identity").ok()?,
            ],
            length: Some(0),
        };
        let dial = Dial::default();
        let work = dial.addresses_max.checked_add(1)?;
        let mut operation = Operation::new(deadline, work);
        let literal;
        let resolved;
        let addresses = if let Ok(ip) = name.parse() {
            literal = [SocketAddr::new(ip, port)];
            &literal[..]
        } else {
            // Ask for one extra address so an overlong answer cannot hide a refused address.
            let _place = operation.attempt(B::now()).ok()?;
            let mut timer = pin!(B::Timer::default());
            let mut answer = pin!(lookup(name, port, work));
            resolved = poll_fn(|cx| match B::expired(cx, deadline, timer.as_mut()) {
                Ok(false) => answer.as_mut().poll(cx).map(|answer| answer.ok()?.ok()),
                _ => Poll::Ready(None),
            })
            .await?;
            &resolved[..]
        };
        if addresses.is_empty() || addresses.iter().any(|address| !self.egress.accepts(address.ip())) {
            return None;
        }
        let stream = self.dial::<B, _>(&dial, addresses, &mut operation, connect).await?;
        self.read::<B>(name, request, stream, &operation).await
    }

    async fn read<B: Transport<Connection = client::Http1>>(
        &self,
        name: &str,
        request: Request<'_>,
        stream: B::Stream,
        operation: &Operation,
    ) -> Option<DocumentBody> {
        let mut limits = client::Limits::DEFAULT;
        limits.body.body_bytes = DOCUMENT_BYTES_MAX as u64;
        let core = client::Http1::tls(
            &self.tls,
            name,
            (limits, tls::Limits::DEFAULT),
            operation.deadline().instant().domain(),
            self.pools.budget(),
        )
        .ok()?;
        let mut client = Http1::<B>::new(core, stream, self.pools.clone()).ok()?;
        client.send(&request, operation).await.ok()?;
        let head = client.response().await.ok()?;
        if head.status().code() != 200
            || head
                .fields()
                .named(b"content-encoding")
                .any(|field| !field.value().eq_ignore_ascii_case(b"identity"))
        {
            return None;
        }
        let max_age = head
            .fields()
            .named(b"cache-control")
            .find_map(|field| cache::max_age(field.value()));
        let size = usize::try_from(head.length().unwrap_or(limits.body.body_bytes)).ok()?;
        drop(head);
        (size <= DOCUMENT_BYTES_MAX).then_some(())?;
        let _body = self.reserve(Layout::array::<u8>(size).ok()?)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).ok()?;
        let mut body = WriteLoan::new(bytes);
        let Collect::Complete(_) = client.collect(&mut body).await.ok()? else {
            return None;
        };
        operation.check(B::now()).ok()?;
        Some(DocumentBody {
            bytes: body.into_inner(),
            max_age,
        })
    }

    // Only the checked socket addresses enter the TCP race. TLS still checks the original name.
    async fn dial<B: Transport, F: Future<Output = io::Result<B::Stream>>>(
        &self,
        dial: &Dial,
        addresses: &[SocketAddr],
        operation: &mut Operation,
        connect: impl Fn(SocketAddr) -> F,
    ) -> Option<B::Stream> {
        const FULL: Error = Error::new(Kind::Overload, "no room for a TCP connection attempt");
        let mut race = dial.race(addresses, operation, B::now(), self.pools.budget()).ok()?;
        let mut timer = pin!(B::Timer::default());
        poll_fn(|cx| {
            let step = race.advance(
                B::now(),
                |candidate, place| {
                    let memory = self.reserve(Layout::new::<F>()).ok_or(FULL)?;
                    let future = Box::try_new(connect(candidate.address)).map_err(|_| FULL)?;
                    Ok((Box::into_pin(future), memory, place))
                },
                |(future, _, _)| {
                    Poll::Ready(ready!(future.as_mut().poll(cx)).map_err(|error| ConnectError::Io(error.kind())))
                },
            );
            match step {
                Ok(Step::Connected(stream)) => Poll::Ready(Some(stream)),
                Err(_) => Poll::Ready(None),
                Ok(Step::Wait(at)) => {
                    match B::expired(cx, at, timer.as_mut()) {
                        Ok(true) => cx.waker().wake_by_ref(),
                        Ok(false) => {}
                        Err(_) => return Poll::Ready(None),
                    }
                    Poll::Pending
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests;
