//! One HTTPS client for each request that an [`Auth`](rsauthnz::auth::Auth) gives to its host: the calls of identity
//! providers, the documents of OAuth clients, the pushed events, and the key sets. It also calls a server of your own.
//! Use the `tokio` feature for Tokio or `rsasync` for the movable pool on Linux and macOS.

mod cache;

use core::fmt;
use core::net::{IpAddr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::auth::{DocumentBody, ProviderReply, ProviderRequest};
use rsauthnz::bridge::DOCUMENT_BYTES_MAX;
use rsauthnz::event::Push;
use rsauthnz::oidc::{API_BYTES_MAX, FetchError};
use rsnetwork::bind::Transport as _;
use rsnetwork::bind::auto::{Client, Config, Dialer};
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::pool::Limits;
use rsnetwork::client::{Operation, Request};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::http::{self, Uri};
use rsnetwork::message::ResponseHead;
use rsnetwork::tls::{self, Anchors, ClientConfig, ClientOptions, Trust};
use rsnetwork::value::{Authority, Field, Method, Scheme, Target};

use crate::host::{after, pools};

/// The connections of one client, the requests that wait for one, and the lookups on Tokio.
const CONNECTIONS_MAX: NonZeroUsize = NonZeroUsize::new(256).expect("positive connections");
/// The memory of the connections and the answers of one client: the largest answer on each connection.
const MEMORY: NonZeroU64 = NonZeroU64::new(256 << 20).expect("positive memory");
/// A server can close a connection that waits, and a request at that moment is lost. Node and Apache wait five seconds, so
/// the client closes first.
const IDLE: Duration = Duration::from_secs(4);
/// The lookup and the connection attempts of one request.
const ATTEMPTS_MAX: NonZeroUsize = NonZeroUsize::new(32).expect("positive attempts");
/// The most bytes of an answer. The largest document that the library reads is a key set.
const ANSWER_BYTES_MAX: usize = 128 * 1024;

const ADDRESS: Error = Error::new(Kind::Misuse, "the address is no HTTPS URL");
const VALUE: Error = Error::new(Kind::Misuse, "the method, the path, or a field has no valid form");
const STATUS: Error = Error::new(Kind::Unsupported, "the answer has another status than 200");
const CODED: Error = Error::new(
    Kind::Unsupported,
    "the answer has a content coding that the request refuses",
);
const CUT: Error = Error::new(Kind::Partial, "the answer is not complete");
const LONG: Error = Error::new(Kind::Overload, "the answer is too long");
const FULL: Error = Error::new(Kind::Overload, "the memory of the client is full");

/// Which addresses a request can reach. Each address of a name must pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Egress {
    /// Public unicast addresses only, and no special-purpose block of RFC 6890. Use it for each URL that another party
    /// selects, such as the URL of an OAuth client.
    #[default]
    Public,
    /// Loopback addresses only. Use it for a development server on the same host.
    Loopback,
    /// Each address. Use it only for the URLs of your own configuration, such as an identity provider in your network.
    Any,
}

impl Egress {
    fn accepts(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::Any, _) => true,
            (Self::Loopback, ip) => ip.is_loopback(),
            // The IANA special-purpose registries include globally reachable assignments, too.
            (Self::Public, IpAddr::V4(v4)) => !matches!(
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
            (Self::Public, IpAddr::V6(v6)) => {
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

type Failures = dyn Fn(&str, &Error) + Send + Sync;

/// The HTTPS client of a site, over HTTP/2 and HTTP/1.1. A request sends no cookie, follows no redirect, and never goes a
/// second time after a server can have it.
///
/// Clones share 256 connections and the memory of the answers, 256 MiB. When 256 requests wait for a connection, one more
/// fails at once. Make a second client for your own providers, so a slow host that another party selects takes none of
/// their places.
///
/// The client gives the host of each failed request and the cause to the function `failures` of the application, because
/// a library does not print.
///
/// ```
/// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// # let _entered = runtime.enter();
/// # let builder = rsauthnz::auth::Auth::builder("https://app.example", "Example");
/// use rsauthnz_rsnetwork::fetch::Fetch;
///
/// let fetch = Fetch::tokio(None, |host, error| eprintln!("{host}: {error}"))?;
/// let builder = builder.documents(move |url| fetch.document(url));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Fetch<D: Dialer> {
    client: Client<D>,
    budget: Budget,
    failures: Arc<Failures>,
    /// The addresses that a request can reach. The default is [`Egress::Public`].
    pub egress: Egress,
    /// The time from the lookup to the end of the answer. The default is ten seconds.
    pub timeout: Duration,
}

impl<D: Dialer> fmt::Debug for Fetch<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fetch")
            .field("egress", &self.egress)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "tokio")]
impl Fetch<rsnetwork_tokio::client::Dialer> {
    /// The client on the Tokio runtime of its callers, whose I/O and time are enabled. It trusts `trust`, or the roots of the
    /// system, which it reads one time.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    ///
    /// # Errors
    ///
    /// Returns the cause if a root is not valid, or the system gives none.
    pub fn tokio(
        trust: Option<Trust<'_>>,
        failures: impl Fn(&str, &Error) + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let blocking = rsnetwork_tokio::Blocking::new(CONNECTIONS_MAX);
        Self::new(rsnetwork_tokio::client::Dialer::new(blocking, None), trust, failures)
    }
}

#[cfg(all(
    feature = "rsasync",
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl Fetch<rsnetwork_rsasync::client::Dialer<rsasync::movable::UdpSocket>> {
    /// The client on the movable pool of rsasync, as [`Self::tokio`] on Tokio. `service` runs the lookups: give
    /// [`Handle::blocking`](rsasync::runtime::Handle::blocking) of the runtime. Give the runtime the receive buffers of
    /// [`Host::rsasync`](crate::host::Host::rsasync).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::tokio`].
    pub fn rsasync(
        service: &rsasync::blocking::Submitter,
        trust: Option<Trust<'_>>,
        failures: impl Fn(&str, &Error) + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let blocking = rsnetwork_rsasync::Blocking::new(service.clone());
        Self::new(rsnetwork_rsasync::client::Dialer::new(blocking, None), trust, failures)
    }
}

/// One request.
struct Call<'a> {
    method: &'a str,
    url: &'a str,
    fields: Vec<(&'a str, &'a [u8])>,
    body: &'a [u8],
    bytes_max: usize,
    /// Whether an answer with another status than `200` is a failure.
    found: bool,
    /// Whether an address on this computer can have no TLS.
    plain: bool,
}

impl<'a> Call<'a> {
    fn get(url: &'a str) -> Self {
        Self {
            method: "GET",
            url,
            fields: vec![("accept", b"application/json")],
            body: b"",
            bytes_max: ANSWER_BYTES_MAX,
            found: false,
            plain: false,
        }
    }

    fn post(url: &'a str, media: &'a str, body: &'a [u8]) -> Self {
        let mut call = Self::get(url);
        call.fields.push(("content-type", media.as_bytes()));
        Self {
            method: "POST",
            body,
            ..call
        }
    }
}

impl<D: Dialer> Fetch<D> {
    fn new(
        dialer: D,
        trust: Option<Trust<'_>>,
        failures: impl Fn(&str, &Error) + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let system;
        let trust = match trust {
            Some(trust) => trust,
            None => {
                system = Anchors::system()?;
                Trust::System(&system)
            }
        };
        let budget = Budget::new(MEMORY);
        let tls = ClientConfig::new(ClientOptions::new(trust, &[], &budget))?;
        let config = Config {
            pool: Limits {
                connections_max: CONNECTIONS_MAX,
                idle: IDLE,
                lifetime: None,
            },
            ..Config::new(tls, budget.clone())
        };
        Ok(Self {
            client: Client::new(dialer, config, pools::<{ tls::RECORD_BYTES_MAX }>(&budget))?,
            budget,
            failures: Arc::new(failures),
            egress: Egress::Public,
            timeout: Duration::from_secs(10),
        })
    }

    /// The document of an OAuth client at `url`, for [`Builder::documents`](rsauthnz::auth::Builder::documents), or `None`
    /// for a failure.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    pub fn document(&self, url: &str) -> impl Future<Output = Option<DocumentBody>> + use<D> {
        // The future owns the URL, because it outlives the call.
        let (fetch, url) = (self.clone(), url.to_owned());
        async move {
            let call = Call {
                bytes_max: DOCUMENT_BYTES_MAX,
                found: true,
                ..Call::get(&url)
            };
            let (head, bytes) = fetch.send(&call).await.ok()?;
            let mut fields = head.fields().named(b"cache-control");
            let max_age = fields.find_map(|field| cache::max_age(field.value()));
            Some(DocumentBody { bytes, max_age })
        }
    }

    /// The body of a `200` answer at `url`, or `None` for a failure. Use it for the key set of a
    /// [`Builder::platform`](rsauthnz::auth::Builder::platform) and of
    /// [`Builder::workloads`](rsauthnz::auth::Builder::workloads).
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    pub fn get(&self, url: &str) -> impl Future<Output = Option<Vec<u8>>> + use<D> {
        let (fetch, url) = (self.clone(), url.to_owned());
        async move {
            let call = Call {
                found: true,
                ..Call::get(&url)
            };
            Some(fetch.send(&call).await.ok()?.1)
        }
    }

    /// The reply of an identity provider to `request`, for
    /// [`Builder::identity_providers`](rsauthnz::auth::Builder::identity_providers). It has no client certificate, so a
    /// request that needs one refuses with [`FetchError::TlsIdentity`].
    ///
    /// ```
    /// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    /// # let _entered = runtime.enter();
    /// # let dir = std::env::temp_dir().join(format!("rsauthnz-fetch-example-{}", std::process::id()));
    /// # std::fs::create_dir(&dir)?;
    /// # let keys = rsauthnz::custody::FileCustody::open(&dir, rsauthnz::custody::Isolation::User)?;
    /// # let builder = rsauthnz::auth::Auth::builder("https://app.example", "Example");
    /// use rsauthnz::oidc::Config;
    /// use rsauthnz_rsnetwork::fetch::Fetch;
    ///
    /// let fetch = Fetch::tokio(None, |host, error| eprintln!("{host}: {error}"))?;
    /// let github = Config::github("app", "https://app.example/provider/callback/github", "the secret");
    /// let builder = builder.identity_providers(&[github], keys, move |request| Box::pin(fetch.provider(request)))?;
    /// # std::fs::remove_dir_all(&dir)?;
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    pub fn provider<'r>(
        &self,
        request: ProviderRequest<'r>,
    ) -> impl Future<Output = Result<ProviderReply, FetchError>> + use<'r, D> {
        let fetch = self.clone();
        async move {
            let (mut call, authorization, dpop) = match request {
                ProviderRequest::Get(url) => (Call::get(url), None, None),
                ProviderRequest::Post(request) => {
                    request.tls_identity().is_none().ok_or(FetchError::TlsIdentity)?;
                    let call = Call::post(request.url(), "application/x-www-form-urlencoded", request.body());
                    (call, request.authorization(), request.dpop())
                }
                ProviderRequest::UserInfo(request) => (Call::get(request.url()), Some(request.authorization()), None),
                ProviderRequest::Api(api, request) => {
                    let fields = api.fields.iter().map(|(name, value)| (*name, value.as_bytes()));
                    let call = Call {
                        method: api.method,
                        fields: fields.collect(),
                        body: api.body,
                        bytes_max: API_BYTES_MAX,
                        ..Call::get(api.url)
                    };
                    (call, Some(request.authorization(None)?), request.dpop())
                }
            };
            call.fields.extend(authorization.map(|value| ("authorization", value)));
            call.fields.extend(dpop.map(|proof| ("dpop", proof.as_bytes())));
            let (head, body) = fetch.send(&call).await?;
            let fields = head.fields().filter_map(|field| {
                let name = str::from_utf8(field.name()).ok()?.to_ascii_lowercase();
                Some((name, str::from_utf8(field.value()).ok()?))
            });
            let fields: Vec<_> = fields.collect();
            let nonce = fields.iter().find(|(name, _)| name == "dpop-nonce");
            let nonce = nonce.map(|(_, nonce)| (*nonce).to_owned());
            let reply = ProviderReply::new(head.status().code(), body, nonce);
            Ok(reply.with_fields(fields.iter().map(|(name, value)| (&**name, *value))))
        }
    }

    /// The status and the body of the answer to `push`, for
    /// [`Builder::push_events`](rsauthnz::auth::Builder::push_events), or `None` for a failure.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    pub fn push(&self, push: Push) -> impl Future<Output = Option<(u16, Vec<u8>)>> + use<D> {
        let fetch = self.clone();
        async move {
            let mut call = Call::post(&push.address, "application/secevent+jwt", push.token.as_bytes());
            let authorization = push.authorization.as_ref();
            call.fields
                .extend(authorization.map(|value| ("authorization", value.as_bytes())));
            let (head, body) = fetch.send(&call).await.ok()?;
            Some((head.status().code(), body))
        }
    }

    /// The answer of a server of your own to `request`, such as a service behind the site: its status, its fields, and its
    /// body of at most 1 MiB. An address in your network needs [`Egress::Any`]. Only an address on this computer can have
    /// no TLS, such as `http://localhost:3000`.
    ///
    /// Cost class: [`External`](rsauthnz::limits::Class::External).
    ///
    /// # Errors
    ///
    /// The cause of an answer that is not complete. The server can have the request, and the client does not send it again.
    pub fn call(
        &self,
        request: http::Request<Vec<u8>>,
    ) -> impl Future<Output = Result<http::Response<Vec<u8>>, FetchError>> + use<D> {
        let fetch = self.clone();
        async move {
            let url = request.uri().to_string();
            let fields = request.headers().iter();
            let call = Call {
                method: request.method().as_str(),
                fields: fields.map(|(name, value)| (name.as_str(), value.as_bytes())).collect(),
                body: request.body(),
                bytes_max: API_BYTES_MAX,
                plain: true,
                ..Call::get(&url)
            };
            let (head, body) = fetch.send(&call).await?;
            let mut answer = http::Response::builder().status(head.status().code());
            for field in head.fields() {
                answer = answer.header(field.name(), field.value());
            }
            answer.body(body).map_err(|_| FetchError::Transport)
        }
    }

    /// The head and the whole body of the answer to `call`.
    async fn send(&self, call: &Call<'_>) -> Result<(ResponseHead, Vec<u8>), FetchError> {
        let url = Uri::try_from(call.url).unwrap_or_default();
        self.exchange(call, &url).await.map_err(|error| {
            // The path and the query can name a person.
            (self.failures)(url.authority().map_or("", |authority| authority.as_str()), &error);
            match error.kind() {
                Kind::Deadline => FetchError::Deadline,
                Kind::Partial => FetchError::Truncated,
                _ if error == LONG => FetchError::TooLarge,
                _ => FetchError::Transport,
            }
        })
    }

    async fn exchange(&self, call: &Call<'_>, url: &Uri) -> Result<(ResponseHead, Vec<u8>), Error> {
        let (scheme, authority) = match (url.scheme_str(), url.authority()) {
            (Some("https"), Some(authority)) => (Scheme::HTTPS, authority),
            (Some("http"), Some(authority)) if call.plain => (Scheme::HTTP, authority),
            _ => return Err(ADDRESS),
        };
        let target = url.path_and_query().ok_or(ADDRESS)?.to_string();
        let own = [("accept-encoding", &b"identity"[..]), ("user-agent", b"rsauthnz")];
        let fields = call.fields.iter().copied().chain(own);
        let fields = fields.map(|(name, value)| Field::new(name.as_bytes(), value));
        let fields: Vec<_> = fields.collect::<Result<_, _>>().map_err(|_| VALUE)?;
        let request = Request {
            method: Method::new(call.method.as_bytes()).map_err(|_| VALUE)?,
            target: Target::new(target.as_bytes()).map_err(|_| VALUE)?,
            authority: Authority::new(authority.as_str().as_bytes()).map_err(|_| ADDRESS)?,
            fields: &fields,
            length: Some(call.body.len() as u64),
        };
        let allowed = self.egress;
        let egress = |scheme: Scheme<'_>, _: Authority<'_>, addresses: &[SocketAddr]| {
            let mut addresses = addresses.iter().map(SocketAddr::ip);
            addresses.all(|ip| allowed.accepts(ip) && (scheme == Scheme::HTTPS || ip.is_loopback()))
        };
        let rules = Rules {
            redirects_max: 0,
            egress: Some(&egress),
            ..Rules::default()
        };
        // The body goes again only after an HTTP/2 server states that it did not process the request.
        let marks = (Body::Retained, Replay::Never);
        let follow = Follow::new(rules, scheme, &request, marks, &self.budget)?;
        let mut operation = Operation::new(after(D::Tcp::now(), self.timeout), ATTEMPTS_MAX);
        let mut sent = self.client.send(follow, &mut operation).await?;
        if !call.body.is_empty() {
            sent.write(&Lease::from(call.body.to_vec())).await?;
            sent.finish().await?;
        }
        let head = sent.response().await?;
        (!call.found || head.status().code() == 200).ok_or(STATUS)?;
        let plain = |field: Field<'_>| field.value().eq_ignore_ascii_case(b"identity");
        head.fields().named(b"content-encoding").all(plain).ok_or(CODED)?;
        let size = head.length().and_then(|length| usize::try_from(length).ok());
        let size = size.unwrap_or(call.bytes_max).min(call.bytes_max);
        let _charge = self.budget.reserve(size as u64).map_err(|_| FULL)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| FULL)?;
        let mut body = WriteLoan::new(bytes);
        match sent.collect(&mut body).await? {
            Collect::Complete(_) => Ok((head, body.into_inner())),
            Collect::TooLarge { .. } => Err(LONG),
            _ => Err(CUT),
        }
    }
}

#[cfg(test)]
mod tests;
