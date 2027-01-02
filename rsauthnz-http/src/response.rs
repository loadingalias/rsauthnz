//! The responses of the binding. Each one has `Cache-Control: no-store`, except the scripts. A problem body holds only
//! its recovery, its type, the approval that an operation waits for, and the reason of a denial.

use core::fmt;
use std::sync::Arc;

use http::header::{
    CACHE_CONTROL, CONTENT_TYPE, ETAG, HeaderValue, IF_NONE_MATCH, LOCATION, RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::{Request, Response, StatusCode};
use rsauthnz::agent::POLL_INTERVAL;
use rsauthnz::approval::{InstanceId, Waiting};
use rsauthnz::passkey::RelyingParty;
use rsauthnz::transition::{Cause, Recover, Recovery};
use rscrypto::RapidHash64;

use crate::routes::{ANSWER, SESSION, reply, timed};
use crate::{CookieName, Error, Refusal, Site};

/// The `Cache-Control` value of each response of the binding.
pub(crate) const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");

/// The media type of a problem body ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)).
const PROBLEM: HeaderValue = HeaderValue::from_static("application/problem+json");

/// A `200 OK` response with the JSON `body`, such as the options of a ceremony.
#[must_use]
pub fn json(body: Vec<u8>) -> Response<Vec<u8>> {
    response(StatusCode::OK, HeaderValue::from_static("application/json"), body)
}

/// A `200 OK` response with the CBOR `body`, such as the answer of a CLI route.
pub(crate) fn cbor(body: Vec<u8>) -> Response<Vec<u8>> {
    response(StatusCode::OK, HeaderValue::from_static("application/cbor"), body)
}

/// The answer to the finish of an agent whose request no account approved yet ([`Status::Waiting`]): `202 Accepted`,
/// `Retry-After` and the body `{"interval":…}` with the seconds of [`POLL_INTERVAL`].
///
/// [`Status::Waiting`]: rsauthnz::agent::Status::Waiting
#[must_use]
pub fn waiting() -> Response<Vec<u8>> {
    let seconds = POLL_INTERVAL.as_secs();
    let body = format!(r#"{{"interval":{seconds}}}"#).into_bytes();
    let mut response = response(StatusCode::ACCEPTED, HeaderValue::from_static("application/json"), body);
    response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(seconds));
    response
}

/// The path of the document of related origins: `/.well-known/webauthn` ([WebAuthn Level 3, section 5.11]). Serve it
/// with [`related_origins`] at the host of the relying party ID, for a `GET` with no cookie and no redirect.
///
/// [WebAuthn Level 3, section 5.11]: https://www.w3.org/TR/webauthn-3/#sctn-related-origins
pub const RELATED_ORIGINS: &str = "/.well-known/webauthn";

/// The document of related origins of `rp`: a `200 OK` response with the JSON object `{"origins":[...]}`, which holds
/// each related origin of [`RelyingParty::with_related`] in its order. The browser of a related origin fetches it
/// before it accepts the relying party ID of `rp`.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn related_origins(rp: &RelyingParty) -> Response<Vec<u8>> {
    let mut body = br#"{"origins":["#.to_vec();
    for (at, origin) in rp.related().iter().enumerate() {
        if at > 0 {
            body.push(b',');
        }
        // A related origin is `https://`, a domain name in lowercase, and a port: it has no character to escape.
        body.extend_from_slice(&[b"\"", origin.as_bytes(), b"\""].concat());
    }
    body.extend_from_slice(b"]}");
    json(body)
}

/// A script of `browser/`, and the hash of its text for its entity tag.
#[derive(Clone, Copy)]
pub(crate) struct Script(&'static str, u64);

impl Script {
    pub(crate) const fn new(text: &'static str) -> Self {
        Self(text, RapidHash64::hash(text.as_bytes()))
    }

    /// The script, or `304 Not Modified` for a browser that holds this text. `no-cache` lets a browser keep the script,
    /// and makes it ask before each use, so a new version of the server is in use at the next load.
    pub(crate) fn serve<B>(self, request: &Request<B>) -> Response<Vec<u8>> {
        let Self(text, hash) = self;
        let tag = format!("\"{hash:016x}\"");
        // A proxy that compresses the script can put `W/` before the tag.
        let mut tags = request.headers().get_all(IF_NONE_MATCH).iter();
        let mut response = if tags.any(|tags| tags.to_str().is_ok_and(|tags| tags.contains(&tag))) {
            let mut held = Response::new(Vec::new());
            *held.status_mut() = StatusCode::NOT_MODIFIED;
            held
        } else {
            let content_type = HeaderValue::from_static("text/javascript; charset=utf-8");
            response(StatusCode::OK, content_type, text.as_bytes().to_vec())
        };
        let fields = response.headers_mut();
        fields.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        fields.insert(ETAG, HeaderValue::try_from(tag).expect("hexadecimal digits"));
        response
    }
}

/// The browser adapter of `browser/rsauthnz.js`, for a `GET`: a `200 OK` response with `Content-Type: text/javascript`,
/// or `304 Not Modified` for a browser that holds this version. Serve it at a path of the site, and load it with
/// `<script type="module">` or `import`.
#[must_use]
pub fn browser_module<B>(request: &Request<B>) -> Response<Vec<u8>> {
    const { Script::new(include_str!("../browser/rsauthnz.js")) }.serve(request)
}

/// The components of `browser/components.js`, one element for each journey of a person, such as `<rsauthnz-sign-in>`.
/// The response is as for [`browser_module`]. The script imports `./rsauthnz.js`, so serve the two in one directory.
#[must_use]
pub fn browser_components<B>(request: &Request<B>) -> Response<Vec<u8>> {
    const { Script::new(include_str!("../browser/components.js")) }.serve(request)
}

/// A `303 See Other` response to `path`, a path of the site, such as the page after a sign-in.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
///
/// # Errors
///
/// [`Refusal::Redirect`] if `path` does not start with one `/`, or if it has a `\`, a space, or a byte that is not
/// visible ASCII. A browser reads `//host`, `/\host`, and a path with a tab or a line break in it as another host.
pub fn redirect(path: &str) -> Result<Response<Vec<u8>>, Refusal> {
    let local = match path.as_bytes() {
        [b'/', b'/' | b'\\', ..] => false,
        [b'/', ..] => path.bytes().all(|byte| matches!(byte, b'!'..=b'~') && byte != b'\\'),
        _ => false,
    };
    if !local {
        return Err(Refusal::Redirect);
    }
    let location = HeaderValue::try_from(path).map_err(|_| Refusal::Redirect)?;
    let mut response = Response::new(Vec::new());
    *response.status_mut() = StatusCode::SEE_OTHER;
    response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
    response.headers_mut().insert(LOCATION, location);
    Ok(response)
}

/// The base of each problem type: the name of a [`Cause`] follows it. The URI resolves to the documentation of the
/// type, and a client compares it as text and never dereferences it ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)).
/// A refusal with no cause sends no type, which means `about:blank`: no more than its status and its recovery.
pub const TYPES: &str = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/problems.md#";

/// The problem response of `recovery`, such as the recovery of a transition outcome
/// ([`Outcome::recovery`](rsauthnz::transition::Outcome::recovery)):
///
/// | Recovery | Status | Body |
/// | --- | --- | --- |
/// | [`Recovery::Wait`] | `503 Service Unavailable` with `Retry-After: 1` | `{"recovery":"restart"}` |
/// | [`Recovery::Restart`] | `409 Conflict` | `{"recovery":"restart"}` |
/// | [`Recovery::Lookup`] | `500 Internal Server Error` | `{"recovery":"check"}` |
/// | [`Recovery::SignIn`], [`Recovery::Verify`] | `403 Forbidden` | `{"recovery":"verify"}` |
/// | [`Recovery::Forget`] | `410 Gone` | `{"recovery":"forget"}` |
/// | [`Recovery::Refuse`] | `403 Forbidden` | `{"recovery":"refuse"}` |
///
/// Only the server holds the operation of an unknown outcome, so the server looks it up first. Send
/// [`Recovery::Lookup`] only when the outcome stays unknown after that lookup. The client of `check` then loads the
/// current state, such as the account page. It never sends the request again: the first attempt can have committed.
#[must_use]
pub fn problem(recovery: Recovery) -> Response<Vec<u8>> {
    let (status, name) = named(recovery);
    let mut response = response(status, PROBLEM, format!(r#"{{"recovery":"{name}"}}"#).into_bytes());
    if recovery == Recovery::Wait {
        let second = HeaderValue::from_static("1");
        response.headers_mut().insert(RETRY_AFTER, second);
    }
    response
}

/// The status of a recovery, and its name in a problem body.
const fn named(recovery: Recovery) -> (StatusCode, &'static str) {
    match recovery {
        Recovery::Wait => (StatusCode::SERVICE_UNAVAILABLE, "restart"),
        Recovery::Restart => (StatusCode::CONFLICT, "restart"),
        Recovery::Lookup => (StatusCode::INTERNAL_SERVER_ERROR, "check"),
        Recovery::SignIn | Recovery::Verify => (StatusCode::FORBIDDEN, "verify"),
        Recovery::Forget => (StatusCode::GONE, "forget"),
        Recovery::Refuse => (StatusCode::FORBIDDEN, "refuse"),
    }
}

impl Refusal {
    /// The problem response of the refusal: its status, and the body `{"recovery":"refuse"}`.
    ///
    /// | Refusal | Status |
    /// | --- | --- |
    /// | [`Refusal::Method`], [`Refusal::Origin`], [`Refusal::FetchSite`] | `403 Forbidden` |
    /// | [`Refusal::ContentType`] | `415 Unsupported Media Type` |
    /// | [`Refusal::BodyBytes`] | `413 Content Too Large` |
    /// | [`Refusal::Cookie`], [`Refusal::Redirect`], [`Refusal::Backend`] | `400 Bad Request` |
    #[must_use]
    pub fn response(self) -> Response<Vec<u8>> {
        let status = match self {
            Self::Method | Self::Origin | Self::FetchSite => StatusCode::FORBIDDEN,
            Self::ContentType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::BodyBytes => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Cookie | Self::Redirect | Self::Backend => StatusCode::BAD_REQUEST,
        };
        response(status, PROBLEM, br#"{"recovery":"refuse"}"#.to_vec())
    }
}

/// A refused request: its kind, and the error that caused it. `?` gives it from a refusal of a check of the binding, and
/// from each error of rsauthnz with a recovery ([`Recover`]), so a handler returns `Result<Response<Vec<u8>>, Problem>`
/// and converts no error itself. [`Problem::response`] gives the response.
///
/// The response tells the client only the kind. The error is for the log of the server:
/// [`source`](core::error::Error::source) gives it. Each response of a problem, also one of the route set, has its problem
/// in its [extensions](http::Extensions), so one middleware logs them all. A problem holds no byte of the request.
///
/// ```
/// use std::error::Error;
///
/// use http::Response;
/// use rsauthnz::{account, session};
/// use rsauthnz_http::{CookieName, Problem, ProblemKind, Site};
///
/// const SESSION: CookieName = CookieName::new("session").expect("a token");
///
/// /// A sensitive change: `fresh` is the check of the fresh user verification of the session of the request.
/// fn remove(fresh: Result<(), account::Error>) -> Result<Response<Vec<u8>>, Problem> {
///     fresh?;
///     Ok(rsauthnz_http::json(b"{}".to_vec()))
/// }
///
/// let site = Site::new("https://app.example")?;
/// let response = remove(Err(account::Error::Stale)).unwrap_or_else(|problem| problem.response(&site));
/// assert_eq!(response.status(), 403);
/// assert_eq!(response.body(), br#"{"recovery":"verify"}"#);
///
/// // A failed read of the store committed nothing, so the client waits and sends the request again. The log has the cause.
/// let down = std::io::Error::other("the store is down");
/// let response = Problem::from(session::Failure::Store(down)).response(&site);
/// assert_eq!(response.status(), 503);
/// let logged = response.extensions().get::<Problem>().and_then(Error::source);
/// assert_eq!(logged.map(ToString::to_string).as_deref(), Some("a read of the store failed: the store is down"));
///
/// // A session that does not serve clears its cookie and the assertion cookie of the session.
/// let response = Problem::from(ProblemKind::SignedOut(SESSION)).response(&site);
/// let cleared: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
/// assert_eq!(cleared, [
///     "__Host-session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
///     "__Host-assertion=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
/// ]);
/// # Ok::<(), Box<dyn Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Problem {
    kind: ProblemKind,
    waiting: Option<Arc<Waiting>>,
    reason: Option<Arc<str>>,
    source: Option<Arc<dyn core::error::Error + Send + Sync>>,
}

/// What the client of a refused request learns ([`Problem::kind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProblemKind {
    /// A check of the binding refused the request.
    Refusal(Refusal),
    /// An operation refused, with the recovery of the client.
    Recovery(Recovery),
    /// An operation refused with a cause beyond its recovery: the response of the recovery, whose body also names the
    /// problem type of the cause ([`TYPES`]).
    Caused(Recovery, Cause),
    /// The session cookie of this name serves no session: its value is not valid, or its session is unknown, ended, or
    /// reused. The client is signed out, and only the server can clear an `HttpOnly` cookie.
    SignedOut(CookieName),
    /// The application checked the assertion before any effect. Refresh it and send this request once.
    RefreshAssertion,
    /// The `Auth` refused this [`Backend`](crate::Backend) itself: its credential, its key, or its clock. The request of
    /// the client is not the cause, so the response is the one of [`Recovery::Wait`]. Log it, and correct the backend.
    Backend,
    /// A request to a protected resource of the site had no valid credential of an agent: `401 Unauthorized` with the
    /// challenge of RFC 9728, which names the resource metadata of the site, and `invalid_token` when the request had
    /// a bearer token ([`crate::bridge::unauthorized`]).
    Unauthorized {
        /// Whether the request had a bearer token.
        token: bool,
    },
}

impl Problem {
    /// A problem of `kind` that `source` caused. `?` and `From` give each other problem.
    #[must_use]
    pub fn new(kind: ProblemKind, source: impl core::error::Error + Send + Sync + 'static) -> Self {
        Self {
            source: Some(Arc::new(source)),
            ..kind.into()
        }
    }

    /// What the client learns.
    #[must_use]
    pub const fn kind(&self) -> ProblemKind {
        self.kind
    }

    /// The approval that the operation of an agent waits for, or `None`. The response has it. An application that
    /// reaches the owner in another way, such as a chat, sends them to its page.
    #[must_use]
    pub fn waiting(&self) -> Option<&Waiting> {
        self.waiting.as_deref()
    }

    /// The reason that the owner of the agent gave for the denial of its operation, or `None`. The response has it. Give it
    /// to the agent as the words of a person.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The response: [`Refusal::response`] of a refusal, [`problem`] of a recovery, and for [`ProblemKind::SignedOut`] the
    /// response of [`Recovery::SignIn`] that clears the cookie ([`Site::clear_cookie`]) and the assertion cookie.
    /// [`ProblemKind::Unauthorized`] gives `401` with the challenge of the site. The body of an operation that waits for its
    /// approval ([`Self::waiting`]) also has `instance`, `expires` in seconds since the Unix epoch, and `page`. The body of a
    /// denial with a reason ([`Self::reason`]) also has `reason`. The extensions of the response hold the problem.
    #[must_use]
    pub fn response(self, site: &Site) -> Response<Vec<u8>> {
        let mut response = self.kind.response(site);
        let members = || {
            reply(|place| {
                place.object(|out| {
                    if let Some(waiting) = self.waiting() {
                        out.member("instance").str(&waiting.instance.text())?;
                        out.member("expires").u64(waiting.expires.as_secs())?;
                        out.member("page").str(&waiting.page)?;
                    }
                    self.reason().map_or(Ok(()), |reason| out.member("reason").str(reason))
                })
            })
        };
        if (self.waiting.is_some() || self.reason.is_some())
            && let Ok(members) = members()
        {
            let body = response.body_mut();
            body.pop();
            body.push(b',');
            body.extend_from_slice(&members.body()[1..]);
        }
        response.extensions_mut().insert(self);
        response
    }

    /// The problem of the response `response` of a site ([`Self::response`]), for an agent program or a backend, or `None`
    /// for an accepted request and for the response of another server, such as a proxy. [`Self::waiting`] gives the
    /// approval that the operation of an agent waits for, and [`Self::reason`] the reason of a denial. A cause that this
    /// version does not know gives its recovery.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    #[must_use]
    pub fn of(response: &Response<Vec<u8>>) -> Option<Self> {
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            let challenge = response.headers().get(WWW_AUTHENTICATE)?.to_str().ok()?;
            let token = challenge.contains("invalid_token");
            let kind = challenge
                .starts_with("Bearer")
                .then_some(ProblemKind::Unauthorized { token });
            return kind.map(Self::from);
        }
        let names = ["recovery", "type", "instance", "page", "reason"];
        let ([name, kind, instance, page, reason], expires) = timed(response.body(), &ANSWER, names, "expires").ok()?;
        let recovery = [
            Recovery::Restart,
            Recovery::Lookup,
            Recovery::Verify,
            Recovery::Forget,
            Recovery::Refuse,
        ];
        let recovery = recovery
            .into_iter()
            .find(|known| name.as_deref() == Some(named(*known).1))?;
        let cause = kind.as_deref().and_then(|kind| kind.strip_prefix(TYPES));
        let cause = Cause::ALL.into_iter().find(|known| cause == Some(known.name()));
        let waiting = instance.zip(expires).zip(page).and_then(|((instance, expires), page)| {
            let instance = InstanceId::parse(&instance).ok()?;
            Some(Arc::new(Waiting {
                instance,
                expires,
                page,
            }))
        });
        let kind = match (status, cause) {
            (StatusCode::SERVICE_UNAVAILABLE, _) => ProblemKind::Recovery(Recovery::Wait),
            (StatusCode::BAD_REQUEST | StatusCode::UNSUPPORTED_MEDIA_TYPE, _) => ProblemKind::Backend,
            (StatusCode::PAYLOAD_TOO_LARGE, _) => ProblemKind::Refusal(Refusal::BodyBytes),
            (_, Some(cause)) => ProblemKind::Caused(recovery, cause),
            (_, None) => ProblemKind::Recovery(recovery),
        };
        Some(Self {
            waiting,
            reason: reason.map(Arc::from),
            ..kind.into()
        })
    }
}

impl ProblemKind {
    /// The response of [`Problem::response`].
    fn response(self, site: &Site) -> Response<Vec<u8>> {
        match self {
            Self::Refusal(refusal) => refusal.response(),
            Self::Recovery(recovery) => problem(recovery),
            Self::Caused(recovery, cause) => {
                let mut response = problem(recovery);
                let rest = response.body()[1..].to_vec();
                *response.body_mut() = [format!(r#"{{"type":"{TYPES}{}","#, cause.name()).into_bytes(), rest].concat();
                response
            }
            Self::SignedOut(name) => {
                let mut response = problem(Recovery::SignIn);
                site.clear_session(response.headers_mut(), name);
                response
            }
            Self::RefreshAssertion => {
                response(StatusCode::UNAUTHORIZED, PROBLEM, br#"{"recovery":"refresh"}"#.to_vec())
            }
            Self::Backend => problem(Recovery::Wait),
            Self::Unauthorized { token } => crate::bridge::unauthorized(site.metadata.as_deref(), token),
        }
    }
}

impl fmt::Display for ProblemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refusal(refusal) => refusal.fmt(f),
            Self::Recovery(recovery) => write!(f, "the request refuses with the recovery {recovery:?}"),
            Self::Caused(recovery, cause) => {
                write!(
                    f,
                    "the request refuses with the recovery {recovery:?} and the cause {}",
                    cause.name()
                )
            }
            Self::SignedOut(_) => f.write_str("the session cookie serves no session"),
            Self::RefreshAssertion => f.write_str("the session assertion is missing or ended"),
            Self::Backend => f.write_str("the Auth refuses the credential, the key, or the clock of the backend"),
            Self::Unauthorized { .. } => f.write_str("the request has no valid credential of an agent"),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl core::error::Error for Problem {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.source.as_ref().map(|source| &**source as _)
    }
}

impl From<ProblemKind> for Problem {
    fn from(kind: ProblemKind) -> Self {
        Self {
            kind,
            waiting: None,
            reason: None,
            source: None,
        }
    }
}

impl From<Refusal> for Problem {
    fn from(refusal: Refusal) -> Self {
        ProblemKind::Refusal(refusal).into()
    }
}

impl<E: Recover + core::error::Error + Send + Sync + 'static> From<E> for Problem {
    fn from(error: E) -> Self {
        let kind = match (error.recovery(), Recover::cause(&error)) {
            // Only an `Auth` gives it, and its cookie has this name.
            (Recovery::SignIn, _) => ProblemKind::SignedOut(SESSION),
            (recovery, Some(cause)) => ProblemKind::Caused(recovery, cause),
            (recovery, None) => ProblemKind::Recovery(recovery),
        };
        let (waiting, reason) = (error.waiting().cloned().map(Arc::new), error.reason().map(Arc::from));
        Self {
            waiting,
            reason,
            ..Self::new(kind, error)
        }
    }
}

impl Recover for Error {
    /// [`Recovery::Refuse`]: a value of the host refuses, so the same request refuses again until the host changes it.
    fn recovery(&self) -> Recovery {
        Recovery::Refuse
    }
}

/// A response with `status`, `content_type`, and `body`.
pub(crate) fn response(status: StatusCode, content_type: HeaderValue, body: Vec<u8>) -> Response<Vec<u8>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
    response.headers_mut().insert(CONTENT_TYPE, content_type);
    response
}
