//! The route set of an [`Auth`]: the passkey sign-up and sign-in, the sign-out, and the sessions of the account.
//!
//! | Route | Body | Answer |
//! | --- | --- | --- |
//! | `GET /rsauthnz.js` | | The browser adapter ([`browser_module`]) |
//! | `POST /sign-up/options` | `{"name":…}` | The creation options of a new account with the name |
//! | `POST /sign-up/finish` | `credential.toJSON()` | `{}` after the commit of the first passkey |
//! | `POST /sign-in/options` | `{}` | The request options, or `503` with `Retry-After` just after a start of the store |
//! | `POST /sign-in/finish` | `credential.toJSON()` | `{}` and the session cookie, only after the commit |
//! | `POST /sign-out` | `{}` | `{}`, and the cookie ends |
//! | `GET /session` | | `{"rpId":…,"userId":…,"name":…,"displayName":…}` of the session |
//! | `GET /sessions` | | `{"sessions":[{"key":…,"current":…,"started":…}]}`: the sessions of the account |
//! | `POST /sessions/revoke` | `{"key":…}` | `{}`: the session ends. Another session needs a fresh user verification |
//! | `POST /sessions/renew` | `{}` | `{}` and the cookie of the next identifier |
//!
//! Each other path gets `404`. A state change passes the checks of [`Site::check_change`], and a body has at most
//! [`BODY_BYTES_MAX`] bytes. The session cookie is `__Host-session`. A refusal has the problem response of its
//! recovery ([`Problem`]): an overload gives `503`, and a session that does not serve clears its cookie.

use http::{Method, Request, Response, StatusCode};
use rsauthnz::account::{Account, Name};
use rsauthnz::auth::{self, Auth};
use rsauthnz::passkey::{self, Assertion};
use rsauthnz::session::{Access, Issued};
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::Recovery;
use rscodec::base64::Profile::Url;
use rscodec::json::{self, Profile::Rfc8259, Slot};

use crate::{CookieName, Error, Problem, Site, browser_module, json as json_reply};

/// The most bytes of a request body: a registration response with an RSA key fits.
pub const BODY_BYTES_MAX: usize = 16 * 1024;

/// The session cookie of the route set: `__Host-session`.
pub const SESSION: CookieName = CookieName::new("session").expect("a token");

/// The limits of a JSON body of a route: one object of string members.
const FIELDS: json::Limits = json::Limits {
    input_bytes_max: 4 * 1024,
    depth_max: 1,
    string_bytes_max: 1024,
    members_max: 8,
    elements_max: 0,
    number_digits_max: 1,
};

/// The route set of an [`Auth`] on `http` 1.x values. A clone serves the same `Auth`.
#[derive(Clone, Debug)]
pub struct Routes<S> {
    auth: Auth<S>,
    site: Site,
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// The routes of `auth`, at the origin of its relying party, with cookies of `SameSite=Lax`.
    ///
    /// # Errors
    ///
    /// [`Error::Origin`] if the origin of `auth` is not one that [`Site::new`] takes.
    pub fn new(auth: Auth<S>) -> Result<Self, Error> {
        let site = Site::new(auth.relying_party().origin())?;
        Ok(Self { auth, site })
    }

    /// The routes with the site `site`, such as one with `SameSite=Strict` cookies.
    #[must_use]
    pub fn with_site(mut self, site: Site) -> Self {
        self.site = site;
        self
    }

    /// The `Auth` of the routes, for a route of the application.
    #[must_use]
    pub const fn auth(&self) -> &Auth<S> {
        &self.auth
    }

    /// The site of the routes.
    #[must_use]
    pub const fn site(&self) -> &Site {
        &self.site
    }

    /// The response to `request`, whose body the framework read within its body limit.
    ///
    /// Cost class: [`Mutate`](rsauthnz::limits::Class::Mutate). The operation of the route.
    pub async fn serve<B: AsRef<[u8]>>(&self, request: Request<B>) -> Response<Vec<u8>> {
        let get = request.method() == Method::GET;
        let served = match request.uri().path() {
            "/rsauthnz.js" if get => Ok(browser_module()),
            "/sign-up/options" => self.sign_up_options(&request).await,
            "/sign-up/finish" => self.sign_up(&request).await,
            "/sign-in/options" => self.sign_in_options(&request),
            "/sign-in/finish" => self.sign_in(&request).await,
            "/sign-out" => self.sign_out(&request).await,
            "/session" if get => self.account(&request).await,
            "/sessions" if get => self.sessions(&request).await,
            "/sessions/revoke" => self.revoke(&request).await,
            "/sessions/renew" => self.renew(&request).await,
            _ => {
                let mut response = Response::new(Vec::new());
                *response.status_mut() = StatusCode::NOT_FOUND;
                return response;
            }
        };
        served.unwrap_or_else(|problem| problem.response(&self.site))
    }

    /// The session of `request` and its account, for a route of the application. A request with no session cookie
    /// refuses. A cookie that serves no session gives [`Problem::SignedOut`], whose response clears it.
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). The reads of [`Auth::session`].
    ///
    /// # Errors
    ///
    /// The [`Problem`] of the refusal.
    pub async fn session<B>(&self, request: &Request<B>) -> Result<(Access, Account), Problem> {
        let identifier = match SESSION.session(request.headers()) {
            Ok(Some(identifier)) => identifier,
            Ok(None) => return Err(Problem::Recovery(Recovery::Refuse)),
            Err(_) => return Err(Problem::SignedOut(SESSION)),
        };
        self.auth.session(&identifier).await.map_err(problem)
    }

    async fn sign_up_options<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let name = field(self.site.json_change(request, BODY_BYTES_MAX)?, "name")?;
        let options = self.auth.sign_up_options(&Name::new(&name)?).await.map_err(problem)?;
        Ok(json_reply(options))
    }

    async fn sign_up<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let response = passkey::Response::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        self.auth.sign_up(&response).await.map_err(problem)?;
        Ok(json_reply(b"{}".to_vec()))
    }

    fn sign_in_options<B>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        self.site.check_change(request)?;
        Ok(json_reply(self.auth.sign_in_options().map_err(problem)?))
    }

    /// A sign-in, which replaces the session of the request.
    async fn sign_in<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let assertion = Assertion::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let replaces = self.session(request).await.ok().map(|(access, _)| access);
        let opened = self.auth.sign_in(assertion, replaces.as_ref()).await.map_err(problem)?;
        self.with_session(&opened.session)
    }

    async fn sign_out<B>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        self.site.check_change(request)?;
        let (access, _) = self.session(request).await?;
        self.auth.sign_out(&access).await.map_err(problem)?;
        let mut response = json_reply(b"{}".to_vec());
        self.site.clear_cookie(response.headers_mut(), SESSION);
        Ok(response)
    }

    async fn account<B>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let (_, account) = self.session(request).await?;
        let rp_id = self.auth.relying_party().id();
        reply(|place| {
            place.object(|object| {
                object.member("rpId").str(rp_id)?;
                object.member("userId").base64url(&account.handle().to_bytes())?;
                object.member("name").str(account.name().as_str())?;
                object.member("displayName").str(account.display_name())
            })
        })
    }

    async fn sessions<B>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let (access, _) = self.session(request).await?;
        let page = self.auth.list(&access).await.map_err(problem)?;
        reply(|place| {
            place.object(|object| {
                object.member("sessions").array(|items| {
                    for session in &page.sessions {
                        items.item().object(|item| {
                            item.member("key").base64url(session.key().as_bytes())?;
                            item.member("current").bool(session.key() == access.session().key())?;
                            item.member("started").u64(session.started().as_secs())
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }

    async fn revoke<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let key = field(self.site.json_change(request, BODY_BYTES_MAX)?, "key")?;
        let mut bytes = vec![0; Url.decoded_len(key.as_bytes()).map_err(|_| refuse())?];
        Url.decode(key.as_bytes(), &mut bytes).map_err(|_| refuse())?;
        let (access, _) = self.session(request).await?;
        self.auth.revoke(&access, &bytes).await.map_err(problem)?;
        let mut response = json_reply(b"{}".to_vec());
        if access.session().key().as_bytes() == bytes {
            self.site.clear_cookie(response.headers_mut(), SESSION);
        }
        Ok(response)
    }

    async fn renew<B>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        self.site.check_change(request)?;
        let (access, _) = self.session(request).await?;
        let issued = self.auth.renew(&access).await.map_err(problem)?;
        self.with_session(&issued)
    }

    /// The answer `{}` with the cookie of the session `issued`. A commit gave it, so a refused cookie gives
    /// [`Recovery::Lookup`]: the client loads the current state, and never sends the request again.
    fn with_session(&self, issued: &Issued) -> Result<Response<Vec<u8>>, Problem> {
        let mut response = json_reply(b"{}".to_vec());
        self.site
            .set_session(
                response.headers_mut(),
                SESSION,
                issued.identifier(),
                issued.max_age(self.auth.now()),
            )
            .map_err(|_| Problem::Recovery(Recovery::Lookup))?;
        Ok(response)
    }
}

/// The problem of a refusal of an [`Auth`], for a route of the application: [`Problem::Busy`] for an overload and an
/// early sign-in, [`Problem::SignedOut`] with [`SESSION`] for a session that does not serve, and else the recovery of
/// the error.
pub fn problem<E>(error: auth::Error<E>) -> Problem {
    match error {
        auth::Error::Overload | auth::Error::Early(_) => Problem::Busy,
        auth::Error::SignedOut => Problem::SignedOut(SESSION),
        error => Problem::from(error),
    }
}

const fn refuse() -> Problem {
    Problem::Recovery(Recovery::Refuse)
}

/// The string member `name` of the JSON object `body`. A missing member refuses.
fn field(body: &[u8], name: &str) -> Result<Box<str>, Problem> {
    let mut scratch = [Slot::EMPTY; 1 + FIELDS.members_max as usize];
    let found = json::read(body, &FIELDS, Rfc8259, &mut scratch, |reader| {
        let mut found = None;
        let mut members = reader.value().members()?;
        while let Some((key, value)) = members.next()? {
            if key == name {
                let mut buffer = [0; FIELDS.string_bytes_max as usize];
                found = Some(Box::from(value.str()?.decode(&mut buffer)?));
            }
        }
        Ok(found)
    });
    found.map_err(|_| refuse())?.ok_or_else(refuse)
}

/// A JSON answer that `value` writes. A route writes it after its commit, so a refused write gives
/// [`Recovery::Lookup`].
fn reply(value: impl FnOnce(json::Place<'_>) -> Result<(), json::Error>) -> Result<Response<Vec<u8>>, Problem> {
    let mut out = vec![0; 64 * 1024];
    let len = json::write(&mut out, value).map_err(|_| Problem::Recovery(Recovery::Lookup))?;
    out.truncate(len);
    Ok(json_reply(out))
}
