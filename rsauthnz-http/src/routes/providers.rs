//! The callback page has no authority. The same-origin request carries the original browser cookies.

use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ORIGIN, REFERRER_POLICY};
use http::{Method, Request, Response, StatusCode};
use rsauthnz::account::{FRESH_MAX, Link, Name};
use rsauthnz::approval::InstanceId;
use rsauthnz::auth::{self, Auth, PROVIDER, ProviderAction, ProviderAnswer};
use rsauthnz::id::Id;
use rsauthnz::oidc::{self, Binding, Callback, Issuer, ResponseMode};
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::Recovery;
use rscodec::base64::Profile::Url;
use rscodec::json;

use super::{Answer, BODY_BYTES_MAX, FIELDS, Routes, client, done, fields_within, problem, refuse, reply};
use crate::response::NO_STORE;
use crate::{CookieName, Error, Problem, Refusal, one};

pub(super) const CALLBACK: &str = "/provider/callback/";
pub(super) const BACKCHANNEL: &str = "/provider/backchannel-logout/";
pub(super) const API: &str = "/provider/api/";

/// The field of a provider call with its approved instance.
const APPROVAL_INSTANCE: &str = "approval-instance";
const LOGIN: CookieName = CookieName::new("provider").expect("a token");

pub(super) fn check_callbacks<S: Store + Journal + Clone>(auth: &Auth<S>) -> Result<(), Error> {
    for issuer in auth.identity_providers() {
        let name = issuer
            .redirect_uri()
            .strip_prefix(auth.relying_party().origin())
            .and_then(|path| path.strip_prefix(CALLBACK))
            .ok_or(Error::Origin)?;
        (!name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        .ok_or(Error::Origin)?;
    }
    Ok(())
}

/// The items of `links`: `{"issuer":…,"subject":…}`.
pub(super) fn identities(items: &mut json::Array<'_>, links: &[Link]) -> Result<(), json::Error> {
    for link in links {
        items.item().object(|item| {
            item.member("issuer").str(link.issuer())?;
            item.member("subject").str(link.subject())
        })?;
    }
    Ok(())
}

pub(super) fn script(bytes: &[u8]) -> Response<Vec<u8>> {
    Response::builder()
        .header(CONTENT_TYPE, "text/javascript; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(bytes.to_vec())
        .expect("fixed headers")
}

/// Only base64url text enters the page. A query or a form cannot add markup.
fn page(data: &[u8]) -> Answer {
    (!data.is_empty() && data.len() <= BODY_BYTES_MAX).ok_or_else(refuse)?;
    let mut text = vec![0; Url.encoded_len(data.len()).ok_or_else(refuse)?];
    Url.encode(data, &mut text).map_err(|_| refuse())?;
    let text = core::str::from_utf8(&text).expect("base64url");
    let body = format!(
        r#"<!doctype html><meta charset="utf-8"><meta name="reply" content="{text}"><title>Sign in</title><body>Checking the provider response.<script type="module" src="/rsauthnz-provider.js"></script></body>"#
    );
    Ok(html(body.into_bytes()))
}

pub(super) fn logged_out() -> Response<Vec<u8>> {
    html(br#"<!doctype html><meta charset="utf-8"><title>Sign out</title><body>Checking the sign-out response.<script type="module" src="/rsauthnz-logout.js"></script></body>"#.to_vec())
}

fn html(body: Vec<u8>) -> Response<Vec<u8>> {
    Response::builder()
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header(REFERRER_POLICY, "no-referrer")
        .header(CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        .body(body).expect("fixed headers")
}

fn login_binding<B>(request: &Request<B>) -> Result<Binding, Problem> {
    LOGIN
        .find(request.headers())?
        .and_then(Binding::parse)
        .ok_or_else(refuse)
}

fn fields<const N: usize>(body: &[u8], names: [&str; N]) -> Result<[String; N], Problem> {
    let limits = rscodec::json::Limits {
        string_bytes_max: u32::try_from(oidc::CONFIG_BYTES_MAX).expect("the address limit fits u32"),
        ..FIELDS
    };
    fields_within(body, &limits, names)
}

fn fedcm_options(options: &oidc::FedCm) -> Answer {
    reply(|place| {
        place.object(|out| {
            out.member("configURL").str(&options.config_url)?;
            out.member("clientId").str(&options.client_id)?;
            out.member("params").object(|params| {
                params.member("nonce").str(&options.nonce)?;
                params.member("max_age").u64(FRESH_MAX.as_secs())
            })
        })
    })
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// The issuer with the callback `/provider/callback/{name}`.
    fn issuer_at(&self, name: &str) -> Option<&Issuer> {
        let mut issuers = self.auth.identity_providers().iter();
        issuers.find(|issuer| {
            let path = issuer.redirect_uri().strip_prefix(self.auth.relying_party().origin());
            path.and_then(|path| path.strip_prefix(CALLBACK)) == Some(name)
        })
    }

    /// The call of an agent to the API of a provider of its owner: `/provider/api/{name}/{path}?{query}`. The host of
    /// the call comes only from the registration of the issuer.
    pub(super) async fn provider_api<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let target = request
            .uri()
            .path_and_query()
            .and_then(|uri| uri.as_str().strip_prefix(API));
        let (name, target) = target.and_then(|target| target.split_once('/')).ok_or_else(refuse)?;
        let issuer = self.issuer_at(name).ok_or_else(refuse)?;
        let url = format!("{}/{target}", issuer.api_origin().ok_or_else(refuse)?);
        let (method, body) = (request.method().as_str(), request.body().as_ref());
        (body.len() <= oidc::API_BYTES_MAX).ok_or(Refusal::BodyBytes)?;
        let action = Id::new(PROVIDER, method).map_err(|_| refuse())?;
        let resource = Id::new(PROVIDER, issuer.id()).map_err(|_| refuse())?;
        let scope = self.agent_limited(request, &action, &resource).await?;
        let fields = request.headers().iter();
        let fields: Vec<_> = fields
            .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)))
            .collect();
        let approval = fields.iter().find(|(name, _)| *name == APPROVAL_INSTANCE);
        let approval = approval.map(|(_, id)| InstanceId::parse(id)).transpose()?;
        let call = oidc::ApiCall {
            method,
            url: &url,
            fields: &fields,
            body,
        };
        let answer = self.auth.provider_call(scope, &call, approval.as_ref()).await;
        let reply = match answer.map_err(problem)? {
            ProviderAnswer::Reply(reply) => reply,
            ProviderAnswer::Approval(instance) => {
                let mut response = self.asked(&instance)?;
                *response.status_mut() = StatusCode::ACCEPTED;
                return Ok(response);
            }
        };
        let status = reply.status();
        // RFC 9209: the status is an answer of the provider, not a refusal of the site.
        let mut response = Response::builder()
            .status(status)
            .header(CACHE_CONTROL, NO_STORE)
            .header("proxy-status", format!("rsauthnz; received-status={status}"));
        for (name, value) in reply.fields() {
            response = response.header(name, value);
        }
        let response = response.body(reply.into_body());
        response.map_err(|_| Problem::Recovery(Recovery::Lookup))
    }

    pub(super) async fn provider_sign_out<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        (request.method() == Method::POST && request.uri().query().is_none()).ok_or_else(refuse)?;
        (self.site.json_change(request, BODY_BYTES_MAX)? == b"{}").ok_or_else(refuse)?;
        let (access, _) = self.session(request).await?;
        let logout = self.auth.provider_sign_out(&access).await.map_err(problem)?;
        let mut response = reply(|place| {
            place.object(|out| {
                out.member("endpoint").str(&logout.endpoint)?;
                out.member("id_token_hint").str(logout.id_token_hint())?;
                out.member("client_id").str(&logout.client_id)?;
                out.member("post_logout_redirect_uri")
                    .str(&logout.post_logout_redirect_uri)?;
                out.member("state").str(&logout.state)
            })
        })?;
        self.site.clear_session(response.headers_mut(), super::SESSION);
        Ok(response)
    }

    pub(super) async fn backchannel_logout<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Response<Vec<u8>> {
        let name = request
            .uri()
            .path()
            .strip_prefix(BACKCHANNEL)
            .expect("the route prefix");
        let issuer = self.issuer_at(name);
        let mut response = Response::new(Vec::new());
        response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
        if request.method() == Method::POST
            && request.uri().query().is_none()
            && one(request.headers(), CONTENT_TYPE).is_some_and(|value| value == "application/x-www-form-urlencoded")
            && let Some(issuer) = issuer
            && self
                .auth
                .backchannel_logout(issuer.id(), request.body().as_ref())
                .await
                .is_ok()
        {
            return response;
        }
        *response.status_mut() = StatusCode::BAD_REQUEST;
        response
    }

    pub(super) async fn provider_start<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        (request.method() == Method::POST).ok_or_else(refuse)?;
        let body = self.site.json_change(request, BODY_BYTES_MAX)?;
        let (name, access, scopes);
        let (issuer, action) = match request.uri().path() {
            "/provider/sign-up" => {
                let [issuer, value] = fields(body, ["issuer", "name"])?;
                name = Name::new(&value)?;
                (issuer, ProviderAction::SignUp(&name))
            }
            "/provider/link" => {
                let [issuer] = fields(body, ["issuer"])?;
                (access, _) = self.session(request).await?;
                (issuer, ProviderAction::Link(&access))
            }
            "/provider/connect" => {
                let [issuer] = fields(body, ["issuer"])?;
                let mut issuers = self.auth.identity_providers().iter();
                let known = issuers.find(|known| *known.id() == *issuer).ok_or_else(refuse)?;
                scopes = known.api_scopes().collect::<Vec<_>>();
                (issuer, ProviderAction::Api(&scopes))
            }
            _ => {
                let [issuer] = fields(body, ["issuer"])?;
                if request.uri().path() == "/provider/fedcm/options" {
                    match self.auth.fedcm_start(&issuer).await {
                        Ok((binding, options)) => {
                            return self.with_binding(fedcm_options(&options)?, &binding);
                        }
                        Err(auth::Error::Provider(oidc::Error::FedCmUnavailable)) => {}
                        Err(error) => return Err(problem(error)),
                    }
                }
                (issuer, ProviderAction::SignIn)
            }
        };
        let start = self.auth.provider_start(&issuer, action).await.map_err(problem)?;
        let response = reply(|place| place.object(|object| object.member("address").str(&start.address)))?;
        self.with_binding(response, &start.binding)
    }

    fn with_binding(&self, mut response: Response<Vec<u8>>, binding: &Binding) -> Answer {
        let cookie = binding.encode().ok_or_else(refuse)?;
        self.site
            .set_cookie(response.headers_mut(), LOGIN, cookie.as_bytes(), oidc::LOGIN_LIFETIME)
            .map_err(|_| refuse())?;
        Ok(response)
    }

    pub(super) async fn fedcm_finish<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        (request.method() == Method::POST && request.uri().query().is_none()).ok_or_else(refuse)?;
        self.site.check_change(request)?;
        let media = one(request.headers(), CONTENT_TYPE).ok_or_else(refuse)?;
        let body = request.body().as_ref();
        (media == "application/jwt" && (1..=BODY_BYTES_MAX).contains(&body.len())).ok_or_else(refuse)?;
        let token = core::str::from_utf8(body).map_err(|_| refuse())?;
        let binding = login_binding(request)?;
        let current = super::SESSION.session(request.headers())?;
        let opened = self
            .auth
            .fedcm_finish(token, &binding, current.as_ref(), client(request))
            .await
            .map_err(problem)?;
        let mut response = self.with_session(&opened.session)?;
        self.site.clear_cookie(response.headers_mut(), LOGIN);
        Ok(response)
    }

    pub(super) async fn provider_callback<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let name = request.uri().path().strip_prefix(CALLBACK);
        let issuer = name.and_then(|name| self.issuer_at(name)).ok_or_else(refuse)?;
        let mode = issuer.response_mode();
        if request.method() == Method::GET && mode == ResponseMode::Query {
            return page(request.uri().query().ok_or_else(refuse)?.as_bytes());
        }
        (request.method() == Method::POST && request.uri().query().is_none()).ok_or_else(refuse)?;
        let media = one(request.headers(), CONTENT_TYPE).ok_or_else(refuse)?;
        let body = request.body().as_ref();
        if media == "application/x-www-form-urlencoded" && mode == ResponseMode::FormPost {
            let source = one(request.headers(), ORIGIN)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(refuse)?;
            issuer
                .authorization_origin(source, self.auth.now())
                .ok_or_else(refuse)?;
            return page(body);
        }
        self.site.check_change(request)?;
        (media == "application/octet-stream" && body.len() <= BODY_BYTES_MAX).ok_or_else(refuse)?;
        let binding = login_binding(request)?;
        let callback = match mode {
            ResponseMode::Query => Callback::Query(core::str::from_utf8(body).map_err(|_| refuse())?),
            ResponseMode::FormPost => Callback::Form(body),
        };
        let current = super::SESSION.session(request.headers())?;
        let opened = self
            .auth
            .provider_finish(
                issuer.redirect_uri(),
                callback,
                &binding,
                current.as_ref(),
                client(request),
            )
            .await
            .map_err(problem)?;
        let mut response = match opened {
            Some(opened) => self.with_session(&opened.session)?,
            None => done(),
        };
        self.site.clear_cookie(response.headers_mut(), LOGIN);
        Ok(response)
    }

    pub(super) async fn provider_links<B>(&self, request: &Request<B>) -> Answer {
        let (_, account) = self.session(request).await?;
        let links = self.auth.provider_links(&account).await.map_err(problem)?;
        reply(|place| place.object(|object| object.member("links").array(|items| identities(items, &links))))
    }

    pub(super) async fn unlink_provider<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        (request.method() == Method::POST).ok_or_else(refuse)?;
        let [issuer, subject] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["issuer", "subject"])?;
        let (access, account) = self.session(request).await?;
        let links = self.auth.provider_links(&account).await.map_err(problem)?;
        let link = links
            .iter()
            .find(|link| link.issuer() == &*issuer && link.subject() == &*subject)
            .ok_or_else(refuse)?;
        self.auth.unlink_provider(&access, link).await.map_err(problem)?;
        Ok(done())
    }
}
