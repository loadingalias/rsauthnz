//! The agent routes of the route set: the enrollment of an agent, its pairing, the approval of its owner, the grants,
//! the agent credentials, and the bearer bridge for OAuth clients. A machine route takes the body of [`machine_json`]
//! and no session. A browser route takes the session of the person.

use core::num::NonZeroU64;
use core::time::Duration;

use http::{Request, Response};
use rsauthnz::agent::{Child, ChildEnd, Enrollment, Finish, FirstGrant, KEY_BYTES, Pairing, Rotation, Route, UserCode};
use rsauthnz::auth;
use rsauthnz::authz::Granted;
use rsauthnz::bridge;
use rsauthnz::grant::{self, Ack, Allowance, Approval, Budget, Draft, Permission, Spent, Window};
use rsauthnz::id::{Action, Id, Kind, Resource};
use rsauthnz::jose::dpop::{self, Proof};
use rsauthnz::limits::SignatureBudget;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::Recovery;
use rsauthnz::{cose, credential, httpsig};
use rscodec::json::{self, Profile::Rfc8259, Slot};

use super::{BODY_BYTES_MAX, Routes, base64url, done, fields, fields_within, problem, refuse, reply};
use crate::bridge::{
    RESOURCE_METADATA, SERVER_METADATA, authorization, bearer_token, dpop_proof, dpop_token, token, token_body,
    token_error,
};
use crate::{Problem, json as json_reply, machine_json, verify_signature, waiting};

/// The path of the approval page of an agent, which the application serves: the agent opens it with its user code.
pub const AGENT_PAGE: &str = "/agent";

/// The path of the consent page of the bearer bridge, which the application serves: the authorization endpoint of the
/// bridge (RFC 8414). An OAuth client sends the browser there with its request in the query.
pub const CONSENT_PAGE: &str = "/oauth/authorize";

/// The path of the token endpoint of the bearer bridge.
pub const TOKEN: &str = "/oauth/token";

/// The path of the introspection endpoint of the bearer bridge (RFC 7662): `/oauth/introspect`.
pub const INTROSPECT: &str = "/oauth/introspect";

/// The limits of the JSON body of a grant, an approval, or an enrollment request: one object of members, with an array of
/// permission objects, each with an object of its budget. A string, such as the token of a hosted agent, fills at most
/// the body.
#[expect(clippy::cast_possible_truncation, reason = "BODY_BYTES_MAX (16 KiB) fits in a u32")]
const GRANT: json::Limits = json::Limits {
    input_bytes_max: BODY_BYTES_MAX as u32,
    depth_max: 4,
    string_bytes_max: BODY_BYTES_MAX as u32,
    members_max: 8,
    elements_max: 64,
    number_digits_max: 20,
};

/// The body of a grant, an approval, a grant request, or the enrollment of a child: the agent, the query of the
/// request, or the grant request, the deadline in seconds since the Unix epoch, the permissions, the allowance, for a
/// grant request of an agent the reason, the nonce, and the proof, and for a child its key and its name.
pub(super) struct GrantBody {
    pub(super) code: Option<Box<str>>,
    pub(super) account: Option<Box<str>>,
    pub(super) agent: Option<Box<str>>,
    pub(super) query: Option<Box<str>>,
    pub(super) request: Option<Box<str>>,
    pub(super) reason: Option<Box<str>>,
    pub(super) nonce: Option<Box<str>>,
    pub(super) proof: Option<Box<str>>,
    pub(super) key: Option<Box<str>>,
    pub(super) name: Option<Box<str>>,
    pub(super) deadline: Option<Duration>,
    pub(super) permissions: Vec<Permission>,
    pub(super) allowance: Option<Allowance>,
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// The scope of the request of an agent for `action` on `resource`, for a route of the application: an HTTP message
    /// signature of an enrolled agent, or the token of a client of the bridge, for the audience of the site. A token
    /// comes as a bearer token, or with the `DPoP` scheme and a DPoP proof of the key that binds it (RFC 9449), which
    /// the check takes for the method of the request and the origin of the site with the path. The replay insert of a
    /// signature or a proof comes first. Call it before the work of the route, also before an effect outside the
    /// store.
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). The checks of the signature, the token, or the proof,
    /// the replay insert, and the reads of the grant.
    ///
    /// # Errors
    ///
    /// [`Problem::Unauthorized`] for a request with no signature and no token, with a token that does not verify, or
    /// with a DPoP proof that refuses or a token that binds another key: its response names the resource metadata of
    /// the site. [`Problem::Busy`] if the store has no room for the record of a proof now. The [`Problem`] of each
    /// other refusal.
    pub async fn agent<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
        action: &Id<Action>,
        resource: &Id<Resource>,
    ) -> Result<Granted, Problem> {
        if let Some(token) = dpop_token(request) {
            // The URI of the request is the origin of the site and the path: a proxy can change the authority.
            let uri = format!("{}{}", self.auth.relying_party().origin(), request.uri().path());
            let mut budget = SignatureBudget::new(&self.auth.limits());
            let method = request.method().as_str();
            let proof = dpop_proof(request)
                .ok_or(dpop::Error::Malformed)
                .and_then(|text| Proof::check(text, method, &uri, Some(token), self.auth.now(), &mut budget));
            let proof = proof.map_err(|_| Problem::Unauthorized { token: true })?;
            let checked = self.auth.dpop_agent(token, &proof, action, resource).await;
            return checked.map_err(|error| match error {
                auth::Error::Bridge(bridge::Error::ProofBusy) => Problem::Busy,
                auth::Error::Bridge(_) | auth::Error::NoBridge => Problem::Unauthorized { token: true },
                error => problem(error),
            });
        }
        if let Some(bearer) = bearer_token(request) {
            let checked = self.auth.bearer_agent(bearer, action, resource).await;
            return checked.map_err(|error| match error {
                auth::Error::Bridge(_) | auth::Error::NoBridge => Problem::Unauthorized { token: true },
                error => problem(error),
            });
        }
        if !request.headers().contains_key("signature") {
            return Err(Problem::Unauthorized { token: false });
        }
        let verify = |profile: &httpsig::Profile| verify_signature(profile, request, self.auth.now());
        let checked = match verify(&*self.auth.signatures().map_err(problem)?) {
            // An unknown issuer key can be the key of a rotation that this server did not load yet.
            Err(httpsig::Error::Credential(credential::Error::Cose(cose::Error::KeyId)))
                if self.auth.reload_issuer().await.map_err(problem)? =>
            {
                verify(&*self.auth.signatures().map_err(problem)?)?
            }
            checked => checked?,
        };
        self.auth.signed_agent(checked, action, resource).await.map_err(problem)
    }

    /// A new enrollment request of a local agent: the device authorization response.
    pub(super) async fn agent_enroll<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let body = machine_json(request, BODY_BYTES_MAX)?;
        let enrollment = Enrollment::parse(body)?;
        let asked = grant_body(body)?;
        let grant = match (asked.deadline, asked.reason) {
            (None, None) if asked.permissions.is_empty() => None,
            (Some(deadline), Some(reason)) => Some(FirstGrant {
                audiences: vec![auth::audience()],
                permissions: asked.permissions,
                deadline,
                reason: reason.into(),
            }),
            _ => return Err(refuse()),
        };
        let enrolled = self.auth.agent_enroll(&enrollment, grant.as_ref()).await;
        let (started, device) = enrolled.map_err(problem)?;
        let page = format!("{}{AGENT_PAGE}", self.auth.relying_party().origin());
        Ok(json_reply(started.json(&device, &page)))
    }

    /// The pairing of an agent with the code of its owner: the identity after its commit.
    pub(super) async fn agent_pair<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let pairing = Pairing::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let identity = self.auth.agent_pair(&pairing).await.map_err(problem)?;
        Ok(json_reply(identity.json()))
    }

    /// The identity of a pairing after a lost reply: the same body as the pairing.
    pub(super) async fn agent_paired<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let pairing = Pairing::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let identity = self.auth.agent_paired(&pairing).await.map_err(problem)?;
        Ok(json_reply(identity.json()))
    }

    /// A new pairing code of the account, with a fresh user verification: `{}`, or `{"deadline","permissions"}` for the
    /// first grant of the agent that pairs with it.
    pub(super) async fn agent_offer<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let body = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let (access, _) = self.session(request).await?;
        let audiences = [auth::audience()];
        let grant = first(&body, &audiences);
        let code = self.auth.agent_offer(&access, grant.as_ref()).await.map_err(problem)?;
        reply(|place| place.object(|out| out.member("code").str(code.as_str())))
    }

    /// The finish of an enrollment request: `202` while it waits, and `{}` after the commit of the agent identity.
    pub(super) async fn agent_finish<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let finish = Finish::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let finished = self.auth.agent_finish(&finish).await.map_err(problem)?;
        Ok(if finished { done() } else { waiting() })
    }

    /// The rotation of the key of an agent.
    pub(super) async fn agent_rotate<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let rotation = Rotation::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        self.auth.agent_rotate(&rotation).await.map_err(problem)?;
        Ok(done())
    }

    /// The credential of an agent under its grant.
    pub(super) async fn agent_credential<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let body = grant::Body::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let released = self.auth.agent_credential(&body).await.map_err(problem)?;
        Ok(json_reply(released.json()))
    }

    /// The enrollment request of a user code, for the review of the account of the session.
    pub(super) async fn agent_request<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let [code] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["code"])?;
        let code = UserCode::parse(&code)?;
        let (access, account) = self.session(request).await?;
        let shown = self.auth.agent_request(&access, &code).await.map_err(problem)?;
        reply(|place| {
            place.object(|out| {
                out.member("agent").str(&shown.agent.to_string())?;
                match &shown.workload {
                    Some(workload) => out.member("workload").object(|item| {
                        item.member("issuer").str(workload.issuer())?;
                        item.member("subject").str(workload.subject())
                    })?,
                    None => out.member("workload").null()?,
                }
                out.member("name").str(&shown.name)?;
                out.member("fingerprint").base64url(&shown.fingerprint)?;
                out.member("route").str(route(shown.route()))?;
                out.member("loopback").bool(shown.loopback.is_some())?;
                out.member("approved").bool(shown.approved)?;
                out.member("created").u64(shown.created.as_secs())?;
                out.member("ends").u64(shown.ends.as_secs())?;
                out.member("account").str(account.name().as_str())?;
                out.member("accountId").str(&account.account().to_string())?;
                let Some(grant) = &shown.grant else {
                    return out.member("grant").null();
                };
                out.member("grant").object(|out| {
                    out.member("reason").str(&grant.reason)?;
                    out.member("deadline").u64(grant.deadline.as_secs())?;
                    out.member("permissions")
                        .array(|items| permissions(items, &grant.permissions))
                })
            })
        })
    }

    /// The end of an enrollment request that the person declines.
    pub(super) async fn agent_decline<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let [code] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["code"])?;
        let code = UserCode::parse(&code)?;
        let (access, _) = self.session(request).await?;
        self.auth.agent_decline(&access, &code).await.map_err(problem)?;
        Ok(done())
    }

    /// The approval of an enrollment request by the account that the person reviewed (`accountId`).
    pub(super) async fn agent_approve<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let body = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let code = UserCode::parse(body.code.as_deref().ok_or_else(refuse)?)?;
        let reviewed = body.account.as_deref().ok_or_else(refuse)?;
        let (access, account) = self.session(request).await?;
        (account.account().to_string() == reviewed).ok_or(Problem::Recovery(Recovery::Restart))?;
        let audiences = [auth::audience()];
        let grant = first(&body, &audiences);
        match self
            .auth
            .agent_approve(&access, &code, grant.as_ref())
            .await
            .map_err(problem)?
        {
            None => Ok(done()),
            Some(redirect) => reply(|place| place.object(|out| out.member("redirect").str(&redirect))),
        }
    }

    /// The end of an agent of the account and of each of its grants.
    pub(super) async fn revoke_agent<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let [agent] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["agent"])?;
        let agent = id(&agent)?;
        let (access, _) = self.session(request).await?;
        acked(self.auth.revoke_agent(&access, &agent).await.map_err(problem)?)
    }

    /// The one stop of the account: each of its agents and each of their grants end in one commit.
    pub(super) async fn stop_agents<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        self.site.json_change(request, BODY_BYTES_MAX)?;
        let (access, _) = self.session(request).await?;
        acked(self.auth.stop_agents(&access).await.map_err(problem)?)
    }

    /// The agents of the account, each with its grant, the last use of the grant, and the current window of each budget,
    /// or with no grant.
    pub(super) async fn list_agents<B>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let (access, _) = self.session(request).await?;
        let page = self.auth.agents(&access).await.map_err(problem)?;
        reply(|place| {
            place.object(|out| {
                out.member("agents").array(|items| {
                    for listed in &page.agents {
                        items.item().object(|item| {
                            item.member("agent").str(&listed.agent.to_string())?;
                            item.member("name").str(&listed.name)?;
                            item.member("route").str(route(listed.route))?;
                            item.member("created").u64(listed.created.as_secs())?;
                            let Some(grant) = &listed.grant else {
                                return item.member("grant").null();
                            };
                            item.member("grant").object(|out| {
                                out.member("permissions")
                                    .array(|items| permissions(items, &grant.permissions))?;
                                out.member("deadline").u64(grant.deadline.as_secs())?;
                                out.member("issued").u64(grant.issued.as_secs())?;
                                match grant.last_use {
                                    Some(used) => out.member("lastUse").u64(used.as_secs())?,
                                    None => out.member("lastUse").null()?,
                                }
                                out.member("spent").array(|items| spent(items, &grant.spent))
                            })
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }

    /// The grant of permissions to an agent of the account until a deadline, with a fresh user verification.
    pub(super) async fn grant<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let body = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let agent = id(body.agent.as_deref().ok_or_else(refuse)?)?;
        let (access, _) = self.session(request).await?;
        let audiences = [auth::audience()];
        let draft = Draft {
            audiences: &audiences,
            permissions: &body.permissions,
            deadline: body.deadline.ok_or_else(refuse)?,
            allowance: body.allowance,
        };
        granted(&self.auth.grant(&access, &agent, &draft).await.map_err(problem)?)
    }

    /// The enrollment of a child by its parent, `{"agent","key","name","deadline","permissions","allowance","nonce",
    /// "proof"}` with the parent as `agent`, whose proof covers [`rsauthnz::agent::child_statement`] for the audience of
    /// the site: the grant of the child after its commit, `{"agent","permissions","deadline"}`.
    pub(super) async fn agent_child<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let body = grant_body(machine_json(request, BODY_BYTES_MAX)?)?;
        let text = |value: Option<Box<str>>| value.ok_or_else(refuse);
        let parent = id(&text(body.agent)?)?;
        let key: [u8; KEY_BYTES] = base64url(&text(body.key)?)?.try_into().map_err(|_| refuse())?;
        let nonce = base64url(&text(body.nonce)?)?.try_into().map_err(|_| refuse())?;
        let (proof, name) = (base64url(&text(body.proof)?)?, text(body.name)?);
        let audiences = [auth::audience()];
        let child = Child {
            parent: &parent,
            key: &key,
            name: &name,
            draft: Draft {
                audiences: &audiences,
                permissions: &body.permissions,
                deadline: body.deadline.ok_or_else(refuse)?,
                allowance: body.allowance,
            },
            nonce: &nonce,
            proof: &proof,
        };
        granted(&self.auth.agent_child(&child).await.map_err(problem)?)
    }

    /// The end of a child by its parent, `{"agent","child","nonce","proof"}` with the parent as `agent`, whose proof
    /// covers [`rsauthnz::agent::end_statement`] for the audience of the site: `{}` after its commit.
    pub(super) async fn agent_end_child<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        // A composite proof is longer than the strings of a plain body.
        let body = machine_json(request, BODY_BYTES_MAX)?;
        let [parent, child, nonce, proof] =
            fields_within::<4, BODY_BYTES_MAX>(body, &GRANT, ["agent", "child", "nonce", "proof"])?;
        let (parent, child) = (id(&parent)?, id(&child)?);
        let nonce = base64url(&nonce)?.try_into().map_err(|_| refuse())?;
        let proof = base64url(&proof)?;
        let end = ChildEnd {
            parent: &parent,
            child: &child,
            nonce: &nonce,
            proof: &proof,
        };
        self.auth.agent_end_child(&end).await.map_err(problem)?;
        Ok(done())
    }

    /// The end of the grant of an agent of the account.
    pub(super) async fn revoke_grant<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let [agent] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["agent"])?;
        let agent = id(&agent)?;
        let (access, _) = self.session(request).await?;
        acked(self.auth.revoke_grant(&access, &agent).await.map_err(problem)?)
    }

    /// The acknowledgement of the end or the change of the grant of the agent of the query `?agent=…`, or of the stop of
    /// each agent of the account with no query.
    pub(super) async fn pending<B>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let query = request.uri().query().unwrap_or_default();
        let agent = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("agent="))
            .map(id)
            .transpose()?;
        let (access, _) = self.session(request).await?;
        acked(self.auth.pending(&access, agent.as_ref()).await.map_err(problem)?)
    }

    /// The OAuth request of the query of the consent page, for the review: the client, the resource, and the requested
    /// actions. A client of a metadata document also has `described`, the host of its URL, which the page shows beside
    /// the name that the client claims. A request that is no longer valid gives the redirect to the client with its
    /// error.
    pub(super) async fn authorization<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let [query] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["query"])?;
        let checked = self.auth.authorization_request(query.trim_start_matches('?'));
        let authorization = match checked.await.map_err(problem)? {
            Ok(authorization) => authorization,
            Err(rsauthnz::bridge::Refusal::Redirect { location, .. }) => return redirect(&location),
            Err(rsauthnz::bridge::Refusal::Show(_)) => return Err(refuse()),
        };
        reply(|place| {
            place.object(|out| {
                let client = authorization.client();
                out.member("client").object(|item| {
                    item.member("id").str(&client.id)?;
                    item.member("name").str(&client.name)?;
                    match authorization.described() {
                        Some(host) => item.member("described").str(host),
                        None => item.member("described").null(),
                    }
                })?;
                out.member("resource").str(&authorization.resource().uri)?;
                out.member("requested").array(|items| {
                    for requested in authorization.requested() {
                        items.item().object(|item| {
                            match &requested.resource {
                                Some(resource) => item.member("resource").str(&resource.to_string())?,
                                None => item.member("resource").null()?,
                            }
                            item.member("action").str(&requested.action.to_string())
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }

    /// The approval of the OAuth request of the query, with the permissions that the person chose and a deadline: the
    /// redirect to the client with its code.
    pub(super) async fn approve_client<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let body = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let query = body.query.as_deref().ok_or_else(refuse)?;
        let (access, _) = self.session(request).await?;
        let checked = self.auth.authorization_request(query.trim_start_matches('?'));
        let authorization = checked.await.map_err(problem)?.map_err(|_| refuse())?;
        let approve = self.auth.approve_client(
            &access,
            &authorization,
            &body.permissions,
            body.deadline.ok_or_else(refuse)?,
        );
        redirect(&approve.await.map_err(problem)?)
    }

    /// The denial of the OAuth request of the query: the redirect to the client with `access_denied`. It commits
    /// nothing.
    pub(super) async fn deny_client<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Result<Response<Vec<u8>>, Problem> {
        let [query] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["query"])?;
        let checked = self.auth.authorization_request(query.trim_start_matches('?'));
        let authorization = checked.await.map_err(problem)?.map_err(|_| refuse())?;
        redirect(&authorization.deny())
    }

    /// The token endpoint: the token response, or the error response of OAuth with its code.
    pub(super) async fn token<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Response<Vec<u8>> {
        let body = match token_body(request) {
            Ok(body) => body,
            Err(refusal) => return Problem::from(refusal).response(&self.site),
        };
        let mut budget = SignatureBudget::new(&self.auth.limits());
        let uri = format!("{}{TOKEN}", self.auth.relying_party().origin());
        let check = |text| Proof::check(text, "POST", &uri, None, self.auth.now(), &mut budget);
        // A request with no `DPoP` field asks for a bearer token. One with a field needs exactly one valid proof.
        let proof = if request.headers().contains_key("dpop") {
            match dpop_proof(request).ok_or(dpop::Error::Malformed).and_then(check) {
                Ok(proof) => Some(proof),
                Err(error) => return token_error(&bridge::Error::Dpop(error)),
            }
        } else {
            None
        };
        match self.auth.token(body, proof.as_ref()).await {
            Ok(issued) => token(&issued),
            Err(auth::Error::Bridge(error)) => token_error(&error),
            Err(error) => problem(error).response(&self.site),
        }
    }

    /// The introspection endpoint (RFC 7662): the answer for the reference token of the form body, for the resource that
    /// the HTTP Basic credentials of the request authenticate.
    pub(super) async fn introspect<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Response<Vec<u8>> {
        let body = match token_body(request) {
            Ok(body) => body,
            Err(refusal) => return Problem::from(refusal).response(&self.site),
        };
        match self.auth.introspect(authorization(request), body).await {
            Ok(answer) => json_reply(answer),
            Err(auth::Error::Bridge(error)) => token_error(&error),
            Err(error) => problem(error).response(&self.site),
        }
    }

    /// The authorization server metadata of the bridge (RFC 8414).
    pub(super) fn server_metadata(&self) -> Result<Response<Vec<u8>>, Problem> {
        let bridge = self.auth.bridge().map_err(problem)?;
        let origin = self.auth.relying_party().origin();
        let (authorize, token) = (format!("{origin}{CONSENT_PAGE}"), format!("{origin}{TOKEN}"));
        Ok(json_reply(bridge.server_metadata(&authorize, &token)))
    }

    /// The protected resource metadata of a resource of the bridge (RFC 9728): its path follows
    /// [`RESOURCE_METADATA`].
    pub(super) fn resource_metadata(&self, path: &str) -> Result<Response<Vec<u8>>, Problem> {
        let bridge = self.auth.bridge().map_err(problem)?;
        let suffix = path.strip_prefix(RESOURCE_METADATA).ok_or_else(refuse)?;
        let uri = format!("{}{suffix}", self.auth.relying_party().origin());
        let resource = bridge.resource(&uri).ok_or_else(refuse)?;
        Ok(json_reply(bridge.resource_metadata(resource)))
    }
}

/// Whether `path` is a path of the metadata of the bridge.
pub(super) fn metadata_path(path: &str) -> bool {
    path == SERVER_METADATA
        || path
            .strip_prefix(RESOURCE_METADATA)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The address of the protected resource metadata of the resource `uri` (RFC 9728, section 3.1): the well-known path
/// goes between the host and the path of the resource.
pub(super) fn metadata_address(uri: &str) -> Box<str> {
    let rest = uri.strip_prefix("https://").unwrap_or(uri);
    let (host, path) = rest.split_once('/').map_or((rest, ""), |(host, path)| (host, path));
    let path = if path.is_empty() {
        String::new()
    } else {
        format!("/{path}")
    };
    format!("https://{host}{RESOURCE_METADATA}{path}").into_boxed_str()
}

/// The answer `{"redirect":…}`: the page sends the browser to the client.
fn redirect(location: &str) -> Result<Response<Vec<u8>>, Problem> {
    reply(|place| place.object(|out| out.member("redirect").str(location)))
}

/// The name of `route` in an answer.
const fn route(route: Route) -> &'static str {
    match route {
        Route::Loopback => "loopback",
        Route::Workload => "workload",
        Route::Pairing => "pairing",
        Route::ShownCode => "code",
        Route::Client => "client",
        Route::Child => "child",
    }
}

/// The identifier of the text form `namespace:value`.
pub(super) fn id<K: Kind>(text: &str) -> Result<Id<K>, Problem> {
    let (namespace, value) = text.split_once(':').ok_or_else(refuse)?;
    Id::new(namespace, value).map_err(|_| refuse())
}

/// The items of `permissions`: `{"resource":…,"action":…,"approval":…,"budget":…}`. The budget is null, or
/// `{"unit":…,"limit":…,"period":…,"threshold":…,"since":…}` with a null period for the whole grant and a null
/// threshold for none.
pub(super) fn permissions(items: &mut json::Array<'_>, permissions: &[Permission]) -> Result<(), json::Error> {
    for permission in permissions {
        items.item().object(|item| {
            item.member("resource").str(&permission.resource.to_string())?;
            item.member("action").str(&permission.action.to_string())?;
            item.member("approval")
                .bool(permission.approval == Approval::Required)?;
            let Some(budget) = &permission.budget else {
                return item.member("budget").null();
            };
            item.member("budget").object(|out| {
                out.member("unit").str(&budget.unit.to_string())?;
                out.member("limit").u64(budget.limit.get())?;
                match budget.window {
                    Window::Grant => out.member("period").null()?,
                    Window::Period(period) => out.member("period").u64(period.as_secs())?,
                }
                match permission.approval {
                    Approval::Above(threshold) => out.member("threshold").u64(threshold)?,
                    Approval::NotRequired | Approval::Required => out.member("threshold").null()?,
                }
                out.member("since").u64(budget.since().as_secs())
            })
        })?;
    }
    Ok(())
}

/// The first grant of the body of an approval or an offer at `audiences`: its deadline and its permissions, or `None`
/// with no deadline.
fn first<'a>(body: &'a GrantBody, audiences: &'a [Id<rsauthnz::id::Audience>]) -> Option<Draft<'a>> {
    body.deadline.map(|deadline| Draft {
        audiences,
        permissions: &body.permissions,
        deadline,
        allowance: body.allowance,
    })
}

/// The answer of a grant: `{"agent","permissions","deadline"}`, with the permissions that the grant keeps.
pub(super) fn granted(grant: &grant::Grant) -> Result<Response<Vec<u8>>, Problem> {
    reply(|place| {
        place.object(|out| {
            out.member("agent").str(&grant.agent.to_string())?;
            out.member("permissions")
                .array(|items| permissions(items, &grant.permissions))?;
            out.member("deadline").u64(grant.deadline.as_secs())
        })
    })
}

/// The items of `spent`: `{"resource":…,"action":…,"start":…,"end":…,"sum":…}`.
fn spent(items: &mut json::Array<'_>, spent: &[Spent]) -> Result<(), json::Error> {
    for spent in spent {
        items.item().object(|item| {
            item.member("resource").str(&spent.resource.to_string())?;
            item.member("action").str(&spent.action.to_string())?;
            item.member("start").u64(spent.start.as_secs())?;
            item.member("end").u64(spent.end.as_secs())?;
            item.member("sum").u64(spent.sum)
        })?;
    }
    Ok(())
}

/// The budget of a permission of a grant body as the body gives it: the unit, the limit, the period, and the threshold.
#[derive(Default)]
struct BudgetBody {
    unit: Option<String>,
    limit: Option<u64>,
    period: Option<u64>,
    threshold: Option<u64>,
}

/// The body of a grant, an approval, or a grant request: `{"agent", "query", or "request", "deadline",
/// "permissions":[{"resource","action","approval","budget"}]}`, with the optional budget
/// `{"unit","limit","period","threshold"}`: no period for the whole grant, and no threshold for none. A grant request of
/// an agent adds `"reason"`, `"nonce"`, and `"proof"`. A missing permission, unit, or limit, a threshold with the
/// approval mark, or a member of another type refuses. The route refuses each missing member that it needs.
pub(super) fn grant_body(body: &[u8]) -> Result<GrantBody, Problem> {
    let mut scratch = [Slot::EMPTY; 32];
    let read = json::read(body, &GRANT, Rfc8259, &mut scratch, |reader| {
        let mut buffer = [0; GRANT.string_bytes_max as usize];
        let (mut texts, mut deadline, mut permissions, mut allowance) = ([const { None }; 10], None, Vec::new(), None);
        let mut members = reader.value().members()?;
        while let Some((key, value)) = members.next()? {
            let names = [
                "code",
                "accountId",
                "agent",
                "query",
                "request",
                "reason",
                "nonce",
                "proof",
                "key",
                "name",
            ];
            if let Some(at) = names.iter().position(|name| key == *name) {
                texts[at] = Some(Box::<str>::from(value.str()?.decode(&mut buffer)?));
            } else if key == "allowance" {
                let (mut children, mut depth, mut approval) = (None, None, false);
                let mut members = value.members()?;
                while let Some((key, value)) = members.next()? {
                    if key == "children" {
                        children = Some(value.number()?.to_u64()?);
                    } else if key == "depth" {
                        depth = Some(value.number()?.to_u64()?);
                    } else if key == "approval" {
                        approval = value.bool()?;
                    } else {
                        value.skip()?;
                    }
                }
                allowance = Some((children, depth, approval));
            } else if key == "deadline" {
                deadline = Some(value.number()?.to_u64()?);
            } else if key == "permissions" {
                let mut elements = value.elements()?;
                while let Some(element) = elements.next()? {
                    let (mut resource, mut action, mut approval, mut budget) = (None, None, false, None);
                    let mut fields = element.members()?;
                    while let Some((key, value)) = fields.next()? {
                        if key == "resource" {
                            resource = Some(String::from(value.str()?.decode(&mut buffer)?));
                        } else if key == "action" {
                            action = Some(String::from(value.str()?.decode(&mut buffer)?));
                        } else if key == "approval" {
                            approval = value.bool()?;
                        } else if key == "budget" {
                            let mut read = BudgetBody::default();
                            let mut members = value.members()?;
                            while let Some((key, value)) = members.next()? {
                                if key == "unit" {
                                    read.unit = Some(String::from(value.str()?.decode(&mut buffer)?));
                                } else if key == "limit" {
                                    read.limit = Some(value.number()?.to_u64()?);
                                } else if key == "period" {
                                    read.period = Some(value.number()?.to_u64()?);
                                } else if key == "threshold" {
                                    read.threshold = Some(value.number()?.to_u64()?);
                                } else {
                                    value.skip()?;
                                }
                            }
                            budget = Some(read);
                        } else {
                            value.skip()?;
                        }
                    }
                    permissions.push((resource, action, approval, budget));
                }
            } else {
                value.skip()?;
            }
        }
        Ok((texts, deadline, permissions, allowance))
    });
    let ([code, account, agent, query, request, reason, nonce, proof, key, name], deadline, read, allowance) =
        read.map_err(|_| refuse())?;
    let allowance = match allowance {
        Some((children, depth, approval)) => Some(Allowance {
            children: u8::try_from(children.ok_or_else(refuse)?).map_err(|_| refuse())?,
            depth: u8::try_from(depth.ok_or_else(refuse)?).map_err(|_| refuse())?,
            approval: if approval {
                Approval::Required
            } else {
                Approval::NotRequired
            },
        }),
        None => None,
    };
    let mut permissions = Vec::with_capacity(read.len());
    for (resource, action, approval, read) in read {
        let threshold = read.as_ref().and_then(|read| read.threshold);
        let approval = match (approval, threshold) {
            (true, None) => Approval::Required,
            (false, Some(threshold)) => Approval::Above(threshold),
            (false, None) => Approval::NotRequired,
            (true, Some(_)) => return Err(refuse()),
        };
        let budget = match read {
            Some(read) => {
                let unit = id(read.unit.as_deref().ok_or_else(refuse)?)?;
                let limit = NonZeroU64::new(read.limit.ok_or_else(refuse)?).ok_or_else(refuse)?;
                let window = read
                    .period
                    .map_or(Window::Grant, |period| Window::Period(Duration::from_secs(period)));
                Some(Budget::new(unit, limit, window))
            }
            None => None,
        };
        permissions.push(Permission {
            resource: id(resource.as_deref().ok_or_else(refuse)?)?,
            action: id(action.as_deref().ok_or_else(refuse)?)?,
            approval,
            budget,
        });
    }
    Ok(GrantBody {
        code,
        account,
        agent,
        query,
        request,
        reason,
        nonce,
        proof,
        key,
        name,
        deadline: deadline.map(Duration::from_secs),
        permissions,
        allowance,
    })
}

/// The answer of a change that open holds can follow ([`Ack`]): `{}` when it is done, or `202` with
/// `{"until":…,"holds":[{"operation":…,"agent":…,"deadline":…}]}`, each time in seconds since the Unix epoch and each
/// operation in base64url.
fn acked(ack: Ack) -> Result<Response<Vec<u8>>, Problem> {
    let Ack::Pending { holds, until } = ack else {
        return Ok(done());
    };
    let mut response = reply(|place| {
        place.object(|out| {
            out.member("until").u64(until.as_secs())?;
            out.member("holds").array(|items| {
                for hold in &holds {
                    items.item().object(|item| {
                        item.member("operation").base64url(hold.operation.as_bytes())?;
                        item.member("agent").str(&hold.agent.to_string())?;
                        item.member("deadline").u64(hold.deadline.as_secs())
                    })?;
                }
                Ok(())
            })
        })
    })?;
    *response.status_mut() = http::StatusCode::ACCEPTED;
    Ok(response)
}
