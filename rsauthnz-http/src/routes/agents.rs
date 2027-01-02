//! The agent routes of the route set: the enrollment of an agent, its pairing, the approval of its owner, the grants,
//! the agent credentials, and the bearer bridge for OAuth clients. A machine route takes the body of [`machine_json`]
//! and no session. A browser route takes the session of the person.

use core::num::NonZeroU64;
use core::time::Duration;

use http::header::{AUTHORIZATION, CACHE_CONTROL};
use http::{HeaderValue, Request, Response};
use rsauthnz::agent::{
    Child, ChildEnd, Enrollment, Finish, FirstGrant, KEY_BYTES, Pairing, Rotation, Route, Standing, UserCode, Workload,
};
use rsauthnz::auth;
use rsauthnz::authz::Granted;
use rsauthnz::bridge;
use rsauthnz::evidence::Evidence;
use rsauthnz::grant::{self, Ack, Allowance, Approval, Budget, Draft, Listed, Permission, Spent, Window};
use rsauthnz::id::{Action, Audience, Id, Resource};
use rsauthnz::jose::dpop::{self, Proof};
use rsauthnz::limits::SignatureBudget;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::Recovery;
use rsauthnz::{cose, credential, httpsig};
use rscodec::json::{self, Profile::Rfc8259, Slot};

use super::{
    Answer, BODY_BYTES_MAX, MEMBERS_MAX, Routes, after, base64url, done, fields, fields_within, invalid, members, next,
    parameter, refuse, reply, required, text, texts,
};
use crate::bridge::{
    KEY_SET, RESOURCE_METADATA, SERVER_METADATA, authorization, bearer_token, dpop_proof, dpop_token, short_secret,
    token, token_body, token_error,
};
use crate::{
    Problem, ProblemKind, SignedBody, json as json_reply, machine_json, split_origin, verify_signature, waiting,
};

/// The path of the approval page of an agent, which the application serves: the agent opens it with its user code.
pub const AGENT_PAGE: &str = "/agent";

/// The path of the consent page of the bearer bridge, which the application serves: the authorization endpoint of the
/// bridge (RFC 8414). An OAuth client sends the browser there with its request in the query.
pub const CONSENT_PAGE: &str = "/oauth/authorize";

/// The start of the path of the JWK set of an agent for other sites. The value of its identifier follows.
pub(crate) const WEB_KEYS: &str = "/agents/keys/";

/// The path of the token endpoint of the bearer bridge.
pub const TOKEN: &str = "/oauth/token";

/// The path of the introspection endpoint of the bearer bridge (RFC 7662): `/oauth/introspect`.
pub const INTROSPECT: &str = "/oauth/introspect";

/// The refusal of a token, of a short secret, or of a DPoP proof.
const REFUSED: ProblemKind = ProblemKind::Unauthorized { token: true };

/// The limits of the JSON body of a grant, an approval, or an enrollment request: one object of members, with an array of
/// permission objects, each with an object of its budget. A string, such as the token of a hosted agent, fills at most
/// the body.
#[expect(clippy::cast_possible_truncation, reason = "BODY_BYTES_MAX (16 KiB) fits in a u32")]
const GRANT: json::Limits = json::Limits {
    input_bytes_max: BODY_BYTES_MAX as u32,
    depth_max: 4,
    string_bytes_max: BODY_BYTES_MAX as u32,
    members_max: MEMBERS_MAX,
    elements_max: 64,
    number_digits_max: 20,
};

/// The terms of a grant in a JSON body: the deadline in seconds since the Unix epoch, the permissions, and the
/// allowance. For a standing approval, also the claims of the workload.
pub(super) struct Terms {
    pub(super) deadline: Option<Duration>,
    pub(super) permissions: Vec<Permission>,
    pub(super) allowance: Option<Allowance>,
    claims: Vec<(String, String)>,
}

impl Terms {
    /// The draft of these terms at `audiences`, or `None` with no deadline.
    pub(super) fn draft<'a>(&'a self, audiences: &'a [Id<Audience>]) -> Option<Draft<'a>> {
        self.deadline.map(|deadline| Draft {
            audiences,
            permissions: &self.permissions,
            deadline,
            allowance: self.allowance,
        })
    }
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// The scope of the request of an agent for `permissions`, each an action on a resource, for a route of the
    /// application. One operation can need more than one: name each of them in one call, because a signature serves one
    /// call. For the audience of the site, the request has one of these:
    ///
    /// - The HTTP message signature of an enrolled agent.
    /// - The short secret of an enrolled agent ([`short_secret`]).
    /// - The token of a client of the bridge, as a bearer token.
    /// - Such a token with the `DPoP` scheme and a DPoP proof of the key that binds it (RFC 9449). The check takes the
    ///   proof for the method of the request and the origin of the resource of the bridge with the path.
    ///
    /// The replay insert of a signature or a proof comes first. Call it before the work of the route, also before an
    /// effect outside the store. The request of an upload that is not in memory has a
    /// [`BodyDigest`](crate::BodyDigest) as its body.
    ///
    /// It refuses an action that the owner limits with a budget or an approval of each operation, because a route that
    /// does not serve the limit would ignore it. A route that serves both calls [`Self::agent_limited`].
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). The checks of the signature, the token, or the proof,
    /// the replay insert, and the reads of the grant. A short secret needs one keyed read in place of the first two.
    ///
    /// # Errors
    ///
    /// [`ProblemKind::Unauthorized`] for a request with no signature, secret, or token, with a secret that ended, or with
    /// a token that does not verify or that a new one replaces: after a change of the grant, or after an emergency rotation
    /// of the issuer key. Also for a DPoP proof that refuses, or a token that binds another key. The response names the
    /// resource metadata of the site. [`Recovery::Wait`] if the store has no room for the record of a proof
    /// now. The [`Problem`] of each other refusal.
    pub async fn agent<B: SignedBody>(
        &self,
        request: &Request<B>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
    ) -> Result<Granted, Problem> {
        let evidence = self.evidence(request).await?;
        let checked = self.auth.agent(&evidence, permissions).await;
        checked.map_err(|error| refused(request, error))
    }

    /// The scope of [`Self::agent`], also for an action that the owner limits. The route executes the operation or takes a
    /// hold ([`Auth::agent_limited`](rsauthnz::auth::Auth::agent_limited)).
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). The checks and the reads of [`Self::agent`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::agent`], other than for a limited action.
    pub async fn agent_limited<B: SignedBody>(
        &self,
        request: &Request<B>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
    ) -> Result<Granted, Problem> {
        let evidence = self.evidence(request).await?;
        let checked = self.auth.agent_limited(&evidence, permissions).await;
        checked.map_err(|error| refused(request, error))
    }

    /// Which of `permissions`, each an action on a resource, the agent of `request` has now, in the same order. So a list for
    /// an agent, such as the tools of an MCP server, shows only what it can use. An action that the owner limits is one of
    /// them. The answer permits nothing: the request of each use has its own check.
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). The checks of [`Self::agent`], with its reads of the grant for
    /// each permission.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::agent`], other than for an absent permission or a limited action.
    pub async fn agent_permissions<B: SignedBody>(
        &self,
        request: &Request<B>,
        permissions: &[(&Id<Action>, &Id<Resource>)],
    ) -> Result<Vec<bool>, Problem> {
        let evidence = self.evidence(request).await?;
        let mut held = Vec::with_capacity(permissions.len());
        for permission in permissions {
            let checked = self.auth.agent_limited(&evidence, &[*permission]).await;
            held.push(match checked {
                Ok(_) => true,
                Err(auth::Error::Grant(
                    grant::Error::Permission | grant::Error::Authority | grant::Error::Unsigned,
                )) => false,
                Err(error) => return Err(refused(request, error)),
            });
        }
        Ok(held)
    }

    /// The evidence of the agent of `request`: its signature, its short secret, or its token.
    async fn evidence<B: SignedBody>(&self, request: &Request<B>) -> Result<Evidence, Problem> {
        if let Some(token) = dpop_token(request) {
            let resource = self.auth.resource().ok_or(REFUSED)?;
            // The URI of the request is the origin of the resource and the path: a proxy can change the authority.
            let uri = format!("{}{}", split_origin(&resource.uri).0, request.uri().path());
            let mut budget = SignatureBudget::new(&self.auth.limits());
            let method = request.method().as_str();
            let proof = dpop_proof(request)
                .ok_or(dpop::Error::Malformed)
                .and_then(|text| Proof::check(text, method, &uri, Some(token), self.auth.now(), &mut budget));
            let proof = proof.map_err(|error| Problem::new(REFUSED, error))?;
            let checked = self.auth.dpop_agent(token, &proof).await;
            return checked.map_err(|error| match error {
                auth::Error::Bridge(bridge::Error::ProofBusy) => {
                    Problem::new(ProblemKind::Recovery(Recovery::Wait), error)
                }
                auth::Error::Bridge(_) | auth::Error::NoBridge => Problem::new(REFUSED, error),
                error => error.into(),
            });
        }
        if let Some(secret) = short_secret(request) {
            let presented = self.auth.secret_agent(secret.as_str()).await;
            return presented.map_err(|error| match error {
                auth::Error::Grant(grant::Error::Secret) => Problem::new(REFUSED, error),
                error => error.into(),
            });
        }
        if let Some(bearer) = bearer_token(request) {
            let checked = self.auth.bearer_agent(bearer).await;
            return checked.map_err(|error| match error {
                auth::Error::Bridge(_) | auth::Error::NoBridge => Problem::new(REFUSED, error),
                error => error.into(),
            });
        }
        if !request.headers().contains_key("signature") {
            return Err(ProblemKind::Unauthorized { token: false }.into());
        }
        let verify = |profile: &httpsig::Profile| verify_signature(profile, request, self.auth.now());
        let checked = match verify(&*self.auth.signatures()?) {
            // An unknown issuer key can be the key of a rotation that this server did not load yet.
            Err(httpsig::Error::Credential(credential::Error::Cose(cose::Error::KeyId)))
                if self.auth.reload_issuer().await? =>
            {
                verify(&*self.auth.signatures()?)?
            }
            checked => checked?,
        };
        self.auth.signed_agent(checked).await.map_err(Problem::from)
    }

    /// A new enrollment request of a local agent: the device authorization response.
    pub(super) async fn agent_enroll<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = machine_json(request, BODY_BYTES_MAX)?;
        let enrollment = Enrollment::parse(body)?;
        let ([reason], asked) = grant_terms(body, ["reason"])?;
        let grant = match (asked.deadline, reason) {
            (None, None) if asked.permissions.is_empty() => None,
            (Some(deadline), Some(reason)) => Some(FirstGrant {
                audiences: vec![auth::audience()],
                permissions: asked.permissions,
                deadline,
                reason,
            }),
            _ => return Err(refuse()),
        };
        let enrolled = self.auth.agent_enroll(&enrollment, grant.as_ref()).await;
        let (started, device) = enrolled?;
        let page = format!("{}{AGENT_PAGE}", self.auth.relying_party().origin());
        Ok(json_reply(started.json(&device, &page)))
    }

    /// The pairing of an agent with the code of its owner: the identity after its commit.
    pub(super) async fn agent_pair<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let pairing = Pairing::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let identity = self.auth.agent_pair(&pairing).await?;
        Ok(json_reply(identity.json()))
    }

    /// The identity of a pairing after a lost reply: the same body as the pairing.
    pub(super) async fn agent_paired<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let pairing = Pairing::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let identity = self.auth.agent_paired(&pairing).await?;
        Ok(json_reply(identity.json()))
    }

    /// A new pairing code of the account, with a fresh user verification: `{}`, or `{"deadline","permissions"}` for the
    /// first grant of the agent that pairs with it.
    pub(super) async fn agent_offer<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let ([], body) = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?, [])?;
        let (access, _) = self.session(request).await?;
        let audiences = [auth::audience()];
        let grant = body.draft(&audiences);
        let code = self.auth.agent_offer(&access, grant.as_ref()).await?;
        reply(|place| place.object(|out| out.member("code").str(code.as_str())))
    }

    /// The finish of an enrollment request: `202` while it waits, and `{}` after the commit of the agent identity.
    pub(super) async fn agent_finish<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let finish = Finish::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let finished = self.auth.agent_finish(&finish).await?;
        Ok(if finished { done() } else { waiting() })
    }

    /// The rotation of the key of an agent.
    pub(super) async fn agent_rotate<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let rotation = Rotation::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        self.auth.agent_rotate(&rotation).await?;
        Ok(done())
    }

    /// The Ed25519 key of the agent of the signature of the request, for the requests to other sites.
    pub(super) async fn agent_web_key<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [key] = fields(machine_json(request, BODY_BYTES_MAX)?, ["key"])?;
        let key = base64url(&key)?.try_into().map_err(|_| refuse())?;
        self.auth.agent_web_key(&self.evidence(request).await?, key).await?;
        Ok(done())
    }

    /// A short secret of the agent of the signature of the request, for a client that cannot sign.
    pub(super) async fn agent_secret<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let ([], asked) = grant_terms(machine_json(request, BODY_BYTES_MAX)?, [])?;
        let permissions = asked.permissions.iter();
        let permissions: Vec<_> = permissions.map(|named| (&named.action, &named.resource)).collect();
        let evidence = self.evidence(request).await?;
        let (secret, end) = self.auth.agent_secret(&evidence, &permissions).await?;
        reply(|place| {
            place.object(|out| {
                out.member("secret").str(secret.as_str())?;
                out.member("expires").u64(end.as_secs())
            })
        })
    }

    /// The JWK set of the agent with the identifier value `value`, for the verifiers of other sites.
    pub(super) async fn agent_web_keys(&self, value: &str) -> Answer {
        let agent = Id::new(auth::authority().namespace(), value).map_err(invalid)?;
        let mut response = json_reply(self.auth.agent_web_keys(&agent).await?.into_bytes());
        let cached = HeaderValue::from_static("public, max-age=60");
        response.headers_mut().insert(CACHE_CONTROL, cached);
        Ok(response)
    }

    /// The credential of an agent under its grant.
    pub(super) async fn agent_credential<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = grant::Body::parse(machine_json(request, BODY_BYTES_MAX)?)?;
        let released = self.auth.agent_credential(&body).await?;
        Ok(json_reply(released.json()))
    }

    /// The enrollment request of a user code, for the review of the account of the session.
    pub(super) async fn agent_request<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [code] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["code"])?;
        let code = UserCode::parse(&code)?;
        let (access, account) = self.session(request).await?;
        let shown = self.auth.agent_request(&access, &code).await?;
        reply(|place| {
            place.object(|out| {
                out.member("agent").str(&shown.agent.to_string())?;
                workload(out, shown.workload.as_ref())?;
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
    pub(super) async fn agent_decline<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [code] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["code"])?;
        let code = UserCode::parse(&code)?;
        let (access, _) = self.session(request).await?;
        self.auth.agent_decline(&access, &code).await?;
        Ok(done())
    }

    /// The approval of an enrollment request by the account that the person reviewed (`accountId`).
    pub(super) async fn agent_approve<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = self.site.json_change(request, BODY_BYTES_MAX)?;
        let ([code, reviewed], body) = grant_body(body, ["code", "accountId"])?;
        let code = UserCode::parse(&code)?;
        let (access, account) = self.session(request).await?;
        (account.account().to_string() == reviewed).ok_or(ProblemKind::Recovery(Recovery::Restart))?;
        let audiences = [auth::audience()];
        let grant = body.draft(&audiences);
        match self.auth.agent_approve(&access, &code, grant.as_ref()).await? {
            None => Ok(done()),
            Some(redirect) => reply(|place| place.object(|out| out.member("redirect").str(&redirect))),
        }
    }

    /// The end of an agent of the account and of each of its grants.
    pub(super) async fn revoke_agent<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [agent] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["agent"])?;
        let agent = agent.parse()?;
        let (access, _) = self.session(request).await?;
        acked(&self.auth.revoke_agent(&access, &agent).await?, |_| Ok(()))
    }

    /// The one stop of the account: each of its agents and each of their grants end in one commit.
    pub(super) async fn stop_agents<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        self.site.json_change(request, BODY_BYTES_MAX)?;
        let (access, _) = self.session(request).await?;
        acked(&self.auth.stop_agents(&access).await?, |_| Ok(()))
    }

    /// One page of the agents of the account, each with its grant, the last use of the grant, and the current window of
    /// each budget, or with no grant.
    pub(super) async fn list_agents<B>(&self, request: &Request<B>) -> Answer {
        let after = after(request)?;
        let (access, _) = self.session(request).await?;
        let page = self.auth.agents(&access, after.as_ref()).await?;
        reply(|place| {
            place.object(|out| {
                out.member("agents").array(|items| listed(items, &page.agents))?;
                next(out, page.next.as_ref())
            })
        })
    }

    /// The grant of permissions to an agent of the account until a deadline, with a fresh user verification.
    pub(super) async fn grant<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let ([agent], body) = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?, ["agent"])?;
        let agent = agent.parse()?;
        let (access, _) = self.session(request).await?;
        let audiences = [auth::audience()];
        let draft = body.draft(&audiences).ok_or_else(refuse)?;
        granted(&self.auth.grant(&access, &agent, &draft).await?)
    }

    /// The standing approval of a workload by the account, `{"name","issuer","subject","claims":{…},"deadline",
    /// "permissions"}`, with a fresh user verification: the grant of its agent after the commit,
    /// `{"agent","permissions","deadline"}`.
    pub(super) async fn agent_workload<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = self.site.json_change(request, BODY_BYTES_MAX)?;
        let ([name, issuer, subject], body) = grant_body(body, ["name", "issuer", "subject"])?;
        let (access, _) = self.session(request).await?;
        let audiences = [auth::audience()];
        let standing = Standing {
            name: &name,
            issuer: &issuer,
            subject: &subject,
            claims: &body.claims,
            draft: body.draft(&audiences).ok_or_else(refuse)?,
        };
        granted(&self.auth.agent_workload(&access, &standing).await?)
    }

    /// The enrollment of a child by its parent, `{"agent","key","child_key","name","deadline","permissions","allowance",
    /// "nonce","proof"}` with the parent as `agent` and its key as `key`, whose proof covers
    /// [`rsauthnz::agent::child_statement`] for the audience of the site: the grant of the child after its commit,
    /// `{"agent","permissions","deadline"}`.
    pub(super) async fn agent_child<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let names = ["agent", "key", "child_key", "name", "nonce", "proof"];
        let ([parent, parent_key, key, name, nonce, proof], body) =
            grant_body(machine_json(request, BODY_BYTES_MAX)?, names)?;
        let (parent, proof) = (parent.parse()?, base64url(&proof)?);
        let (parent_key, key) = (public_key(&parent_key)?, public_key(&key)?);
        let nonce = base64url(&nonce)?.try_into().map_err(|_| refuse())?;
        let audiences = [auth::audience()];
        let child = Child {
            parent: &parent,
            parent_key: &parent_key,
            key: &key,
            name: &name,
            draft: body.draft(&audiences).ok_or_else(refuse)?,
            nonce: &nonce,
            proof: &proof,
        };
        granted(&self.auth.agent_child(&child).await?)
    }

    /// The end of a child by its parent, `{"agent","key","child","nonce","proof"}` with the parent as `agent` and its key
    /// as `key`, whose proof covers [`rsauthnz::agent::end_statement`] for the audience of the site: `{}` after its
    /// commit.
    pub(super) async fn agent_end_child<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        // A composite proof is longer than the strings of a plain body.
        let body = machine_json(request, BODY_BYTES_MAX)?;
        let names = ["agent", "key", "child", "nonce", "proof"];
        let [parent, parent_key, child, nonce, proof] = fields_within(body, &GRANT, names)?;
        let (parent, parent_key, child) = (parent.parse()?, public_key(&parent_key)?, child.parse()?);
        let nonce = base64url(&nonce)?.try_into().map_err(|_| refuse())?;
        let proof = base64url(&proof)?;
        let end = ChildEnd {
            parent: &parent,
            parent_key: &parent_key,
            child: &child,
            nonce: &nonce,
            proof: &proof,
        };
        self.auth.agent_end_child(&end).await?;
        Ok(done())
    }

    /// The end of the grant of an agent of the account.
    pub(super) async fn revoke_grant<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [agent] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["agent"])?;
        let agent = agent.parse()?;
        let (access, _) = self.session(request).await?;
        acked(&self.auth.revoke_grant(&access, &agent).await?, |_| Ok(()))
    }

    /// The acknowledgement of the end or the change of the grant of the agent of the query `?agent=…`, or of the stop of
    /// each agent of the account with no query.
    pub(super) async fn pending<B>(&self, request: &Request<B>) -> Answer {
        let agent = parameter(request.uri(), "agent=").map(str::parse).transpose()?;
        let (access, _) = self.session(request).await?;
        acked(&self.auth.pending(&access, agent.as_ref()).await?, |_| Ok(()))
    }

    /// The OAuth request of the query of the consent page, for the review: the client, the resource, and the requested
    /// actions. A client of a metadata document also has `described`, the host of its URL, which the page shows beside
    /// the name that the client claims. A request that is no longer valid gives the redirect to the client with its
    /// error.
    pub(super) async fn authorization<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [query] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["query"])?;
        let checked = self.auth.authorization_request(query.trim_start_matches('?'));
        let authorization = match checked.await? {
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
    pub(super) async fn approve_client<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let ([query], body) = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?, ["query"])?;
        let (access, _) = self.session(request).await?;
        let checked = self.auth.authorization_request(query.trim_start_matches('?'));
        let authorization = checked.await?.map_err(|_| refuse())?;
        let approve = self.auth.approve_client(
            &access,
            &authorization,
            &body.permissions,
            body.deadline.ok_or_else(refuse)?,
        );
        redirect(&approve.await?)
    }

    /// The denial of the OAuth request of the query: the redirect to the client with `access_denied`. It commits
    /// nothing.
    pub(super) async fn deny_client<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [query] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["query"])?;
        let checked = self.auth.authorization_request(query.trim_start_matches('?'));
        let authorization = checked.await?.map_err(|_| refuse())?;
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
            Err(error) => Problem::from(error).response(&self.site),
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
            Err(error) => Problem::from(error).response(&self.site),
        }
    }

    /// The authorization server metadata of the bridge (RFC 8414).
    pub(super) fn server_metadata(&self) -> Answer {
        let bridge = self.auth.bridge()?;
        let origin = self.auth.relying_party().origin();
        let [authorize, token, keys] = [CONSENT_PAGE, TOKEN, KEY_SET].map(|path| format!("{origin}{path}"));
        Ok(json_reply(bridge.server_metadata(&authorize, &token, &keys)))
    }

    /// The protected resource metadata of a resource of the bridge (RFC 9728) at the path `path` of its address: the
    /// resource that is the site, whose host can be another one, or a resource at the origin of the site.
    pub(super) fn resource_metadata(&self, path: &str) -> Answer {
        let bridge = self.auth.bridge()?;
        let address = self.site.metadata.as_deref();
        let resource = if address.is_some_and(|address| split_origin(address).1 == path) {
            self.auth.resource()
        } else {
            let suffix = path.strip_prefix(RESOURCE_METADATA).ok_or_else(refuse)?;
            bridge.resource(&format!("{}{suffix}", self.auth.relying_party().origin()))
        };
        Ok(json_reply(bridge.resource_metadata(resource.ok_or_else(refuse)?)))
    }
}

/// Whether `path` is a path of the metadata of the bridge.
pub(super) fn metadata_path(path: &str) -> bool {
    path == SERVER_METADATA
        || path
            .strip_prefix(RESOURCE_METADATA)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The answer `{"redirect":…}`: the page sends the browser to the client.
fn redirect(location: &str) -> Answer {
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

/// The member `workload` of `object`: the workload `{"issuer":…,"subject":…,"claims":{…}}`, or null.
fn workload(object: &mut json::Object<'_>, workload: Option<&Workload>) -> Result<(), json::Error> {
    let Some(workload) = workload else {
        return object.member("workload").null();
    };
    object.member("workload").object(|out| {
        out.member("issuer").str(workload.issuer())?;
        out.member("subject").str(workload.subject())?;
        out.member("claims").object(|out| {
            let mut claims = workload.claims().iter();
            claims.try_for_each(|(name, text)| out.member(name).str(text))
        })
    })
}

/// The items of `agents`: `{"agent":…,"workload":…,"name":…,"fingerprint":…,"route":…,"created":…,"grant":…}`. The
/// fingerprint is null for an agent that holds no key: an approved workload, or an OAuth client. The grant is null, or
/// `{"revision":…,"parent":…,"permissions":…,"allowance":…,"deadline":…,"issued":…,"lastUse":…,"spent":…,"alone":…}`.
/// The last one is null for a child, or `{"most":{…},"unlimited":…}`, with the amount of each unit as its decimal
/// digits, because JavaScript rounds a JSON number above 2^53 − 1.
pub(super) fn listed(items: &mut json::Array<'_>, agents: &[Listed]) -> Result<(), json::Error> {
    for listed in agents {
        let agent = &listed.identity;
        items.item().object(|item| {
            item.member("agent").str(&agent.agent.to_string())?;
            workload(item, agent.workload.as_ref())?;
            item.member("name").str(&agent.name)?;
            match agent.fingerprint() {
                Some(fingerprint) => item.member("fingerprint").base64url(&fingerprint)?,
                None => item.member("fingerprint").null()?,
            }
            item.member("route").str(route(listed.route))?;
            item.member("created").u64(agent.created.as_secs())?;
            let Some(grant) = &listed.grant else {
                return item.member("grant").null();
            };
            item.member("grant").object(|out| {
                out.member("revision").str(&grant.revision.to_string())?;
                match grant.chain.last() {
                    Some(parent) => out.member("parent").str(&parent.agent.to_string())?,
                    None => out.member("parent").null()?,
                }
                out.member("permissions")
                    .array(|items| permissions(items, &grant.permissions))?;
                allowance(out, grant.allowance)?;
                out.member("deadline").u64(grant.deadline.as_secs())?;
                out.member("issued").u64(grant.issued.as_secs())?;
                match grant.last_use {
                    Some(used) => out.member("lastUse").u64(used.as_secs())?,
                    None => out.member("lastUse").null()?,
                }
                out.member("spent").array(|items| spent(items, &grant.spent))?;
                let Some(alone) = &listed.alone else {
                    return out.member("alone").null();
                };
                out.member("alone").object(|out| {
                    out.member("most").object(|out| {
                        let mut most = alone.most.iter();
                        most.try_for_each(|(unit, most)| out.member(&unit.to_string()).str(&most.to_string()))
                    })?;
                    out.member("unlimited").array(|items| named(items, &alone.unlimited))
                })
            })
        })?;
    }
    Ok(())
}

/// The items `{"resource":…,"action":…}` of `permissions`.
pub(super) fn named<'a>(
    items: &mut json::Array<'_>,
    permissions: impl IntoIterator<Item = &'a (Id<Action>, Id<Resource>)>,
) -> Result<(), json::Error> {
    permissions.into_iter().try_for_each(|(action, resource)| {
        items.item().object(|item| {
            item.member("resource").str(&resource.to_string())?;
            item.member("action").str(&action.to_string())
        })
    })
}

/// The member `allowance` of a grant: `{"children":…,"depth":…,"approval":…}`, or null.
pub(super) fn allowance(out: &mut json::Object<'_>, allowance: Option<Allowance>) -> Result<(), json::Error> {
    let Some(allowance) = allowance else {
        return out.member("allowance").null();
    };
    out.member("allowance").object(|out| {
        out.member("children").u64(allowance.children.into())?;
        out.member("depth").u64(allowance.depth.into())?;
        out.member("approval").bool(allowance.approval == Approval::Required)
    })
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

/// The answer of a grant: `{"agent","permissions","deadline"}`, with the permissions that the grant keeps.
pub(super) fn granted(grant: &grant::Grant) -> Answer {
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

/// The public key of an agent in the base64url `text`.
pub(super) fn public_key(text: &str) -> Result<Box<[u8; KEY_BYTES]>, Problem> {
    let key = base64url(text)?.into_boxed_slice();
    key.try_into().map_err(|_| refuse())
}

/// The terms of a grant in the JSON object `body` ([`grant_terms`]), and its string members `names`, in their order. A
/// missing member refuses.
pub(super) fn grant_body<const N: usize>(body: &[u8], names: [&str; N]) -> Result<([String; N], Terms), Problem> {
    let (found, terms) = grant_terms(body, names)?;
    Ok((required(found)?, terms))
}

/// The terms of a grant in the JSON object `body`, `{"deadline","permissions":[{"resource","action","approval",
/// "budget"}],"allowance":{"children","depth","approval"},"claims":{…}}`, and its string members `names`, in their order.
/// Each claim of a workload is a string. The optional budget is `{"unit","limit","period","threshold"}`: no period for
/// the whole grant, and no threshold for none. A permission with no resource or action, a budget with no unit or limit,
/// a threshold with the approval mark, or a member of another type refuses.
fn grant_terms<const N: usize>(body: &[u8], names: [&str; N]) -> Result<([Option<String>; N], Terms), Problem> {
    let number = |value: json::Value<'_, '_, '_>| value.number()?.to_u64();
    let (mut deadline, mut permissions, mut allowance, mut claims) = (None, Vec::new(), None, Vec::new());
    let mut scratch = [Slot::EMPTY; 64];
    let found = json::read(body, &GRANT, Rfc8259, &mut scratch, |reader| {
        texts(reader.value(), names, |key, value| {
            if *key == "deadline" {
                deadline = Some(Duration::from_secs(number(value)?));
            } else if *key == "allowance" {
                let mut approval = false;
                let numbers = members(value, ["children", "depth"], number, |key, value| {
                    if *key != "approval" {
                        return value.skip();
                    }
                    approval = value.bool()?;
                    Ok(())
                })?;
                allowance = Some((numbers, approval));
            } else if *key == "claims" {
                let mut members = value.members()?;
                while let Some((name, value)) = members.next()? {
                    claims.push((text(&name)?, text(&value.str()?)?));
                }
            } else if *key == "permissions" {
                let mut elements = value.elements()?;
                while let Some(element) = elements.next()? {
                    let (mut approval, mut budget) = (false, None);
                    let found = texts(element, ["resource", "action"], |key, value| {
                        if *key == "approval" {
                            approval = value.bool()?;
                        } else if *key == "budget" {
                            let mut unit = None;
                            let numbers = members(value, ["limit", "period", "threshold"], number, |key, value| {
                                if *key != "unit" {
                                    return value.skip();
                                }
                                unit = Some(text(&value.str()?)?);
                                Ok(())
                            })?;
                            budget = Some((unit, numbers));
                        } else {
                            value.skip()?;
                        }
                        Ok(())
                    })?;
                    permissions.push((found, approval, budget));
                }
            } else {
                value.skip()?;
            }
            Ok(())
        })
    });
    let found = found.map_err(invalid)?;
    let count = |number: Option<u64>| u8::try_from(number.ok_or_else(refuse)?).map_err(|_| refuse());
    let allowance = match allowance {
        Some(([children, depth], approval)) => Some(Allowance {
            children: count(children)?,
            depth: count(depth)?,
            approval: if approval {
                Approval::Required
            } else {
                Approval::NotRequired
            },
        }),
        None => None,
    };
    let permissions = permissions.into_iter().map(|(found, approval, budget)| {
        let [resource, action] = required(found)?;
        let (budget, threshold) = match budget {
            Some((unit, [limit, period, threshold])) => {
                let unit = unit.ok_or_else(refuse)?.parse()?;
                let limit = limit.and_then(NonZeroU64::new).ok_or_else(refuse)?;
                let window = period.map_or(Window::Grant, |period| Window::Period(Duration::from_secs(period)));
                (Some(Budget::new(unit, limit, window)), threshold)
            }
            None => (None, None),
        };
        Ok(Permission {
            resource: resource.parse()?,
            action: action.parse()?,
            approval: match (approval, threshold) {
                (true, None) => Approval::Required,
                (false, Some(threshold)) => Approval::Above(threshold),
                (false, None) => Approval::NotRequired,
                (true, Some(_)) => return Err(refuse()),
            },
            budget,
        })
    });
    let terms = Terms {
        deadline,
        permissions: permissions.collect::<Result<_, Problem>>()?,
        allowance,
        claims,
    };
    Ok((found, terms))
}

/// The problem of the refused check `error` of the agent of `request`. An OAuth client starts again only after `401`, so
/// this is the answer when a new token or a new consent serves: after a change or the end of the grant, after a change of the
/// policy, and after an emergency rotation of the issuer key.
fn refused<B, E: core::error::Error + Send + Sync + 'static>(request: &Request<B>, error: auth::Error<E>) -> Problem {
    match error {
        auth::Error::Grant(
            grant::Error::Revision
            | grant::Error::NoGrant
            | grant::Error::NotEnrolled
            | grant::Error::Expired
            | grant::Error::Policy
            | grant::Error::IssuerRetired,
        ) if request.headers().contains_key(AUTHORIZATION) => Problem::new(REFUSED, error),
        error => error.into(),
    }
}

/// The answer of a change that open holds can follow ([`Ack`]): the members of `members`. When the change is not done, it
/// is `202`, also with `"until":…,"holds":[{"operation":…,"agent":…,"deadline":…}]`, each time in seconds since the Unix
/// epoch and each operation in base64url.
pub(super) fn acked(ack: &Ack, members: impl Fn(&mut json::Object<'_>) -> Result<(), json::Error>) -> Answer {
    let mut response = reply(|place| {
        place.object(|out| {
            members(out)?;
            let Ack::Pending { holds, until } = ack else {
                return Ok(());
            };
            out.member("until").u64(until.as_secs())?;
            out.member("holds").array(|items| {
                for hold in holds {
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
    if matches!(ack, Ack::Pending { .. }) {
        *response.status_mut() = http::StatusCode::ACCEPTED;
    }
    Ok(response)
}
