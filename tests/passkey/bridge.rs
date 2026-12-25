//! The bearer bridge: an MCP client that alice approves gets a short-lived access token from the grant of a client
//! agent, and the resource checks each request against that grant and her current authority.

use core::num::NonZeroU64;
use core::time::Duration;

use rsauthnz::authz::{self, Granted};
use rsauthnz::bridge::{
    self, Bridge, Client, Document, Documents, Error as BridgeError, Exchange, Format, Refusal, Resource, Scope, Token,
};
use rsauthnz::credential::{Claims, Draft as CredentialDraft, Serial, Subject};
use rsauthnz::grant::{Approval, Budget, Draft, Error, Grants, Permission, Window};
use rsauthnz::id::{Agent, Id};
use rsauthnz::jose::dpop::Proof;
use rsauthnz::jose::{self, Kind as JwtKind};
use rsauthnz::limits::Limits;
use rsauthnz::store::driver::Plan;
use rsauthnz::store::driver::Stamp;
use rsauthnz::transition::{Audit, OperationId, Outcome, Proposal};
use rsauthnz_conformance::suite::Subject as _;

use super::{Grantor, action, audience, budget, permission, refused, resource, time};
use crate::{alice, at, ready};

/// The issuer URI of the bridge, and the URI of its token endpoint.
const ISSUER: &str = "https://acme.test";
const TOKEN_URI: &str = "https://acme.test/oauth/token";

/// The MCP server: a resource that verifies native tokens.
const MCP: &str = "https://mcp.acme.test/mcp";

/// A second native resource, which no grant of the tests names.
const CI: &str = "https://ci.acme.test/api";

/// A resource outside the family, which takes JWT access tokens.
const REPORTS: &str = "https://reports.acme.test/api";

/// Two resources that take reference tokens and introspect them, with the seeds of their introspection secrets.
const DOCS: &str = "https://docs.acme.test/api";
const WIKI: &str = "https://wiki.acme.test/api";
const DOCS_SECRET: u8 = 21;
const WIKI_SECRET: u8 = 22;

/// The answer of introspection for a token that is not active.
const INACTIVE: &str = r#"{"active":false}"#;

/// The client: an MCP client with a loopback redirect URI.
const CLIENT: &str = "https://claude.example/oauth/client.json";
const REDIRECT: &str = "http://127.0.0.1:33418/callback";

/// The code verifier and its S256 code challenge of RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[path = "client_documents.rs"]
mod client_documents;

/// The bridge of the authority of `grants`: one client, the three resources, and the scopes of the repository actions,
/// with the clients of metadata documents if `documents` says so.
fn bridge(grants: &Grants, documents: Documents) -> Bridge {
    let client = Client {
        id: CLIENT.into(),
        name: "Claude".into(),
        redirects: vec![REDIRECT.into()],
        jwks: None,
    };
    let resources = vec![
        Resource {
            uri: MCP.into(),
            audience: audience("mcp"),
            format: Format::Native,
        },
        Resource {
            uri: CI.into(),
            audience: audience("ci"),
            format: Format::Native,
        },
        Resource {
            uri: REPORTS.into(),
            audience: audience("reports"),
            format: Format::Jwt,
        },
        Resource {
            uri: DOCS.into(),
            audience: audience("docs"),
            format: Format::Reference {
                introspection: secret(DOCS_SECRET).1,
            },
        },
        Resource {
            uri: WIKI.into(),
            audience: audience("wiki"),
            format: Format::Reference {
                introspection: secret(WIKI_SECRET).1,
            },
        },
    ];
    let scopes = ["repo.read", "repo.write"]
        .map(|name| Scope {
            name: name.into(),
            action: action(name),
        })
        .to_vec();
    Bridge::new(
        grants.clone(),
        ISSUER,
        [7; 32],
        vec![client],
        resources,
        scopes,
        documents,
    )
    .expect("a bridge")
}

/// The introspection secret of the seed `seed`, and its digest.
fn secret(seed: u8) -> (rscrypto::SecretString, [u8; 32]) {
    let mut random = rscrypto::ChaCha20Rng::from_seed([seed; 32]);
    bridge::introspection_secret(&mut random).expect("a secret")
}

/// The `Authorization` field of HTTP Basic for the resource `uri` with the secret `secret` (RFC 6749, section 2.3.1).
fn basic(uri: &str, secret: &str) -> String {
    let pair = format!("{}:{secret}", encode(uri));
    let mut out = vec![0; 4 * pair.len().div_ceil(3)];
    let text = rscodec::base64::Profile::Standard
        .encode(pair.as_bytes(), &mut out)
        .expect("base64");
    format!("Basic {}", core::str::from_utf8(text).expect("ASCII"))
}

/// The form encoding of `text`: each byte other than a letter, a digit, `-`, `.`, `_`, and `~` as `%XX`.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

/// The query of an authorization request of the client for `at_resource` with the scope `repo.read`, then `extra`.
fn query(at_resource: &str, extra: &str) -> String {
    query_of(CLIENT, REDIRECT, at_resource, extra)
}

/// The query of an authorization request of `client` with the redirect URI `redirect` for `at_resource` with the scope
/// `repo.read`, then `extra`.
fn query_of(client: &str, redirect: &str, at_resource: &str, extra: &str) -> String {
    format!(
        "response_type=code&client_id={}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&resource={}&scope=repo.read{extra}",
        encode(client),
        encode(redirect),
        encode(at_resource),
    )
}

/// The value of the parameter `name` of the query of the address `location`, which holds no escape.
fn parameter<'a>(location: &'a str, name: &str) -> Option<&'a str> {
    let (_, query) = location.split_once('?')?;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

/// Why a request with a token refused: the token, before the check, or the check of the grant.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    Token(BridgeError),
    Grant(Error),
}

/// The refusal of a token whose credential refused with `cose`.
fn credential(cose: rsauthnz::cose::Error) -> Refused {
    Refused::Token(BridgeError::Credential(rsauthnz::credential::Error::Cose(cose)))
}

/// Alice, the grantor of the grant tests, the bridge of her authority, and the client of the requests: the configured
/// client, or the client of a metadata document.
struct Mcp {
    grantor: Grantor,
    bridge: Bridge,
    client: &'static str,
    document: Option<Document>,
}

impl Mcp {
    fn new() -> Self {
        let grantor = Grantor::new();
        let bridge = bridge(&grantor.grants, Documents::Off);
        Self {
            grantor,
            bridge,
            client: CLIENT,
            document: None,
        }
    }

    /// The approval by alice at `seconds` of the request for `at_resource`: the read of `repo-x` until `deadline`. It
    /// gives the redirect that the commit releases, and the client agent.
    fn approve(&mut self, at_resource: &str, deadline: Duration, seconds: u64) -> (String, Id<Agent>) {
        let query = query_of(self.client, REDIRECT, at_resource, "");
        let authorization = self
            .bridge
            .authorization(&query, self.document.as_ref())
            .expect("a request");
        let (_, fresh) = self.grantor.world.session();
        let world = &mut self.grantor.world;
        let anchor = world.agents.anchor(
            &mut world.site.node.memory,
            fresh.account(),
            &mut world.site.node.driver,
        );
        let anchor = super::ready(anchor).expect("the anchor");
        let site = &mut world.site;
        let read = [permission("repo-x", "repo.read")];
        let approve = self.bridge.approve(
            &mut site.node.memory,
            &fresh,
            &authorization,
            &read,
            deadline,
            &self.grantor.policy,
            &anchor,
            at(seconds),
            &mut site.random,
            &mut site.node.driver,
        );
        let (proposal, plan, approved) = super::ready(approve).expect("an approval");
        let agent = approved.agent().clone();
        let outcome = self.grantor.world.commit((proposal, plan));
        (approved.release(outcome).expect("the redirect"), agent)
    }

    /// The exchange of the token request of the client with `code`, `verifier`, and `at_resource` at `seconds`.
    fn exchange(
        &mut self,
        code: &str,
        verifier: &str,
        at_resource: &str,
        seconds: u64,
    ) -> Result<Exchange, BridgeError> {
        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={}&code_verifier={verifier}&resource={}",
            encode(REDIRECT),
            encode(self.client),
            encode(at_resource),
        );
        self.post(&body, seconds)
    }

    /// The answer of the token endpoint to the form body `body` at `seconds`.
    fn post(&mut self, body: &str, seconds: u64) -> Result<Exchange, BridgeError> {
        self.post_with(body, None, seconds)
    }

    /// The answer of the token endpoint to the form body `body` with the DPoP proof `proof` at `seconds`.
    fn post_with(&mut self, body: &str, proof: Option<&str>, seconds: u64) -> Result<Exchange, BridgeError> {
        let proof = proof
            .map(|proof| Proof::check(proof, "POST", TOKEN_URI, None, at(seconds), &mut budget()))
            .transpose()
            .map_err(BridgeError::Dpop)?;
        let handle = self.grantor.issuer.handle();
        let site = &mut self.grantor.world.site;
        let exchange = self.bridge.exchange(
            &mut site.node.memory,
            body.as_bytes(),
            proof.as_ref(),
            self.document.as_ref(),
            &handle,
            &self.grantor.policy,
            at(seconds),
            &mut site.random,
            &mut site.node.driver,
        );
        ready(exchange).map_err(|failure| match failure {
            rsauthnz::store::Failure::Refused(error) => error,
            rsauthnz::store::Failure::Store(error) => panic!("the read failed: {error:?}"),
        })
    }

    /// The token of an exchange that gives one: custody signs it, unless it is a reference token, and its commit
    /// releases it.
    fn token(&mut self, exchange: Exchange) -> Token {
        let (proposal, plan, awaiting) = match exchange {
            Exchange::Issue(pending) => {
                let signature = self.grantor.issuer.sign(&pending.to_be_signed());
                pending.finish(&signature, &mut budget()).expect("a signed token")
            }
            Exchange::Reference(proposal, plan, awaiting) => (*proposal, plan, *awaiting),
            Exchange::Reused(..) => panic!("an exchange that issues a token"),
        };
        let outcome = self.grantor.world.commit((proposal, plan));
        awaiting.release(outcome).expect("the commit releases the token")
    }

    /// The introspection answer at `seconds` for `token`, with the HTTP Basic credentials of a resource URI and the
    /// secret of a seed, or with none.
    fn introspect(
        &mut self,
        credentials: Option<(&str, u8)>,
        token: &str,
        seconds: u64,
    ) -> Result<String, BridgeError> {
        let authorization = credentials.map(|(uri, seed)| basic(uri, secret(seed).0.as_str()));
        let body = format!("token={token}");
        let site = &mut self.grantor.world.site;
        let answer = self.bridge.introspect(
            &mut site.node.memory,
            authorization.as_deref(),
            body.as_bytes(),
            &self.grantor.policy,
            at(seconds),
        );
        ready(answer)
            .map(|answer| String::from_utf8(answer).expect("UTF-8"))
            .map_err(|failure| match failure {
                rsauthnz::store::Failure::Refused(error) => error,
                rsauthnz::store::Failure::Store(error) => panic!("the read failed: {error:?}"),
            })
    }

    /// The token of the code of a new approval at `seconds` for `at_resource` until `deadline`, and its client agent.
    fn connect(&mut self, at_resource: &str, deadline: Duration, seconds: u64) -> (Token, Id<Agent>) {
        let (redirect, agent) = self.approve(at_resource, deadline, seconds);
        let code = parameter(&redirect, "code").expect("a code").to_owned();
        let exchange = self
            .exchange(&code, VERIFIER, at_resource, seconds + 1)
            .expect("an exchange");
        (self.token(exchange), agent)
    }

    /// The check of the read of `repo-x` at `seconds` by the request with the native token `token` at `at_resource`.
    fn check(&mut self, token: &str, at_resource: &str, seconds: u64) -> Result<Granted, Refused> {
        let configured = self.bridge.resource(at_resource).expect("a resource");
        let profile = self
            .bridge
            .profile(self.grantor.issuer.key(), configured)
            .expect("a profile");
        let evidence = bridge::bearer(token, &profile, at(seconds), &mut budget()).map_err(Refused::Token)?;
        let (read, repository) = (action("repo.read"), resource("repo-x"));
        let check = authz::check_agent(
            &self.grantor.grants,
            &mut self.grantor.world.site.node.memory,
            &evidence,
            &read,
            &repository,
            &self.grantor.policy,
            at(seconds),
        );
        ready(check).map_err(|failure| Refused::Grant(refused(failure)))
    }
}

/// The client exchanges its code once, with its verifier, for a token of the resource. The redirect names the issuer
/// (RFC 9207) and returns the state. Each request with the token checks the grant of the client agent of alice, and
/// the scope names the agent and alice apart. The response gives the granted resource actions, and `Debug` never
/// shows the token.
#[test]
fn an_approved_client_exchanges_its_code_once_for_a_token_that_the_resource_checks() {
    let mut mcp = Mcp::new();
    let (redirect, agent) = mcp.approve(MCP, time(3600), 30);
    assert!(redirect.starts_with(&format!("{REDIRECT}?code=")));
    assert_eq!(parameter(&redirect, "state"), Some("xyz"));
    assert_eq!(parameter(&redirect, "iss"), Some("https%3A%2F%2Facme.test"));

    let code = parameter(&redirect, "code").expect("a code").to_owned();
    let exchange = mcp.exchange(&code, VERIFIER, MCP, 31).expect("an exchange");
    let token = mcp.token(exchange);
    // The default lifetime of 15 minutes ends before the grant deadline.
    assert_eq!(token.expires(), time(31 + 900));
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    assert!(
        json.contains(r#""token_type":"Bearer","expires_in":900,"refresh_token":""#)
            && json.contains(r#","scope":"repo.read","#),
        "{json}"
    );
    assert!(
        json.ends_with(r#""authorization_details":[{"type":"resource_actions","identifier":"acme:repo-x","actions":["acme:repo.read"]}]}"#),
        "{json}"
    );
    assert!(!format!("{token:?}").contains(token.access_token()));

    let scope = mcp.check(token.access_token(), MCP, 40).expect("a use");
    assert_eq!((scope.agent(), scope.owner()), (&agent, &alice()));
    assert_ne!(scope.agent().to_string(), alice().to_string());
}

/// A second use of a code refuses, and its commit revokes the client agent and its grant (OAuth 2.1, RFC 9700): the
/// token of the first use refuses at its next request.
#[test]
fn a_second_use_of_a_code_revokes_the_grant_of_the_code() {
    let mut mcp = Mcp::new();
    let (redirect, _) = mcp.approve(MCP, time(3600), 30);
    let code = parameter(&redirect, "code").expect("a code").to_owned();
    let first = mcp.exchange(&code, VERIFIER, MCP, 31).expect("an exchange");
    let token = mcp.token(first);

    let Exchange::Reused(proposal, plan, BridgeError::Code) =
        mcp.exchange(&code, VERIFIER, MCP, 32).expect("a second use")
    else {
        panic!("a second use revokes the grant");
    };
    assert!(matches!(
        mcp.grantor.world.commit((*proposal, plan)),
        Outcome::Accepted(_)
    ));
    assert_eq!(
        mcp.check(token.access_token(), MCP, 33).err(),
        Some(Refused::Grant(Error::NotEnrolled))
    );
    assert_eq!(mcp.exchange(&code, VERIFIER, MCP, 34).err(), Some(BridgeError::Code));
}

/// The exchange refuses a wrong verifier (RFC 7636), another redirect URI or client, a code after its 60 seconds, and a
/// resource that the grant does not name. Each refusal leaves the code for its client.
#[test]
fn an_exchange_refuses_a_wrong_verifier_redirect_client_resource_or_an_ended_code() {
    let mut mcp = Mcp::new();
    let (redirect, _) = mcp.approve(MCP, time(3600), 30);
    let code = parameter(&redirect, "code").expect("a code").to_owned();
    let wrong = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXX";
    assert_eq!(mcp.exchange(&code, wrong, MCP, 31).err(), Some(BridgeError::Verifier));
    assert_eq!(mcp.exchange(&code, "short", MCP, 31).err(), Some(BridgeError::Verifier));
    assert_eq!(mcp.exchange(&code, VERIFIER, CI, 31).err(), Some(BridgeError::Target));
    let body = |redirect: &str, client: &str| {
        format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={}&code_verifier={VERIFIER}",
            encode(redirect),
            encode(client),
        )
    };
    for (body, refusal) in [
        (body("http://127.0.0.1:33419/callback", CLIENT), BridgeError::Redirect),
        (body(REDIRECT, "https://other.example/client.json"), BridgeError::Client),
        (
            body(REDIRECT, CLIENT).replace("authorization_code", "client_credentials"),
            BridgeError::GrantType,
        ),
    ] {
        assert_eq!(mcp.post(&body, 31).err(), Some(refusal), "{refusal:?}");
    }
    assert_eq!(
        mcp.exchange(&code, VERIFIER, MCP, 30 + 60).err(),
        Some(BridgeError::Code)
    );
}

/// A refusal before the client and its redirect URI are known shows the error and redirects nowhere. Each later
/// refusal redirects to the client with its code (RFC 6749, section 4.1.2.1), the state, and the issuer: no S256 code
/// challenge, another response type, an unknown resource or scope, and authorization details of another type. A
/// human who declines sends the client `access_denied`.
#[test]
fn an_authorization_request_refuses_before_consent_and_redirects_only_to_a_known_client() {
    let mcp = Mcp::new();
    let shown = |query: &str| match mcp.bridge.authorization(query, None) {
        Err(Refusal::Show(error)) => error,
        other => panic!("a shown refusal, not {other:?}"),
    };
    assert_eq!(
        shown(&query(MCP, "").replace("claude.example", "evil.example")),
        BridgeError::Client
    );
    assert_eq!(
        shown(&query(MCP, "").replace("callback", "other")),
        BridgeError::Redirect
    );
    assert_eq!(
        shown(&format!("{}&state=again", query(MCP, ""))),
        BridgeError::Malformed
    );

    let redirected = |query: &str| match mcp.bridge.authorization(query, None) {
        Err(Refusal::Redirect { location, .. }) => location,
        other => panic!("a redirect, not {other:?}"),
    };
    let details = encode(r#"[{"type":"payment","actions":["acme:repo.read"]}]"#);
    for (query, code) in [
        (
            query(MCP, "").replace("code_challenge_method=S256", "code_challenge_method=plain"),
            "invalid_request",
        ),
        (
            query(MCP, "").replace(&format!("code_challenge={CHALLENGE}&"), ""),
            "invalid_request",
        ),
        (
            query(MCP, "").replace("response_type=code", "response_type=token"),
            "unsupported_response_type",
        ),
        (query("https://unknown.acme.test/mcp", ""), "invalid_target"),
        (query(MCP, "+admin"), "invalid_scope"),
        (
            query(MCP, &format!("&authorization_details={details}")),
            "invalid_authorization_details",
        ),
    ] {
        let location = redirected(&query);
        assert_eq!(parameter(&location, "error"), Some(code), "{query}");
        assert_eq!(parameter(&location, "state"), Some("xyz"));
        assert_eq!(parameter(&location, "iss"), Some("https%3A%2F%2Facme.test"));
    }

    let details = encode(r#"[{"type":"resource_actions","identifier":"acme:repo-x","actions":["acme:repo.write"]}]"#);
    let authorization = mcp
        .bridge
        .authorization(&query(MCP, &format!("&authorization_details={details}")), None)
        .expect("a request");
    assert_eq!(authorization.requested().len(), 2);
    assert_eq!(authorization.requested()[1].resource, Some(resource("repo-x")));
    let denied = authorization.deny();
    assert_eq!(parameter(&denied, "error"), Some("access_denied"));
    assert_eq!(parameter(&denied, "state"), Some("xyz"));
}

/// The token of one resource refuses at another: its audience binds the resource.
#[test]
fn a_token_of_one_resource_refuses_at_another_resource() {
    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(MCP, time(3600), 30);
    assert_eq!(
        mcp.check(token.access_token(), CI, 40).err(),
        Some(credential(rsauthnz::cose::Error::Audience))
    );
}

/// The check reads the current grant, so the next request after alice revokes the grant refuses, with no wait for the
/// end of the token.
#[test]
fn the_next_request_after_a_revocation_of_the_grant_refuses() {
    let mut mcp = Mcp::new();
    let (token, agent) = mcp.connect(MCP, time(3600), 30);
    mcp.check(token.access_token(), MCP, 40).unwrap();

    let (access, _) = mcp.grantor.world.session();
    let site = &mut mcp.grantor.world.site;
    let revoke = mcp
        .grantor
        .grants
        .revoke(&mut site.node.memory, &access, &agent, at(41), &mut site.random);
    let revocation = ready(revoke).map_err(refused).expect("a revocation");
    assert!(matches!(mcp.grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert_eq!(
        mcp.check(token.access_token(), MCP, 42).err(),
        Some(Refused::Grant(Error::NoGrant))
    );
}

/// A token never outlives its grant. A JWT access token for a resource outside the family ends at the grant
/// deadline, so its verifier, which has no store, refuses it after the deadline.
#[test]
fn a_token_ends_at_the_grant_deadline() {
    let mut mcp = Mcp::new();
    let deadline = time(300);
    let (native, _) = mcp.connect(MCP, deadline, 30);
    assert_eq!(native.expires(), deadline);
    assert_eq!(
        mcp.check(native.access_token(), MCP, 300).err(),
        Some(credential(rsauthnz::cose::Error::Expired))
    );

    let (jwt, _) = mcp.connect(REPORTS, deadline, 40);
    assert_eq!(jwt.expires(), deadline);
    let profile = jose::Profile::new(
        rsauthnz::crypto::Algorithm::MlDsa65EcdsaP256,
        JwtKind::Access,
        ISSUER,
        REPORTS,
        Limits::default(),
    )
    .expect("a profile")
    .with_key(None, mcp.grantor.issuer.key())
    .expect("the issuer key");
    // Each reading of the tests has a bound of 1 second, so its latest time is 1 second later.
    profile.verify_jwt(jwt.access_token(), at(298)).unwrap();
    assert_eq!(
        profile.verify_jwt(jwt.access_token(), at(300)).err(),
        Some(jose::Error::Expired)
    );
}

/// A JWT access token of RFC 9068 names alice as `sub`, the client agent as `act.sub` (RFC 8693), the client as
/// `client_id`, the resource as `aud`, and the granted resource actions.
#[test]
fn a_jwt_names_the_owner_as_subject_and_the_client_agent_as_actor() {
    let mut mcp = Mcp::new();
    let (jwt, agent) = mcp.connect(REPORTS, time(3600), 30);
    let profile = jose::Profile::new(
        rsauthnz::crypto::Algorithm::MlDsa65EcdsaP256,
        JwtKind::Access,
        ISSUER,
        REPORTS,
        Limits::default(),
    )
    .expect("a profile")
    .with_key(None, mcp.grantor.issuer.key())
    .expect("the issuer key");
    let verified = profile
        .verify_jwt(jwt.access_token(), at(32))
        .expect("a JWT access token");
    let claims = verified.claims();
    assert_eq!(claims.sub.as_deref(), Some(alice().to_string().as_str()));
    assert_eq!(claims.client_id.as_deref(), Some(CLIENT));
    assert_eq!(claims.scope.as_deref(), Some("repo.read"));
    let payload = core::str::from_utf8(verified.jws().payload()).expect("UTF-8");
    assert!(payload.contains(&format!(r#""act":{{"sub":"{agent}"}}"#)), "{payload}");
    assert!(
        payload.contains(r#""identifier":"acme:repo-x","actions":["acme:repo.read"]"#),
        "{payload}"
    );
}

/// A bearer token that names an enrolled agent refuses: an enrolled agent proves its key at each request.
#[test]
fn a_bearer_token_for_an_enrolled_agent_refuses() {
    let mut mcp = Mcp::new();
    let enrolled = mcp.grantor.agent.started.agent.clone();
    let claims = Claims::new(
        Id::new("acme", "agents").expect("an identifier"),
        audience("mcp"),
        Subject::Agent {
            agent: enrolled,
            owner: alice(),
            revision: Stamp { clock: 1, identity: 1 },
        },
        bridge::purpose(),
        Serial(mcp.grantor.world.site.node.driver.allocate().expect("a serial")),
        time(86_400),
    );
    let draft = CredentialDraft::credential(&mcp.grantor.issuer.key(), &claims, None, at(30)).expect("a draft");
    let signature = mcp.grantor.issuer.sign(&draft.to_be_signed());
    let audit = Audit {
        actor: rsauthnz::id::Principal::Human(alice()),
        action: Id::new("acme", "forge").expect("an identifier"),
        time: at(30),
    };
    let operation = OperationId::new(b"forged-bearer").expect("an identity");
    let mut proposal =
        Proposal::new(operation, audit, &rsauthnz::cbor::Value::Null, Limits::default()).expect("a proposal");
    draft.record(&mut proposal).expect("the issuance record");
    proposal
        .prepare(draft.finish(&signature, &mut budget()).expect("a credential"))
        .expect("the issuance record");
    let bytes = match mcp.grantor.world.commit((proposal, Plan::default())) {
        Outcome::Accepted(receipt) => receipt.artifact().expect("the credential").to_vec(),
        outcome => panic!("the issuance gave {outcome:?}"),
    };
    let mut text = vec![
        0;
        rscodec::base64::Profile::Url
            .encoded_len(bytes.len())
            .expect("a length")
    ];
    let len = rscodec::base64::Profile::Url
        .encode(&bytes, &mut text)
        .expect("base64url")
        .len();
    text.truncate(len);
    let token = String::from_utf8(text).expect("ASCII");
    assert_eq!(mcp.check(&token, MCP, 31).err(), Some(Refused::Grant(Error::Holder)));
}

/// A code pays for no anchor: a restore ends each code, so a code from before the restore refuses after it.
#[test]
fn a_restore_ends_each_code() {
    let mut mcp = Mcp::new();
    let (redirect, _) = mcp.approve(MCP, time(3600), 30);
    let code = parameter(&redirect, "code").expect("a code").to_owned();
    let node = &mut mcp.grantor.world.site.node;
    let snapshot = node.memory.snapshot();
    node.memory.restore(&snapshot);
    node.driver.restore(at(0)).expect("a restore");
    node.run();
    assert_eq!(mcp.exchange(&code, VERIFIER, MCP, 31).err(), Some(BridgeError::Code));
}

/// The metadata of RFC 8414 advertises the S256 code challenge and the `iss` response parameter, which an MCP client
/// needs, and the metadata of RFC 9728 names the issuer as the authorization server of the resource.
#[test]
fn the_metadata_advertises_s256_the_issuer_parameter_and_the_authorization_server() {
    let mcp = Mcp::new();
    let server = mcp
        .bridge
        .server_metadata("https://acme.test/authorize", "https://acme.test/token");
    let server = String::from_utf8(server).expect("UTF-8");
    for member in [
        r#""issuer":"https://acme.test""#,
        r#""code_challenge_methods_supported":["S256"]"#,
        r#""authorization_response_iss_parameter_supported":true"#,
        r#""token_endpoint_auth_methods_supported":["none"]"#,
    ] {
        assert!(server.contains(member), "{server}");
    }
    let resource = mcp.bridge.resource(MCP).expect("a resource");
    let metadata = String::from_utf8(mcp.bridge.resource_metadata(resource)).expect("UTF-8");
    assert!(
        metadata
            .starts_with(r#"{"resource":"https://mcp.acme.test/mcp","authorization_servers":["https://acme.test"]"#),
        "{metadata}"
    );
}

impl Mcp {
    /// The answer of the token endpoint to a refresh with the refresh token `refresh` at `seconds`.
    fn refresh(&mut self, refresh: &str, seconds: u64) -> Result<Exchange, BridgeError> {
        let body = format!(
            "grant_type=refresh_token&refresh_token={refresh}&client_id={}",
            encode(self.client)
        );
        self.post(&body, seconds)
    }

    /// The JSON body of the token that a refresh with `refresh` at `seconds` releases.
    fn refreshed(&mut self, refresh: &str, seconds: u64) -> String {
        let exchange = self.refresh(refresh, seconds).expect("a refresh");
        let token = self.token(exchange);
        String::from_utf8(token.json().expect("a body")).expect("UTF-8")
    }
}

/// The value of the string member `name` of the JSON body `json`, which holds no escape in it.
fn member(json: &str, name: &str) -> String {
    let (_, rest) = json.split_once(&format!(r#""{name}":""#)).expect("the member");
    rest.split_once('"').expect("the end of the member").0.to_owned()
}

/// Contract: a refresh with the current refresh token gives a new access token and a new refresh token, and the
/// earlier refresh token is no longer current. A second use of the previous token revokes the client agent and its
/// grant: each later request and refresh refuses. `Debug` shows no refresh token.
#[test]
fn a_refresh_rotates_its_token_and_a_reuse_of_the_previous_token_revokes_the_family() {
    let mut mcp = Mcp::new();
    let (token, agent) = mcp.connect(MCP, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let first = member(&json, "refresh_token");
    assert_eq!(first.len(), 75);
    assert!(!format!("{token:?}").contains(&first));

    let refreshed = mcp.refreshed(&first, 40);
    let second = member(&refreshed, "refresh_token");
    assert_ne!(second, first);
    let access = member(&refreshed, "access_token");
    let scope = mcp.check(&access, MCP, 41).expect("a use");
    assert_eq!((scope.agent(), scope.owner()), (&agent, &alice()));

    let Exchange::Reused(proposal, plan, BridgeError::Refresh) = mcp.refresh(&first, 42).expect("a reuse") else {
        panic!("a reuse revokes the family");
    };
    crate::events::states(&proposal, 8, &["user", "acme:alice", "application", &agent.to_string()]);
    assert!(matches!(
        mcp.grantor.world.commit((*proposal, plan)),
        Outcome::Accepted(_)
    ));
    assert_eq!(
        mcp.check(&access, MCP, 43).err(),
        Some(Refused::Grant(Error::NotEnrolled))
    );
    assert_eq!(
        mcp.refresh(&second, 43).err(),
        Some(BridgeError::Grant(Error::NotEnrolled))
    );
}

/// Contract: a refresh token of each earlier generation revokes the family, not only the previous one. So a thief who
/// refreshes twice before the client does not keep the grant. A text with the head of a real token and a wrong tag
/// refuses and revokes nothing, so a part of a token in a log cannot end a grant.
#[test]
fn a_token_of_each_earlier_generation_revokes_the_family_and_a_wrong_tag_revokes_nothing() {
    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(MCP, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let first = member(&json, "refresh_token");
    let second = member(&mcp.refreshed(&first, 40), "refresh_token");
    let refreshed = mcp.refreshed(&second, 41);
    let (third, access) = (member(&refreshed, "refresh_token"), member(&refreshed, "access_token"));

    // A character of the tag of the first token changes: the head stays, and the tag no longer verifies.
    let mut forged = first.clone().into_bytes();
    forged[50] = if forged[50] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).expect("UTF-8");
    assert_eq!(mcp.refresh(&forged, 42).err(), Some(BridgeError::Refresh));
    mcp.check(&access, MCP, 42).unwrap();

    let Exchange::Reused(proposal, plan, BridgeError::Refresh) = mcp.refresh(&first, 43).expect("a reuse") else {
        panic!("a token two generations earlier revokes the family");
    };
    assert!(matches!(
        mcp.grantor.world.commit((*proposal, plan)),
        Outcome::Accepted(_)
    ));
    assert_eq!(
        mcp.refresh(&third, 44).err(),
        Some(BridgeError::Grant(Error::NotEnrolled))
    );
}

/// Contract: a refresh that commits between the check of a reuse and its commit does not stop the revocation.
#[test]
fn a_refresh_at_the_same_time_does_not_stop_the_revocation_of_a_reuse() {
    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(MCP, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let first = member(&json, "refresh_token");
    let second = member(&mcp.refreshed(&first, 40), "refresh_token");

    let Exchange::Reused(proposal, plan, _) = mcp.refresh(&first, 41).expect("a reuse") else {
        panic!("the previous token revokes the family");
    };
    let third = member(&mcp.refreshed(&second, 41), "refresh_token");
    assert!(matches!(
        mcp.grantor.world.commit((*proposal, plan)),
        Outcome::Accepted(_)
    ));
    assert_eq!(
        mcp.refresh(&third, 42).err(),
        Some(BridgeError::Grant(Error::NotEnrolled))
    );
}

/// Contract: a refresh token dies with its grant: a refresh after a revocation of the grant, or at the grant deadline,
/// refuses. A token of another client, or a text that is not a refresh token, refuses.
#[test]
fn a_refresh_after_a_revocation_or_at_the_grant_deadline_refuses() {
    let mut mcp = Mcp::new();
    let (token, agent) = mcp.connect(MCP, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let refresh = member(&json, "refresh_token");
    let other = format!(
        "grant_type=refresh_token&refresh_token={refresh}&client_id={}",
        encode("https://other.example/client.json")
    );
    assert_eq!(mcp.post(&other, 40).err(), Some(BridgeError::Client));
    assert_eq!(mcp.refresh("not-a-refresh-token", 40).err(), Some(BridgeError::Refresh));
    assert_eq!(mcp.refresh(&refresh, 3_600).err(), Some(BridgeError::Refresh));

    let (access, _) = mcp.grantor.world.session();
    let revoke = mcp.grantor.grants.revoke(
        &mut mcp.grantor.world.site.node.memory,
        &access,
        &agent,
        at(41),
        &mut mcp.grantor.world.site.random,
    );
    let revocation = ready(revoke).expect("a revocation");
    assert!(matches!(mcp.grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert_eq!(
        mcp.refresh(&refresh, 42).err(),
        Some(BridgeError::Grant(Error::NoGrant))
    );
}

/// Contract: after the one stop of its owner (A447), a client agent refuses at its next request and at its next
/// refresh, as each agent of the owner does.
#[test]
fn the_one_stop_ends_each_client_agent_of_its_owner() {
    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(MCP, time(3600), 30);
    mcp.check(token.access_token(), MCP, 40).unwrap();
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let refresh = member(&json, "refresh_token");

    let (access, _) = mcp.grantor.world.session();
    let world = &mut mcp.grantor.world;
    let stop = world
        .agents
        .stop(&mut world.site.node.memory, &access, at(41), &mut world.site.random);
    let stop = ready(stop).expect("a stop");
    assert!(matches!(mcp.grantor.world.commit(stop), Outcome::Accepted(_)));
    assert_eq!(
        mcp.check(token.access_token(), MCP, 42).err(),
        Some(Refused::Grant(Error::NotEnrolled))
    );
    assert_eq!(
        mcp.refresh(&refresh, 42).err(),
        Some(BridgeError::Grant(Error::NotEnrolled))
    );
}

/// Contract: an owner has one client agent for each client. A second approval keeps the agent and revises its grant,
/// and an approval after the revocation of the agent, or after the one stop of its owner, binds the same agent again, so
/// its code still gives a token that the resource takes.
#[test]
fn each_approval_of_a_client_by_its_owner_serves_one_client_agent() {
    let mut mcp = Mcp::new();
    let (_, agent) = mcp.connect(MCP, time(3600), 30);
    let (second, again) = mcp.connect(MCP, time(7200), 40);
    assert_eq!(again, agent, "a second approval keeps the client agent");
    mcp.check(second.access_token(), MCP, 41).unwrap();

    let (access, _) = mcp.grantor.world.session();
    let world = &mut mcp.grantor.world;
    let revoke = world.agents.revoke(
        &mut world.site.node.memory,
        &access,
        &agent,
        at(42),
        &mut world.site.random,
    );
    let revocation = ready(revoke).expect("a revocation");
    assert!(matches!(mcp.grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert_eq!(
        mcp.check(second.access_token(), MCP, 43).err(),
        Some(Refused::Grant(Error::NotEnrolled))
    );
    let (third, after) = mcp.connect(MCP, time(7200), 44);
    assert_eq!(after, agent, "an approval after a revocation binds the same agent");
    mcp.check(third.access_token(), MCP, 45).unwrap();

    let (access, _) = mcp.grantor.world.session();
    let world = &mut mcp.grantor.world;
    let stop = world
        .agents
        .stop(&mut world.site.node.memory, &access, at(46), &mut world.site.random);
    let stop = ready(stop).expect("a stop");
    assert!(matches!(mcp.grantor.world.commit(stop), Outcome::Accepted(_)));
    let (fourth, last) = mcp.connect(MCP, time(7200), 47);
    assert_eq!(last, agent, "an approval after a stop binds the same agent");
    mcp.check(fourth.access_token(), MCP, 48).unwrap();
}

/// Contract: two refreshes with one refresh token at one time commit at most once, so at most one of them releases a
/// token, and only the token that it releases refreshes again.
#[test]
fn two_refreshes_with_one_token_at_one_time_release_at_most_one_token() {
    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(MCP, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let first = member(&json, "refresh_token");

    let racing = [mcp.refresh(&first, 40), mcp.refresh(&first, 40)];
    let mut released = Vec::new();
    for exchange in racing {
        let Exchange::Issue(pending) = exchange.expect("a refresh") else {
            panic!("a refresh that issues a token");
        };
        let signature = mcp.grantor.issuer.sign(&pending.to_be_signed());
        let (proposal, plan, awaiting) = pending.finish(&signature, &mut budget()).expect("a signed token");
        let outcome = mcp.grantor.world.commit((proposal, plan));
        if let Ok(token) = awaiting.release(outcome) {
            released.push(member(
                &String::from_utf8(token.json().expect("a body")).expect("UTF-8"),
                "refresh_token",
            ));
        }
    }
    let [second] = released.as_slice() else {
        panic!("{} refreshes released a token", released.len());
    };
    mcp.refreshed(second, 41);
}

/// Contract: a refresh leaves no part of its new refresh token in freed memory: the token stays in memory that
/// clears until the response body takes its text. An identical world on another thread learns the token first.
#[test]
fn a_refresh_token_leaves_no_secret_in_freed_memory() {
    use core::hint::black_box;

    use crate::scan::{KEY, freed_with_key, os};

    /// The refresh token of the connection at 30, and the body of its refresh at 40.
    fn journey(mcp: &mut Mcp) -> (String, String) {
        let (token, _) = mcp.connect(MCP, time(3600), 30);
        let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
        let first = member(&json, "refresh_token");
        let refreshed = mcp.refreshed(&first, 40);
        (first, refreshed)
    }

    os::open();
    let (_, expected) = std::thread::spawn(|| journey(&mut Mcp::new())).join().unwrap();
    let text = member(&expected, "refresh_token");
    let mut raw = [0; 56];
    rscodec::base64::Profile::Url.decode(text.as_bytes(), &mut raw).unwrap();
    // The secret is the tag after the head of 24 bytes: 32 bytes, and the base64url characters after the first 32.
    KEY.set([&raw[24..], &text.as_bytes()[32..]].concat()).unwrap();
    assert_eq!(freed_with_key(|| drop(black_box(text.clone()))), 1);

    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(MCP, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let first = member(&json, "refresh_token");
    let mut body = None;
    let found = freed_with_key(|| body = Some(mcp.refreshed(&first, 40)));
    assert_eq!(body.unwrap(), expected, "two identical worlds give one refresh");
    assert_eq!(found, 0);
}

/// Contract: a refresh family pays for no anchor, so a restore ends it: a refresh token from before a restore refuses
/// after it.
#[test]
fn a_restore_ends_each_refresh_family() {
    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(MCP, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let refresh = member(&json, "refresh_token");
    let node = &mut mcp.grantor.world.site.node;
    let snapshot = node.memory.snapshot();
    node.memory.restore(&snapshot);
    node.driver.restore(at(35)).expect("a restore");
    node.run();
    assert_eq!(mcp.refresh(&refresh, 40).err(), Some(BridgeError::Refresh));
}

/// Contract: a refresh family follows the current grant: after its owner extends the grant, a refresh after the
/// earlier deadline serves.
#[test]
fn a_refresh_family_follows_an_extension_of_its_grant() {
    let mut mcp = Mcp::new();
    let (token, agent) = mcp.connect(MCP, time(600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let first = member(&json, "refresh_token");

    let (_, fresh) = mcp.grantor.world.session();
    let draft = rsauthnz::grant::Draft {
        audiences: &[audience("mcp")],
        permissions: &[permission("repo-x", "repo.read")],
        deadline: time(3_600),
        allowance: None,
    };
    let site = &mut mcp.grantor.world.site;
    let issue = mcp.grantor.grants.issue(
        &mut site.node.memory,
        &fresh,
        &agent,
        &draft,
        &mcp.grantor.policy,
        at(40),
        &mut site.random,
        &mut site.node.driver,
    );
    let (proposal, plan, _) = ready(issue).expect("an extension");
    assert!(matches!(
        mcp.grantor.world.commit((proposal, plan)),
        Outcome::Accepted(_)
    ));

    let refreshed = mcp.refreshed(&first, 100);
    let second = member(&refreshed, "refresh_token");
    let later = mcp.refreshed(&second, 700);
    assert!(later.contains(r#""access_token":""#), "{later}");
}

/// A DPoP key of a client: an Ed25519 key, which signs each proof (RFC 9449).
struct DpopKey(rscrypto::auth::Ed25519SecretKey);

impl DpopKey {
    fn new(seed: u8) -> Self {
        Self(rscrypto::auth::Ed25519SecretKey::from_bytes([seed; 32]))
    }

    /// The proof of `method` to `uri` with the `jti` `jti` at `seconds`, with the `ath` of `token`.
    fn proof(&self, method: &str, uri: &str, token: Option<&str>, jti: &str, seconds: u64) -> String {
        let text = |bytes: &[u8]| {
            let mut out = vec![
                0;
                rscodec::base64::Profile::Url
                    .encoded_len(bytes.len())
                    .expect("a length")
            ];
            rscodec::base64::Profile::Url
                .encode(bytes, &mut out)
                .expect("base64url");
            String::from_utf8(out).expect("ASCII")
        };
        let x = text(&self.0.public_key().to_bytes());
        let header = format!(r#"{{"typ":"dpop+jwt","alg":"EdDSA","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#);
        let ath = token.map_or(String::new(), |token| {
            format!(r#","ath":"{}""#, text(&rscrypto::Sha256::digest(token.as_bytes())))
        });
        let iat = time(seconds).as_secs();
        let claims = format!(r#"{{"jti":"{jti}","htm":"{method}","htu":"{uri}","iat":{iat}{ath}}}"#);
        let input = format!("{}.{}", text(header.as_bytes()), text(claims.as_bytes()));
        let signature = self.0.sign(input.as_bytes()).to_bytes();
        format!("{input}.{}", text(&signature))
    }
}

impl Mcp {
    /// The check of the read of `repo-x` at `seconds` by the request to `MCP` with the native token `token` and the
    /// proof of `key` with the `jti` `jti`.
    fn check_dpop(&mut self, token: &str, key: &DpopKey, jti: &str, seconds: u64) -> Result<Granted, Refused> {
        let text = key.proof("GET", MCP, Some(token), jti, seconds);
        let proof = Proof::check(&text, "GET", MCP, Some(token), at(seconds), &mut budget())
            .map_err(|error| Refused::Token(BridgeError::Dpop(error)))?;
        let configured = self.bridge.resource(MCP).expect("a resource");
        let profile = self
            .bridge
            .profile(self.grantor.issuer.key(), configured)
            .expect("a profile");
        let memory = &mut self.grantor.world.site.node.memory;
        let evidence = ready(bridge::dpop(
            memory,
            token,
            &proof,
            &profile,
            at(seconds),
            &mut budget(),
        ));
        let evidence = evidence.map_err(|failure| match failure {
            rsauthnz::store::Failure::Refused(error) => Refused::Token(error),
            rsauthnz::store::Failure::Store(error) => panic!("the insert failed: {error:?}"),
        })?;
        let (read, repository) = (action("repo.read"), resource("repo-x"));
        let check = authz::check_agent(
            &self.grantor.grants,
            &mut self.grantor.world.site.node.memory,
            &evidence,
            &read,
            &repository,
            &self.grantor.policy,
            at(seconds),
        );
        ready(check).map_err(|failure| Refused::Grant(refused(failure)))
    }

    /// The token of the code of a new approval for `at_resource` at `seconds`, exchanged with a proof of `key`.
    fn connect_dpop(&mut self, at_resource: &str, key: &DpopKey, seconds: u64) -> Token {
        let (redirect, _) = self.approve(at_resource, time(3600), seconds);
        let code = parameter(&redirect, "code").expect("a code").to_owned();
        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={}&code_verifier={VERIFIER}&resource={}",
            encode(REDIRECT),
            encode(CLIENT),
            encode(at_resource),
        );
        let proof = key.proof("POST", TOKEN_URI, None, "token-1", seconds + 1);
        let exchange = self.post_with(&body, Some(&proof), seconds + 1).expect("an exchange");
        self.token(exchange)
    }
}

/// Contract: a token that the DPoP proof of the code exchange binds has the type `DPoP`, and serves only with a new
/// proof of the same key (RFC 9449): as a bearer token it refuses, a proof of another key refuses, and a proof serves
/// once.
#[test]
fn a_token_that_a_dpop_key_binds_serves_only_with_a_new_proof_of_that_key() {
    let mut mcp = Mcp::new();
    let key = DpopKey::new(5);
    let token = mcp.connect_dpop(MCP, &key, 100);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    assert!(json.contains(r#""token_type":"DPoP""#), "{json}");
    let access = token.access_token().to_owned();

    assert_eq!(
        mcp.check(&access, MCP, 110).err(),
        Some(Refused::Token(BridgeError::Credential(
            rsauthnz::credential::Error::Bearer
        )))
    );
    let scope = mcp.check_dpop(&access, &key, "use-1", 110).expect("a use");
    assert_eq!(scope.owner(), &alice());
    assert_eq!(
        mcp.check_dpop(&access, &key, "use-1", 111).err(),
        Some(Refused::Token(BridgeError::ProofUsed)),
        "a proof serves once"
    );
    assert_eq!(
        mcp.check_dpop(&access, &DpopKey::new(6), "use-2", 111).err(),
        Some(Refused::Token(BridgeError::Binding)),
        "a proof of another key refuses"
    );
}

/// Contract: a refresh family that a DPoP key binds refreshes only with a proof of that key: with no proof, or with a
/// proof of another key, it refuses and takes nothing. A proof that served a token request refuses a second time.
#[test]
fn a_refresh_family_that_a_dpop_key_binds_refreshes_only_with_a_proof_of_that_key() {
    let mut mcp = Mcp::new();
    let key = DpopKey::new(5);
    let token = mcp.connect_dpop(MCP, &key, 100);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    let refresh = member(&json, "refresh_token");
    let body = format!(
        "grant_type=refresh_token&refresh_token={refresh}&client_id={}",
        encode(CLIENT)
    );
    assert_eq!(mcp.post(&body, 110).err(), Some(BridgeError::Binding));
    let other = DpopKey::new(6).proof("POST", TOKEN_URI, None, "refresh-1", 110);
    assert_eq!(
        mcp.post_with(&body, Some(&other), 110).err(),
        Some(BridgeError::Binding)
    );
    let proof = key.proof("POST", TOKEN_URI, None, "refresh-1", 110);
    let exchange = mcp.post_with(&body, Some(&proof), 110).expect("a refresh");
    let refreshed = String::from_utf8(mcp.token(exchange).json().expect("a body")).expect("UTF-8");
    assert!(refreshed.contains(r#""token_type":"DPoP""#), "{refreshed}");
    let next = member(&refreshed, "refresh_token");
    let body = format!(
        "grant_type=refresh_token&refresh_token={next}&client_id={}",
        encode(CLIENT)
    );
    assert_eq!(
        mcp.post_with(&body, Some(&proof), 111).err(),
        Some(BridgeError::ProofUsed),
        "a second use of a proof refuses"
    );
}

/// Contract: a JWT access token that a DPoP key binds names the JWK SHA-256 thumbprint of the key in `cnf.jkt`, so a
/// verifier outside the family checks the proof of each request against it.
#[test]
fn a_jwt_that_a_dpop_key_binds_names_the_thumbprint_of_the_key() {
    let mut mcp = Mcp::new();
    let key = DpopKey::new(5);
    let token = mcp.connect_dpop(REPORTS, &key, 100);
    let proof = key.proof("POST", TOKEN_URI, None, "any", 101);
    let proof = Proof::check(&proof, "POST", TOKEN_URI, None, at(101), &mut budget()).expect("a proof");
    let mut jkt = [0; 43];
    let jkt = rscodec::base64::Profile::Url
        .encode(proof.thumbprint(), &mut jkt)
        .expect("base64url");
    let (_, payload) = token.access_token().split_once('.').expect("a JWS");
    let (payload, _) = payload.split_once('.').expect("a JWS");
    let mut claims = vec![0; payload.len()];
    let claims = rscodec::base64::Profile::Url
        .decode(payload.as_bytes(), &mut claims)
        .expect("base64url");
    let claims = String::from_utf8(claims.to_vec()).expect("UTF-8");
    let jkt = core::str::from_utf8(jkt).expect("ASCII");
    assert!(claims.contains(&format!(r#""cnf":{{"jkt":"{jkt}"}}"#)), "{claims}");
}

/// Contract: a reference token is a handle that its resource introspects (RFC 7662). The answer is active, with the
/// claims of the token, while its grant is current, and inactive at once after alice revokes the grant.
#[test]
fn a_reference_token_is_active_until_a_revocation_of_its_grant() {
    let mut mcp = Mcp::new();
    let (token, agent) = mcp.connect(DOCS, time(3600), 30);
    assert_eq!(token.access_token().len(), bridge::INTROSPECTION_CHARS);
    let answer = mcp
        .introspect(Some((DOCS, DOCS_SECRET)), token.access_token(), 40)
        .expect("an answer");
    let members = [
        r#""active":true"#.to_owned(),
        r#""token_type":"Bearer""#.to_owned(),
        format!(r#""aud":"{DOCS}""#),
        format!(r#""client_id":"{CLIENT}""#),
        r#""scope":"repo.read""#.to_owned(),
    ];
    assert!(members.iter().all(|member| answer.contains(member)), "{answer}");

    let (access, _) = mcp.grantor.world.session();
    let site = &mut mcp.grantor.world.site;
    let revoke = mcp
        .grantor
        .grants
        .revoke(&mut site.node.memory, &access, &agent, at(41), &mut site.random);
    let revocation = ready(revoke).map_err(refused).expect("a revocation");
    assert!(matches!(mcp.grantor.world.commit(revocation), Outcome::Accepted(_)));
    assert_eq!(
        mcp.introspect(Some((DOCS, DOCS_SECRET)), token.access_token(), 42),
        Ok(INACTIVE.to_owned())
    );
}

/// Contract: introspection answers only a resource with its secret, and only about its own tokens. A caller with no
/// credentials, or with a wrong secret, is unauthorized, and the secret of another resource gets an inactive answer.
#[test]
fn introspection_answers_only_the_resource_of_the_token_with_its_secret() {
    let mut mcp = Mcp::new();
    let (token, _) = mcp.connect(DOCS, time(3600), 30);
    let token = token.access_token();
    assert_eq!(mcp.introspect(None, token, 40), Err(BridgeError::Unauthorized));
    assert_eq!(
        mcp.introspect(Some((DOCS, WIKI_SECRET)), token, 40),
        Err(BridgeError::Unauthorized)
    );
    assert_eq!(
        mcp.introspect(Some((WIKI, WIKI_SECRET)), token, 40),
        Ok(INACTIVE.to_owned())
    );
}

/// Contract: a reference token that a DPoP key binds keeps the binding: introspection names the type `DPoP` and the
/// thumbprint of the key in `cnf.jkt`, so the resource checks the proof of each request against it.
#[test]
fn introspection_names_the_dpop_key_of_a_reference_token() {
    let mut mcp = Mcp::new();
    let key = DpopKey::new(5);
    let token = mcp.connect_dpop(DOCS, &key, 100);
    let proof = key.proof("POST", TOKEN_URI, None, "any", 101);
    let proof = Proof::check(&proof, "POST", TOKEN_URI, None, at(101), &mut budget()).expect("a proof");
    let mut jkt = [0; 43];
    let jkt = rscodec::base64::Profile::Url
        .encode(proof.thumbprint(), &mut jkt)
        .expect("base64url");
    let jkt = core::str::from_utf8(jkt).expect("ASCII");
    let answer = mcp
        .introspect(Some((DOCS, DOCS_SECRET)), token.access_token(), 101)
        .expect("an answer");
    assert!(answer.contains(r#""token_type":"DPoP""#), "{answer}");
    assert!(answer.contains(&format!(r#""cnf":{{"jkt":"{jkt}"}}"#)), "{answer}");
}

impl Mcp {
    /// Changes the grant of the client agent `agent` at `at_audience` at `seconds`: alice adds the write of `repo-x`
    /// with a budget, and its release with an approval of each operation, to its read.
    fn limited(&mut self, agent: &Id<Agent>, at_audience: &str, seconds: u64) {
        let budget = Budget::new(
            Id::new("iso4217", "EUR").expect("an identifier"),
            NonZeroU64::new(100).expect("a limit"),
            Window::Grant,
        );
        let write = Permission {
            budget: Some(budget),
            ..permission("repo-x", "repo.write")
        };
        let release = Permission {
            approval: Approval::Required,
            ..permission("repo-x", "repo.release")
        };
        let (_, fresh) = self.grantor.world.session();
        let draft = Draft {
            audiences: &[audience(at_audience)],
            permissions: &[permission("repo-x", "repo.read"), write, release],
            deadline: time(3600),
            allowance: None,
        };
        let site = &mut self.grantor.world.site;
        let issue = self.grantor.grants.issue(
            &mut site.node.memory,
            &fresh,
            agent,
            &draft,
            &self.grantor.policy,
            at(seconds),
            &mut site.random,
            &mut site.node.driver,
        );
        let (proposal, plan, _) = ready(issue).expect("a change");
        assert!(matches!(
            self.grantor.world.commit((proposal, plan)),
            Outcome::Accepted(_)
        ));
    }
}

/// Contract: a JWT access token and the introspection of a reference token name no action with a budget or an approval
/// of each operation. Their resource server commits no charge and consumes no approval through the store of the
/// authority, so it never admits such an action.
#[test]
fn a_jwt_and_an_introspection_name_no_action_with_a_budget_or_an_approval_mark() {
    let mut mcp = Mcp::new();
    let held = ["repo.write", "repo.release"].map(|name| (resource("repo-x"), action(name)));
    mcp.grantor.policy.held.extend(held);
    let (token, agent) = mcp.connect(REPORTS, time(3600), 30);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    mcp.limited(&agent, "reports", 40);
    let refreshed = mcp.refreshed(&member(&json, "refresh_token"), 100);
    let profile = jose::Profile::new(
        rsauthnz::crypto::Algorithm::MlDsa65EcdsaP256,
        JwtKind::Access,
        ISSUER,
        REPORTS,
        Limits::default(),
    )
    .expect("a profile")
    .with_key(None, mcp.grantor.issuer.key())
    .expect("the issuer key");
    let verified = profile
        .verify_jwt(&member(&refreshed, "access_token"), at(101))
        .expect("a JWT access token");
    assert_eq!(verified.claims().scope.as_deref(), Some("repo.read"));
    let payload = core::str::from_utf8(verified.jws().payload()).expect("UTF-8");
    assert!(
        !payload.contains("repo.write") && !payload.contains("repo.release"),
        "{payload}"
    );

    let (token, agent) = mcp.connect(DOCS, time(3600), 110);
    let json = String::from_utf8(token.json().expect("a body")).expect("UTF-8");
    mcp.limited(&agent, "docs", 120);
    let refreshed = mcp.refreshed(&member(&json, "refresh_token"), 121);
    let answer = mcp
        .introspect(Some((DOCS, DOCS_SECRET)), &member(&refreshed, "access_token"), 122)
        .expect("an answer");
    assert!(answer.contains(r#""scope":"repo.read""#), "{answer}");
    assert!(
        !answer.contains("repo.write") && !answer.contains("repo.release"),
        "{answer}"
    );
}
