//! The bearer bridge: an MCP client that alice approves gets a short-lived access token from the grant of a client
//! agent, and the resource checks each request against that grant and her current authority.

use core::time::Duration;

use rsauthnz::authz::{self, Granted};
use rsauthnz::bridge::{self, Bridge, Client, Error as BridgeError, Exchange, Format, Refusal, Resource, Scope, Token};
use rsauthnz::credential::{Claims, Draft as CredentialDraft, Serial, Subject};
use rsauthnz::grant::{Error, Grants};
use rsauthnz::id::{Agent, Id};
use rsauthnz::jose::{self, Kind as JwtKind};
use rsauthnz::limits::Limits;
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::{Audit, OperationId, Outcome, Proposal};
use rsauthnz_conformance::suite::Subject as _;

use super::{Grantor, action, audience, budget, permission, refused, resource, time};
use crate::{alice, at, ready};

/// The issuer URI of the bridge.
const ISSUER: &str = "https://acme.test";

/// The MCP server: a resource that verifies native tokens.
const MCP: &str = "https://mcp.acme.test/mcp";

/// A second native resource, which no grant of the tests names.
const CI: &str = "https://ci.acme.test/api";

/// A resource outside the family, which takes JWT access tokens.
const REPORTS: &str = "https://reports.acme.test/api";

/// The client: an MCP client with a loopback redirect URI.
const CLIENT: &str = "https://claude.example/oauth/client.json";
const REDIRECT: &str = "http://127.0.0.1:33418/callback";

/// The code verifier and its S256 code challenge of RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The bridge of the authority of `grants`: one client, the three resources, and the scopes of the repository actions.
fn bridge(grants: &Grants) -> Bridge {
    let client = Client {
        id: CLIENT.into(),
        name: "Claude".into(),
        redirects: vec![REDIRECT.into()],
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
    ];
    let scopes = ["repo.read", "repo.write"]
        .map(|name| Scope {
            name: name.into(),
            action: action(name),
        })
        .to_vec();
    Bridge::new(grants.clone(), ISSUER, vec![client], resources, scopes).expect("a bridge")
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
    format!(
        "response_type=code&client_id={}&redirect_uri={}&state=xyz&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&resource={}&scope=repo.read{extra}",
        encode(CLIENT),
        encode(REDIRECT),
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

/// Alice, the grantor of the grant tests, and the bridge of her authority.
struct Mcp {
    grantor: Grantor,
    bridge: Bridge,
}

impl Mcp {
    fn new() -> Self {
        let grantor = Grantor::new();
        let bridge = bridge(&grantor.grants);
        Self { grantor, bridge }
    }

    /// The approval by alice at `seconds` of the request for `at_resource`: the read of `repo-x` until `deadline`. It
    /// gives the redirect that the commit releases, and the client agent.
    fn approve(&mut self, at_resource: &str, deadline: Duration, seconds: u64) -> (String, Id<Agent>) {
        let authorization = self.bridge.authorization(&query(at_resource, "")).expect("a request");
        let (_, fresh) = self.grantor.world.session();
        let site = &mut self.grantor.world.site;
        let (proposal, plan, approved) = self
            .bridge
            .approve(
                &fresh,
                &authorization,
                &[permission("repo-x", "repo.read")],
                deadline,
                &self.grantor.policy,
                at(seconds),
                &mut site.random,
                &mut site.node.driver,
            )
            .expect("an approval");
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
            encode(CLIENT),
            encode(at_resource),
        );
        let handle = self.grantor.issuer.handle();
        let node = &mut self.grantor.world.site.node;
        let exchange = self.bridge.exchange(
            &mut node.memory,
            body.as_bytes(),
            &handle,
            &self.grantor.policy,
            at(seconds),
            &mut node.driver,
        );
        ready(exchange).map_err(|failure| match failure {
            rsauthnz::store::Failure::Refused(error) => error,
            rsauthnz::store::Failure::Store(error) => panic!("the read failed: {error:?}"),
        })
    }

    /// The token of an exchange that gives one: custody signs it, and its commit releases it.
    fn token(&mut self, exchange: Exchange) -> Token {
        let Exchange::Issue(pending) = exchange else {
            panic!("an exchange that issues a token");
        };
        let signature = self.grantor.issuer.sign(&pending.to_be_signed());
        let (proposal, plan, awaiting) = pending.finish(&signature, &mut budget()).expect("a signed token");
        let outcome = self.grantor.world.commit((proposal, plan));
        awaiting.release(outcome).expect("the commit releases the token")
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
    let json = String::from_utf8(token.json()).expect("UTF-8");
    assert!(
        json.contains(r#""token_type":"Bearer","expires_in":900,"scope":"repo.read""#),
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

    let Exchange::Reused(proposal, plan) = mcp.exchange(&code, VERIFIER, MCP, 32).expect("a second use") else {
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
        let handle = mcp.grantor.issuer.handle();
        let node = &mut mcp.grantor.world.site.node;
        let exchange = mcp.bridge.exchange(
            &mut node.memory,
            body.as_bytes(),
            &handle,
            &mcp.grantor.policy,
            at(31),
            &mut node.driver,
        );
        assert!(
            matches!(ready(exchange), Err(rsauthnz::store::Failure::Refused(error)) if error == refusal),
            "{refusal:?}"
        );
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
    let shown = |query: &str| match mcp.bridge.authorization(query) {
        Err(Refusal::Show(error)) => error,
        other => panic!("a shown refusal, not {other:?}"),
    };
    assert_eq!(
        shown(&query(MCP, "").replace("claude.example", "evil.example")),
        BridgeError::Client
    );
    assert_eq!(shown(&query(MCP, "").replace("33418", "33419")), BridgeError::Redirect);
    assert_eq!(
        shown(&format!("{}&state=again", query(MCP, ""))),
        BridgeError::Malformed
    );

    let redirected = |query: &str| match mcp.bridge.authorization(query) {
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
        .authorization(&query(MCP, &format!("&authorization_details={details}")))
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
        rsauthnz::crypto::Algorithm::MlDsa65Ed25519,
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
        rsauthnz::crypto::Algorithm::MlDsa65Ed25519,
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
            revision: 1,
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
