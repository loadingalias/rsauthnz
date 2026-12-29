//! The cells of `docs/content/measurement.md`: each function builds the operation of one cell and its floor.

mod keys;
mod run;
#[path = "../rspostgres/tests/support/server.rs"]
mod server;
mod site;
mod tenant;

use core::hint::black_box;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::Arc;

use rsauthnz::account::Name;
use rsauthnz::auth::{self, Auth, ProviderAction, ProviderFetch, ProviderReply, ProviderRequest};
use rsauthnz::authz::{Requirements, Stated};
use rsauthnz::cbor::Value as Cbor;
use rsauthnz::client::Client;
use rsauthnz::cose::{PublicKey, TrustedKey};
use rsauthnz::credential::{self, Claims, Serial, Subject};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Handle, KeyId};
use rsauthnz::evidence::Evidence;
use rsauthnz::grant::{Approval, Permission};
use rsauthnz::httpsig::{self, Body, LIFETIME_DEFAULT};
use rsauthnz::id::{Id, Principal};
use rsauthnz::jose::{self, Kind};
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{
    Binding, Callback, ClientAuth, Config, FetchError, IssParameter, Issuer, Jar, Jarm, Metadata, Par, RelyingParty,
    ResponseMode, Security, TokenBinding, Verification,
};
use rsauthnz::passkey::Assertion;
use rsauthnz::session::Access;
use rsauthnz::session_binding::{self, Challenge, Connection, KeyExchange, Material, Negotiated, PeerAuthentication};
use rsauthnz::store::driver::{Plan, Stamp};
use rsauthnz::store::{Kind as Record, Store};
use rsauthnz::transition::{Audit, OperationId, Outcome, Proposal};
use rsauthnz::trust::{self, Freshness, Refresh, Trust};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_policy::{By, Change, Relation, Rule, Rules, Stored, Tuple};
use rscrypto::auth::{EcdsaP256PublicKey, EcdsaP256SecretKey, EcdsaP256Signature};
use rscrypto::{ChaCha20Rng, Sha256};

use keys::Pair;
use run::{Cell, Side, Value, resident, side, time};
use site::{Site, base64url, budget, document, ready};
use tenant::{Vault, clock, configured, read};

const CELLS: &[Cell] = &[
    ("passkey", passkey),
    ("sign-in", sign_in),
    ("native-request", native_request),
    ("signed-request", signed_request),
    ("signature-ed25519", signature),
    ("bearer-request", bearer_request),
    ("secret-request", secret_request),
    ("credential-ed25519", || credential(Algorithm::Ed25519)),
    ("credential-ml-dsa-65", || credential(Algorithm::MlDsa65)),
    ("credential-composite", || credential(Algorithm::MlDsa65EcdsaP256)),
    ("jwt-es256", || jwt(Algorithm::Es256)),
    ("jwt-rs256", || jwt(Algorithm::Rs256)),
    ("id-token-es256", || id_token(Algorithm::Es256)),
    ("id-token-rs256", || id_token(Algorithm::Rs256)),
    ("provider-sign-in", provider_sign_in),
    ("refuse-assertion", refuse_assertion),
    ("refuse-credential", || refuse_credential(false)),
    ("refuse-forgery", || refuse_credential(true)),
    ("refuse-jwt", refuse_jwt),
    ("trust-refresh", trust_refresh),
    ("decision-compiled", || decision(None)),
    ("decision-tuple", || decision(Some("doc-1"))),
    ("decision-link", || decision(Some("doc-2"))),
    ("postgres-rows", postgres_rows),
    ("build-new", build_new),
    ("build-join", build_join),
    ("memory-auth", memory_auth),
    ("memory-session", memory_session),
    ("memory-grant", memory_grant),
];

fn main() {
    run::main(CELLS);
}

/// The floor of an operation that checks `count` signatures and commits `records` records: rscrypto verifies `signature`
/// over `message` that often, and an ordered map takes the records, each with 256 bytes and a digest as its key.
fn floor(pair: Pair, message: Vec<u8>, count: usize, records: u64) -> Side {
    let signature = (pair.sign)(&message);
    let (mut store, mut next) = (BTreeMap::new(), 0_u64);
    let run = move |()| {
        (0..count).for_each(|_| (pair.verify)(black_box(&message), black_box(&signature)));
        for _ in 0..records {
            next += 1;
            store.insert(Sha256::digest(&next.to_be_bytes()), vec![7_u8; 256]);
        }
    };
    side(|| (), run)
}

/// The verification of a sign-in with a passkey, from its parsed response: the client data with its challenge, the
/// records of the passkey, the authenticator data, and the signature. The floor starts from the same stored bytes: the
/// SEC1 point, the client data, and the DER signature.
fn passkey() -> Vec<Value> {
    let site = Site::new(|build| build);
    let (client_data, data, signature) = site.get().parts();
    let secret = EcdsaP256SecretKey::from_bytes([site::SEED; 32]).expect("a P-256 scalar");
    let point = secret.public_key().to_sec1_bytes();
    let assertion = site.assertion();
    let mut store = site.auth.store();
    let run = move |assertion| {
        let read = site.auth.relying_party().sign_in_read(&mut store, assertion, clock());
        let records = ready(read).expect("the records");
        records.verify().expect("a verified sign-in")
    };
    let least = move |()| {
        let key = EcdsaP256PublicKey::from_sec1_bytes(black_box(&point)).expect("a P-256 point");
        let message = [&data[..], &Sha256::digest(black_box(&client_data))].concat();
        let signature = EcdsaP256Signature::from_der(black_box(&signature)).expect("a DER signature");
        key.verify(&message, &signature).expect("a valid signature");
    };
    time(side(move || assertion.clone(), run), Some(side(|| (), least)))
}

/// A sign-in with a passkey, from the body of its request to the committed session. The commit writes the session, the
/// replay record of the challenge, and the audit, activity, and outcome records.
fn sign_in() -> Vec<Value> {
    let site = Site::new(|build| build);
    let run = |json: Vec<u8>| {
        let assertion = Assertion::parse(&json).expect("an assertion");
        ready(site.auth.sign_in(assertion, None)).expect("a sign-in")
    };
    let least = floor(Pair::new(Algorithm::Es256), vec![7; 69], 1, 5);
    time(side(|| site.get().json(), run), Some(least))
}

/// A connection of the site. The cell needs the exporter only at the start of its session.
struct Tls;

impl Connection for Tls {
    fn export(&self, _: &[u8; 32]) -> Result<(Negotiated, Material), session_binding::Error> {
        let negotiated = Negotiated {
            exchange: KeyExchange::X25519MlKem768,
            peer: Some(PeerAuthentication::EcdsaP256),
        };
        Ok((negotiated, Material::new([7; 32])))
    }
}

/// The check of one request of an agent on a TLS connection that the agent proved its key on. The floor is the work of
/// an access token with a DPoP proof: two ES256 verifications and the SHA-256 digest of the token.
fn native_request() -> Vec<Value> {
    let site = Site::new(|build| build);
    let agent = site.agent(&site.access());
    let profile = Id::new("example", "native").expect("a purpose");
    let until = clock().estimate() + Duration::from_mins(1);
    let challenge = Challenge::new(profile.clone(), until, &mut ChaCha20Rng::from_seed([3; 32]));
    let statement = session_binding::to_be_signed(&Tls, &profile, challenge.instance(), &agent.credential, &agent.key);
    let proof = agent.sign(&statement.expect("a statement"));
    let session = ready(site.auth.native_session(challenge, &Tls, &agent.credential, &proof)).expect("a session");
    let (action, resource) = (read(), document());
    let ours = move |()| ready(site.auth.agent(session.evidence(), &action, &resource)).expect("a scope");

    let pair = Pair::new(Algorithm::Es256);
    let token = [7; 512];
    let signature = (pair.sign)(&token);
    let rival = move |()| {
        (pair.verify)(black_box(&token), black_box(&signature));
        (pair.verify)(black_box(&token), black_box(&signature));
        Sha256::digest(black_box(&token))
    };
    time(side(|| (), ours), Some(side(|| (), rival)))
}

/// The check of one request that an agent signed: its signature, the commit of the replay record, and the grant. Each
/// request has the same credential.
fn signed_request() -> Vec<Value> {
    let site = Site::new(|build| build);
    let agent = site.agent(&site.access());
    let base = draft(&agent.key, &agent.credential, &[7; httpsig::NONCE_BYTES]);
    let least = floor(
        Pair::new(Algorithm::MlDsa65EcdsaP256),
        base.to_be_signed().to_vec(),
        1,
        1,
    );
    let mut random = ChaCha20Rng::from_seed([3; 32]);
    let make = move || {
        let mut nonce = [0; httpsig::NONCE_BYTES];
        random.fill_bytes(&mut nonce);
        let draft = draft(&agent.key, &agent.credential, &nonce);
        signed(draft, |message| agent.sign(message))
    };
    let (action, resource) = (read(), document());
    let run = move |signed: httpsig::Signed| {
        ready(site.auth.agent(&proved(site, &signed), &action, &resource)).expect("a scope")
    };
    time(side(make, run), Some(least))
}

/// The evidence of the first use of the request with the signature fields `signed`.
fn proved(site: &Site, signed: &httpsig::Signed) -> Evidence {
    let fields = signed.fields().map(|(name, value)| (name, value.as_bytes()));
    let profile = site.auth.signatures().expect("the verifier");
    let checked = profile.verify(&request(&fields), site.auth.now()).expect("a signature");
    ready(site.auth.signed_agent(checked)).expect("the first use")
}

/// The check of the signature of a request with Ed25519 keys, with no replay record and no grant. Each request has the
/// same credential.
fn signature() -> Vec<Value> {
    let pair = Pair::new(Algorithm::Ed25519);
    let public = pair.public.as_slice().try_into().expect("32 bytes");
    let (claims, _, credential) = issued(Site::new(|build| build), &pair, Some(PublicKey::Ed25519(public)));
    let draft = draft(&(pair.key)(), &credential, &[7; httpsig::NONCE_BYTES]);
    let message = draft.to_be_signed().to_vec();
    let signed = signed(draft, &pair.sign);
    let profile = httpsig::Profile::new(verifier(&pair, &claims));
    let run = move |()| {
        let fields = signed.fields().map(|(name, value)| (name, value.as_bytes()));
        profile.verify(&request(&fields), clock()).expect("a signature")
    };
    time(side(|| (), run), Some(floor(pair, message, 1, 0)))
}

/// The draft of the signature of a request that the holder of `credential` makes with its key `key`.
fn draft(key: &TrustedKey, credential: &[u8], nonce: &[u8; httpsig::NONCE_BYTES]) -> httpsig::Draft {
    let draft = httpsig::Draft::new(key, credential, &request(&[]), nonce, LIFETIME_DEFAULT, clock());
    draft.expect("a draft")
}

/// The fields of the request of `draft` with its signature by `sign`.
fn signed(draft: httpsig::Draft, sign: impl Fn(&[u8]) -> Vec<u8>) -> httpsig::Signed {
    let signature = sign(draft.to_be_signed());
    draft.finish(&signature, &mut budget()).expect("the fields")
}

/// The request of an agent with the fields `fields`.
fn request<'a>(fields: &'a [(&'a str, &'a [u8])]) -> httpsig::Request<'a> {
    httpsig::Request {
        method: "GET",
        path: "/docs/doc-1",
        query: None,
        fields,
        body: Body::Bytes(&[]),
    }
}

/// The check of one request with an access token of the bearer bridge: the token, and the grant. Each request has the
/// same token. The floor is the check of an RS256 token, which costs the least of the usual access tokens.
fn bearer_request() -> Vec<Value> {
    let site = Site::new(|build| build);
    let token = token(site, &site.access());
    let (action, resource) = (read(), document());
    let run = move |()| {
        let evidence = ready(site.auth.bearer_agent(&token)).expect("the evidence");
        ready(site.auth.agent(&evidence, &action, &resource)).expect("a scope")
    };
    let least = floor(Pair::new(Algorithm::Rs256), vec![7; 512], 1, 0);
    time(side(|| (), run), Some(least))
}

/// The check of one request with a short secret of an agent: the record of the secret, and the grant. Each request has
/// the same secret. The floor is the one of [`bearer_request`], because the secret takes the place of an access token.
fn secret_request() -> Vec<Value> {
    let site = Site::new(|build| build);
    let agent = site.agent(&site.access());
    let draft = draft(&agent.key, &agent.credential, &[7; httpsig::NONCE_BYTES]);
    let evidence = proved(site, &signed(draft, |message| agent.sign(message)));
    let (action, resource) = (read(), document());
    let named = [(resource.clone(), action.clone())];
    let (secret, _) = ready(site.auth.agent_secret(&evidence, &named)).expect("a short secret");
    let run = move |()| {
        let evidence = ready(site.auth.secret_agent(secret.as_str())).expect("the evidence");
        ready(site.auth.agent(&evidence, &action, &resource)).expect("a scope")
    };
    let least = floor(Pair::new(Algorithm::Rs256), vec![7; 512], 1, 0);
    time(side(|| (), run), Some(least))
}

/// An access token of the client of the site for the read of [`document`], which the person of `access` approves.
fn token(site: &Site, access: &Access) -> String {
    // The PKCE pair of RFC 7636, appendix B.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let common = "client_id=client-00&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback\
                  &resource=https%3A%2F%2Fapp.example%2Fmcp";
    let query = format!(
        "response_type=code&{common}&state=xyz&scope=doc.read&code_challenge_method=S256\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let asked = ready(site.auth.authorization_request(&query))
        .expect("a check")
        .expect("a request");
    let permission = Permission {
        resource: document(),
        action: read(),
        approval: Approval::NotRequired,
        budget: None,
    };
    let deadline = clock().estimate() + Duration::from_hours(1);
    let approved = ready(site.auth.approve_client(access, &asked, &[permission], deadline)).expect("the approval");
    let code = approved
        .split(['?', '&'])
        .find_map(|part| part.strip_prefix("code="))
        .expect("a code");
    let form = format!("grant_type=authorization_code&code={code}&{common}&code_verifier={verifier}");
    let issued = ready(site.auth.token(form.as_bytes(), None)).expect("a token");
    let json = String::from_utf8(issued.json().expect("a response")).expect("JSON");
    let (_, rest) = json.split_once(r#""access_token":""#).expect("the token");
    rest.split_once('"').expect("the end of the token").0.to_owned()
}

/// The claims of a credential of the issuer `pair`, the message of its signature, and the credential, which a commit on
/// `site` releases. A credential with `confirmation` binds that key.
fn issued(site: &Site, pair: &Pair, confirmation: Option<PublicKey<'_>>) -> (Claims, Vec<u8>, Vec<u8>) {
    let identity = |value| Id::new("example", value).expect("an identifier");
    let claims = Claims::new(
        Id::new("example", "issuer").expect("an identifier"),
        auth::audience(),
        Subject::Workload(identity("runner-7")),
        Id::new("example", "workload").expect("an identifier"),
        Serial(Stamp { clock: 1, identity: 1 }),
        clock().estimate() + Duration::from_hours(1),
    );
    let draft = credential::Draft::credential(&(pair.key)(), &claims, confirmation, clock()).expect("a draft");
    let message = draft.to_be_signed();
    let mut slot = ready(site.auth.slot()).expect("a slot");
    let (_, _, random) = slot.parts();
    let audit = Audit {
        actor: Principal::Workload(identity("issuer")),
        action: Id::new("example", "credential.issue").expect("an identifier"),
        time: clock(),
    };
    let proposal = Proposal::new(OperationId::random(random), audit, &Cbor::Null, Limits::default());
    let mut proposal = proposal.expect("a proposal");
    draft.record(&mut proposal).expect("the issuance record");
    let prepared = draft
        .finish(&(pair.sign)(&message), &mut budget())
        .expect("a credential");
    proposal.prepare(prepared).expect("one artifact");
    let receipt = ready(slot.commit(proposal, Plan::default(), clock())).expect("a commit");
    let credential = receipt.artifact().expect("the credential").to_vec();
    (claims, message, credential)
}

/// A verifier of the credentials of the issuer `pair` with the audience and the purpose of `claims`, before its first
/// check.
fn verifier(pair: &Pair, claims: &Claims) -> credential::Profile {
    let Claims {
        issuer,
        audience,
        purpose,
        ..
    } = claims.clone();
    credential::Profile::new((pair.key)(), issuer, audience, purpose, Limits::default()).expect("a profile")
}

/// The first check of a credential for its audience and its end, and of the permission of its subject, with no proof of
/// possession.
fn credential(algorithm: Algorithm) -> Vec<Value> {
    let site = Site::new(|build| build);
    let pair = Pair::new(algorithm);
    let (claims, message, credential) = issued(site, &pair, None);
    let (action, resource) = (read(), document());
    let run = move |profile: credential::Profile| {
        let verified = profile
            .verify(&credential, clock(), &mut budget())
            .expect("a credential");
        let subject = verified.claims().subject.principal();
        ready(site.auth.evaluate(&subject, &action, &resource, Stated::default())).expect("a permit");
        profile
    };
    let least = floor(Pair::new(algorithm), message, 1, 0);
    time(side(move || verifier(&pair, &claims), run), Some(least))
}

/// The first check of a JWT access token (RFC 9068) with its claims.
fn jwt(algorithm: Algorithm) -> Vec<Value> {
    let (issuer, audience) = ("https://issuer.example", "https://api.example");
    let pair = Pair::new(algorithm);
    let now = clock().estimate().as_secs();
    let claims = format!(
        r#"{{"iss":"{issuer}","aud":"{audience}","sub":"user-1","client_id":"app","jti":"1","iat":{now},"exp":{}}}"#,
        now + 3_600
    );
    let input = jose::signing_input(algorithm, Some("k1"), Some("at+jwt"), claims.as_bytes()).expect("an input");
    let token = jose::compact(&input, &(pair.sign)(input.as_bytes()));
    let make = move || {
        jose::Profile::new(algorithm, Kind::Access, issuer, audience, Limits::default())
            .and_then(|profile| profile.with_key(Some("k1"), (pair.key)()))
            .expect("a profile")
    };
    let run = move |profile: jose::Profile| (profile.verify_jwt(&token, clock()).expect("a token"), profile);
    let least = floor(Pair::new(algorithm), input.into_bytes(), 1, 0);
    time(side(make, run), Some(least))
}

const PROVIDER: &str = "https://provider.example";
const CALLBACK: &str = "https://app.example/provider/callback/p";

/// The provider of the cells, whose key set is `key_set`. It has a client secret and no FAPI 2.0 protection, as most
/// consumer providers.
fn provider<'a>(algorithms: &'a [Algorithm], key_set: &'a str) -> Config<'a> {
    Config {
        issuer: PROVIDER,
        client_id: "app",
        redirect_uri: CALLBACK,
        verification: Verification::Recent,
        response_mode: ResponseMode::FormPost,
        security: Security {
            client_auth: ClientAuth::Basic("secret"),
            par: Par::Off,
            token_binding: TokenBinding::Off,
            jar: Jar::Off,
            jarm: Jarm::Off,
        },
        algorithms,
        metadata: Metadata::Static {
            authorization_endpoint: "https://provider.example/authorize",
            token_endpoint: "https://provider.example/token",
            pushed_authorization_request_endpoint: None,
            end_session_endpoint: None,
            backchannel_logout_supported: false,
            iss_parameter: IssParameter::Required,
            key_set: key_set.as_bytes(),
        },
    }
}

/// The input of the signature of an ID token of the provider with `nonce`.
fn id_token_input(algorithm: Algorithm, nonce: &str) -> String {
    let now = clock().estimate().as_secs();
    let claims = format!(
        r#"{{"iss":"{PROVIDER}","aud":"app","sub":"user-1","iat":{now},"auth_time":{now},"exp":{},"nonce":"{nonce}"}}"#,
        now + 300
    );
    jose::signing_input(algorithm, Some("k1"), None, claims.as_bytes()).expect("an input")
}

/// The check of an ID token with its claims, for one login of a browser.
fn id_token(algorithm: Algorithm) -> Vec<Value> {
    let site = Site::new(|build| build);
    let pair = Pair::new(algorithm);
    let key_set = format!(r#"{{"keys":[{}]}}"#, pair.jwk);
    let issuer = Issuer::new(&provider(&[algorithm], &key_set), Limits::default()).expect("a provider");
    let mut rp = RelyingParty::new(auth::authority(), vec![issuer], Limits::default()).expect("a relying party");
    rp.enable_fedcm(PROVIDER, "https://provider.example/fedcm.json")
        .expect("a FedCM address");
    let rp: &'static RelyingParty = Box::leak(Box::new(rp));

    let mut slot = ready(site.auth.slot()).expect("a slot");
    let (_, _, random) = slot.parts();
    let actor = Principal::Workload(Id::new("example", "site").expect("an identifier"));
    let started = rp.start_fedcm(PROVIDER, actor, Some(Duration::from_mins(5)), clock(), random);
    let (proposal, plan, login) = started.expect("a login");
    let receipt = ready(slot.commit(proposal, plan, clock())).expect("a commit");
    let (binding, asked) = login
        .release(&Outcome::Accepted(receipt))
        .expect("the login of the commit");
    let login = ready(rp.fedcm(&mut site.auth.store(), &binding, clock())).expect("the login");

    let input = id_token_input(algorithm, &asked.nonce);
    let token = jose::compact(&input, &(pair.sign)(input.as_bytes()));
    let run = move |()| login.finish(&token, clock()).expect("a sign-in");
    time(side(|| (), run), Some(floor(pair, input.into_bytes(), 1, 0)))
}

/// The reply of the token endpoint. The code of each callback is the ID token of its reply, so the provider keeps no
/// state.
fn reply(request: ProviderRequest<'_>) -> ProviderFetch<'_> {
    let reply = match request {
        ProviderRequest::Post(request) => {
            let body = core::str::from_utf8(request.body()).expect("a form");
            let token = body
                .split('&')
                .find_map(|part| part.strip_prefix("code="))
                .expect("a code");
            let reply = format!(r#"{{"access_token":"opaque","token_type":"Bearer","id_token":"{token}"}}"#);
            Ok(ProviderReply::new(200, reply.into_bytes(), None))
        }
        _ => Err(FetchError::Transport),
    };
    Box::pin(async { reply })
}

/// A sign-in with a provider, from the callback to the committed session. The reply of the provider is ready, so the
/// time has no network. The commit writes the session, the end of the login, and the audit, activity, and outcome
/// records.
fn provider_sign_in() -> Vec<Value> {
    let pair = Pair::new(Algorithm::Rs256);
    let key_set = format!(r#"{{"keys":[{}]}}"#, pair.jwk);
    let site = Site::new(|build| {
        let config = provider(&[Algorithm::Rs256], &key_set);
        build
            .identity_providers(&[config], Vault::default(), reply)
            .expect("a provider")
    });
    // The callback of a login, which a browser brings after the sign-in at the provider.
    let callback = move |action: ProviderAction<'_>| {
        let start = ready(site.auth.provider_start(PROVIDER, action)).expect("a login");
        let parameter = |name: &str| {
            let mut parts = start.address.split(['?', '&']);
            parts
                .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
                .expect("a parameter")
                .to_owned()
        };
        let input = id_token_input(Algorithm::Rs256, &parameter("nonce"));
        let token = jose::compact(&input, &(pair.sign)(input.as_bytes()));
        let issuer = "https%3A%2F%2Fprovider.example";
        let form = format!("code={token}&state={}&iss={issuer}", parameter("state"));
        (start.binding, form)
    };
    let finish = |(binding, form): (Binding, String)| {
        let callback = Callback::Form(form.as_bytes());
        ready(
            site.auth
                .provider_finish(CALLBACK, callback, &binding, None, Client::UNKNOWN),
        )
        .expect("a session")
    };
    let name = Name::new("bob@app.example").expect("a name");
    drop(finish(callback(ProviderAction::SignUp(&name))));
    let least = floor(Pair::new(Algorithm::Rs256), vec![7; 256], 1, 5);
    time(side(move || callback(ProviderAction::SignIn), finish), Some(least))
}

/// The refusal of `input`. The floor is the one verification that a flood of such inputs tries to cause.
fn refuse(algorithm: Algorithm, input: Vec<u8>, refused: impl Fn(&[u8]) -> bool + 'static) -> Vec<Value> {
    let run = move |()| assert!(refused(black_box(&input)), "the input refuses");
    time(side(|| (), run), Some(floor(Pair::new(algorithm), vec![7; 512], 1, 0)))
}

/// The refusal of an assertion of 60 KiB, whose JSON ends one byte early. Each character of its longest string has an
/// escape.
fn refuse_assertion() -> Vec<Value> {
    let mut json = Site::new(|build| build).get().json();
    let _brace = json.pop();
    let escapes = r"\u0041".repeat(10_000);
    let input = [&json[..], br#","padding":""#, escapes.as_bytes(), br#"""#].concat();
    refuse(Algorithm::Es256, input, |input| Assertion::parse(input).is_err())
}

/// The refusal of a credential: with a changed signature, or with a CBOR item that ends one byte early.
fn refuse_credential(forged: bool) -> Vec<Value> {
    let algorithm = Algorithm::MlDsa65EcdsaP256;
    let pair = Pair::new(algorithm);
    let (claims, _, mut input) = issued(Site::new(|build| build), &pair, None);
    let profile = verifier(&pair, &claims);
    let last = input.pop().expect("a signature");
    if forged {
        input.push(last ^ 1);
    }
    refuse(algorithm, input, move |input| {
        profile.verify(input, clock(), &mut budget()).is_err()
    })
}

/// The refusal of a JWT whose header names another algorithm in its last member, after 1 KiB of escapes.
fn refuse_jwt() -> Vec<Value> {
    let pair = Pair::new(Algorithm::Es256);
    let header = format!(r#"{{"kid":"{}","alg":"none"}}"#, r"\u0041".repeat(170));
    let token = format!("{}.{}.", base64url(header.as_bytes()), "A".repeat(8_192));
    let (issuer, audience) = ("https://issuer.example", "https://api.example");
    let profile = jose::Profile::new(Algorithm::Es256, Kind::Access, issuer, audience, Limits::default())
        .and_then(|profile| profile.with_key(Some("k1"), (pair.key)()))
        .expect("a profile");
    refuse(Algorithm::Es256, token.into_bytes(), move |token| {
        profile.verify(core::str::from_utf8(token).expect("ASCII")).is_err()
    })
}

/// The refresh of the trust snapshot of a remote verifier: the check of its signature and of each record, and the
/// install.
fn trust_refresh() -> Vec<Value> {
    let site = Site::new(|build| build);
    let _agent = site.agent(&site.access());
    let root = Pair::new(Algorithm::MlDsa65EcdsaP256);
    let handle = Handle::new(KeyId::from_bytes([20; 16]), Algorithm::MlDsa65EcdsaP256, &root.public).expect("a handle");
    let domain = Id::new("example", "trust").expect("an identifier");
    let draft = ready(trust::Draft::read(
        &mut site.auth.store(),
        &domain,
        &handle,
        clock(),
        Limits::default(),
    ));
    let draft = draft.expect("a draft");
    let message = draft.to_be_signed();
    let snapshot = draft.finish(&(root.sign)(&message), &mut budget()).expect("a snapshot");
    let freshness = Freshness::within(Duration::from_secs(602), Duration::from_secs(2));
    let profile = trust::Profile::new(domain, handle, freshness, Limits::default()).expect("a profile");
    let run = move |mut trust: Trust| {
        let ticket = match trust.refresh(clock()) {
            Ok(Refresh::Fetch(ticket)) => Some(ticket),
            _ => None,
        };
        trust
            .install(ticket.expect("a due refresh"), &snapshot, clock())
            .expect("the snapshot");
        trust
    };
    time(
        side(move || Trust::new(profile.clone()), run),
        Some(floor(root, message, 1, 0)),
    )
}

/// The decision of a policy for one request: the compiled policy of the site, or the stored policy for `resource`. A
/// tuple decides `doc-1` in one read. A link and a tuple decide `doc-2` in two reads.
fn decision(resource: Option<&'static str>) -> Vec<Value> {
    let alice = Principal::Human(Id::new("example", "alice").expect("an identifier"));
    let site = Site::new(|build| match resource {
        Some(_) => build.stored(Stored::load),
        None => build,
    });
    let named = |name| Id::new("example", name).expect("an identifier");
    if resource.is_some() {
        let relation = |name| Relation::new(name).expect("a relation");
        let (viewer, parent) = (relation("viewer"), relation("parent"));
        let rule = |path: &[&Relation]| Rule {
            action: read(),
            path: path.iter().copied().cloned().collect(),
            requires: Requirements::NONE,
            secret: false,
        };
        let rules = Rules::new(vec![rule(&[&viewer]), rule(&[&parent, &viewer])]).expect("the rules");
        change(&site.auth, Change::Rules(&rules));
        for resource in ["doc-1", "folder-1"] {
            let tuple = Tuple {
                resource: &named(resource),
                relation: &viewer,
                principal: &alice,
            };
            change(&site.auth, Change::Tuple(tuple, None));
        }
        let link = Change::Link {
            from: &named("doc-2"),
            relation: &parent,
            to: &[named("folder-1")],
        };
        change(&site.auth, link);
    }
    let (action, resource) = (read(), named(resource.unwrap_or("doc-1")));
    let run = move |()| ready(site.auth.evaluate(&alice, &action, &resource, Stated::default())).expect("a permit");
    time(side(|| (), run), None)
}

/// Commits `change` of the stored policy by the host.
fn change(auth: &Auth<Memory>, change: Change<'_>) {
    let host = Principal::Workload(Id::new("example", "bench").expect("an identifier"));
    ready(rsauthnz_policy::change(auth, By::Host(&host), change)).expect("a commit");
}

/// A query and its reply of 100 rows, each with a key of 48 bytes, a value of 256 bytes, and an integer. The floor is
/// the least work of a client that owns its rows: one copy, and one read of each length.
fn postgres_rows() -> Vec<Value> {
    let mut row = 3_i16.to_be_bytes().to_vec();
    for field in [&[1; 48][..], &[2; 256], &[3; 8]] {
        row.extend_from_slice(&i32::try_from(field.len()).expect("a short field").to_be_bytes());
        row.extend_from_slice(field);
    }
    let mut columns = 3_i16.to_be_bytes().to_vec();
    for (name, kind) in [("key", 17_i32), ("data", 17), ("version", 20)] {
        columns.extend_from_slice(name.as_bytes());
        columns.extend_from_slice(&[0; 7]);
        columns.extend_from_slice(&kind.to_be_bytes());
        columns.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 1]);
    }
    let reply = [
        server::message(b'1', &[]),
        server::message(b'2', &[]),
        server::message(b'T', &columns),
        server::message(b'D', &row).repeat(100),
        server::message(b'C', b"SELECT 100\0"),
        server::message(b'Z', b"I"),
    ]
    .concat();
    let copied = reply.clone();
    let mut engine = server::started("a password", rspostgres::Limits::default());
    engine.receive(&server::opening("a password")).expect("the opening");
    assert!(matches!(engine.outcome(), Some(Ok(_))), "the server knows the password");
    let run = move |()| {
        engine
            .query(
                "SELECT key, data, version FROM records WHERE key = $1",
                &[rspostgres::Param::I64(1)],
            )
            .expect("a query");
        drop(engine.transmit());
        engine.receive(black_box(&reply)).expect("the reply");
        let rows = engine.outcome().expect("a complete reply").expect("rows").rows;
        assert_eq!(rows.len(), 100);
        rows
    };
    let least = move |()| {
        let owned = black_box(&copied).clone();
        let (mut rest, mut fields) = (&owned[..], 0);
        while let Some((&[kind, a, b, c, d], after)) = rest.split_first_chunk::<5>() {
            let length = usize::try_from(u32::from_be_bytes([a, b, c, d])).expect("a length") - 4;
            let (mut body, next) = after.split_at(length);
            rest = next;
            while kind == b'D' && body.len() > 2 {
                let (count, field) = body.split_at(if fields % 3 == 0 { 6 } else { 4 });
                let length = u32::from_be_bytes(count[count.len() - 4..].try_into().expect("4 bytes"));
                body = &field[usize::try_from(length).expect("a length")..];
                fields += 1;
            }
        }
        assert_eq!(fields, 300);
        owned
    };
    time(side(|| (), run), Some(side(|| (), least)))
}

/// The start of an `Auth` on a new store, with no issuer, policy, or bridge.
fn build_new() -> Vec<Value> {
    let make = || (Memory::new(Schedule::None), Arc::default());
    let run = |(store, vault): (Memory, Arc<Vault>)| {
        let site = Auth::builder("https://app.example", "Example");
        ready(site.build(store, &vault, clock)).expect("an auth")
    };
    time(side(make, run), None)
}

/// The start of another `Auth` of a site with an issuer, a policy, and a bridge, as a server of many tenants does it.
fn join() -> impl Fn() -> Auth<Memory> {
    let (store, vault) = (Memory::new(Schedule::None), Arc::<Vault>::default());
    let join = move || ready(configured(&vault, 1).build(store.clone(), &vault, clock)).expect("an auth");
    // The first start activates the store, and the second one moves the mark past the records of the site.
    drop(join());
    drop(join());
    join
}

fn build_join() -> Vec<Value> {
    let join = join();
    time(side(|| (), move |()| join()), None)
}

/// The memory of an idle `Auth`, with no pool of a database.
fn memory_auth() -> Vec<Value> {
    vec![resident(2_000, join(), None)]
}

/// The memory of one active session in the memory binding, with the replay, audit, and outcome records of its sign-in.
fn memory_session() -> Vec<Value> {
    let site = Site::new(|build| build);
    let sign_in = || drop(ready(site.auth.sign_in(site.assertion(), None)).expect("a sign-in"));
    vec![resident(10_000, sign_in, Some(records(site, sign_in)))]
}

/// The memory of one agent with its grant and its credential in the memory binding, with the records of their commits.
fn memory_grant() -> Vec<Value> {
    let site = Site::new(|build| build);
    let access = site.access();
    let agent = || drop(site.agent(&access));
    vec![resident(1_000, agent, Some(records(site, agent)))]
}

/// The least memory of the unit that `make` adds to the store of `site`: the bytes of its records, and the 64 bytes that
/// Valkey 9.1.1 adds to each key.
fn records(site: &Site, make: impl Fn()) -> f64 {
    let held = || {
        let mut store = site.auth.store();
        let records = Record::ALL.iter().flat_map(|kind| {
            let prefix = kind.key(&[]).expect("a prefix");
            ready(store.range(&prefix, None, NonZeroUsize::MAX)).expect("the records")
        });
        let bytes = records.map(|(key, record)| key.as_bytes().len() + record.data.len() + 64);
        u32::try_from(bytes.sum::<usize>()).expect("a small store")
    };
    let before = held();
    make();
    f64::from(held() - before)
}
