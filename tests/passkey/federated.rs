//! Provider sign-in, link, and unlink at the site of the passkey tests: two providers, A and B, whose Ed25519 keys the
//! tests hold, sign ID tokens for a subject, with an email address that no transition reads. The clients authenticate
//! with a client secret and turn the other FAPI 2.0 protections off. Their file custody holds no key.

use core::time::Duration;

use core::num::NonZeroUsize;
use rsauthnz::account::{FRESH_MAX, Fresh, Link, Name};

use rsauthnz::cbor::{self, Value};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::evidence::Method;
use rsauthnz::id::{Human, Id, Principal, Workload};
use rsauthnz::jose;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{
    self, Authorization, Binding, Callback, ClientAuth, Config, Fetched, Intent, IssParameter, Issuer, Jar, Jarm,
    Metadata, Par, ResponseMode, Security, TokenBinding,
};
use rsauthnz::passkey::{Error, User, UserHandle};
use rsauthnz::recovery::Methods;
use rsauthnz::session::{Access, Check, Opened};
use rsauthnz::store::driver::{Answer, Lookup, Plan};
use rsauthnz::store::journal::Role;
use rsauthnz::store::{Kind, Store as _};
use rsauthnz::transition::{self, Audit, Key, OperationId, Outcome, Proposal};
use rsauthnz_conformance::suite::{Fault, Subject as _};
use rscodec::base64::Profile::Url;
use rscrypto::auth::Ed25519SecretKey;

use super::authenticator::Passkey;
use super::{HANDLE, Site, alice, at, authority, ready, refused};

const A: &str = "https://a.example";
const B: &str = "https://b.example";

/// The provider tokens of each token response, which a sign-in with no provider API access never keeps.
const ACCESS_TOKEN: &str = "provider-access-token-5f0c";
const REFRESH_TOKEN: &str = "provider-refresh-token-91d2";

fn bob() -> Id<Human> {
    Id::new("acme", "bob").expect("an identifier")
}

/// The signing key of the provider of `issuer`.
fn provider(issuer: &str) -> Ed25519SecretKey {
    Ed25519SecretKey::from_bytes(if issuer == A { [1; 32] } else { [2; 32] })
}

fn b64(bytes: &[u8]) -> String {
    let mut out = vec![0; Url.encoded_len(bytes.len()).expect("a length")];
    String::from_utf8(Url.encode(bytes, &mut out).expect("base64url").to_vec()).expect("ASCII")
}

/// The redirect URI of `issuer`.
fn redirect(issuer: &str) -> String {
    format!("https://app.example/oidc/{}", if issuer == A { "a" } else { "b" })
}

/// The configured issuer `issuer`, with its JWK set.
fn issuer(issuer: &str) -> Issuer {
    let x = b64(&provider(issuer).public_key().to_bytes());
    let set = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#);
    let (authorize, token, redirect) = (
        format!("{issuer}/authorize"),
        format!("{issuer}/token"),
        redirect(issuer),
    );
    let config = Config {
        issuer,
        client_id: "client",
        security: Security {
            client_auth: ClientAuth::Basic("secret"),
            token_binding: TokenBinding::Off,
            par: Par::Off,
            jar: Jar::Off,
            jarm: Jarm::Off,
        },
        redirect_uri: &redirect,
        verification: rsauthnz::oidc::Verification::Recent,
        response_mode: ResponseMode::Query,
        algorithms: &[Algorithm::Ed25519],
        metadata: Metadata::Static {
            authorization_endpoint: &authorize,
            token_endpoint: &token,
            pushed_authorization_request_endpoint: None,
            end_session_endpoint: None,
            backchannel_logout_supported: false,
            iss_parameter: IssParameter::Required,
            key_set: set.as_bytes(),
        },
    };
    Issuer::new(&config, Limits::default()).expect("an issuer")
}

/// A started login: its issuer, its binding, and the parameters of its authorization request.
struct Started {
    issuer: &'static str,
    binding: Binding,
    url: String,
}

impl Started {
    /// The value of the parameter `name` of the authorization request.
    fn param(&self, name: &str) -> &str {
        let prefix = format!("{name}=");
        self.url
            .split(['?', '&'])
            .find_map(|pair| pair.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("no parameter {name}"))
    }
}

/// The site of the passkey tests, its relying party of issuers A and B, and the file custody of the relying party.
struct World {
    site: Site,
    oidc: oidc::RelyingParty,
    custody: FileCustody,
}

/// The directory of the file custody of the test process.
fn custody_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rsauthnz-federated-{}", std::process::id()))
}

impl Drop for World {
    fn drop(&mut self) {
        // Each test runs in its own process, so no other test uses the directory.
        std::fs::remove_dir_all(custody_dir()).unwrap_or_default();
    }
}

impl World {
    fn new() -> Self {
        let oidc = oidc::RelyingParty::new(authority(), vec![issuer(A), issuer(B)], Limits::default())
            .expect("a relying party");
        std::fs::create_dir_all(custody_dir()).expect("the directory of the custody");
        Self {
            site: Site::new(),
            oidc,
            custody: FileCustody::open(custody_dir(), Isolation::User).expect("a file custody"),
        }
    }

    /// Commits a login with `issuer` for `intent` at `seconds`, which asks for an authentication no older than
    /// `max_age`.
    fn start(&mut self, issuer: &'static str, intent: Intent<'_>, max_age: Option<Duration>, seconds: u64) -> Started {
        let start = self.oidc.start(
            issuer,
            intent,
            max_age,
            &self.custody,
            at(seconds),
            &mut self.site.random,
        );
        let (proposal, plan, login) = ready(start).expect("a start");
        let outcome = self.site.node.commit(proposal, plan);
        let (binding, Authorization::Redirect(url)) = login.release(&outcome).expect("an accepted start") else {
            panic!("a request in the address");
        };
        Started { issuer, binding, url }
    }

    /// The callback of `login` at `seconds`, and the finish with an ID token for `subject`, whose email address is
    /// `email`.
    fn verify(
        &mut self,
        login: &Started,
        subject: &str,
        email: &str,
        seconds: u64,
    ) -> Result<oidc::SignIn, oidc::Error> {
        let iss = login.issuer.replace(':', "%3A").replace('/', "%2F");
        let query = format!("code=code&state={}&iss={iss}", login.param("state"));
        let redirect = redirect(login.issuer);
        let callback = self.oidc.callback(
            &mut self.site.node.memory,
            &redirect,
            Callback::Query(&query),
            &login.binding,
            at(seconds),
        );
        let mut exchange = ready(callback).map_err(|failure| match failure {
            oidc::Failure::Refused(error) => error,
            oidc::Failure::Store(error) => panic!("the read failed: {error:?}"),
        })?;
        ready(exchange.request(&self.oidc, None, &self.custody, at(seconds), &mut self.site.random))?;
        let time = at(seconds).estimate().as_secs();
        let claims = format!(
            r#"{{"iss":"{}","sub":"{subject}","aud":["client"],"iat":{time},"exp":{},"nonce":"{}","auth_time":{},"email":"{email}"}}"#,
            login.issuer,
            time + 300,
            login.param("nonce"),
            time - 1,
        );
        let input = jose::signing_input(Algorithm::Ed25519, None, None, claims.as_bytes()).expect("an input");
        let token = jose::compact(&input, &provider(login.issuer).sign(input.as_bytes()).to_bytes());
        let body = format!(
            r#"{{"token_type":"Bearer","access_token":"{ACCESS_TOKEN}","refresh_token":"{REFRESH_TOKEN}","id_token":"{token}"}}"#
        );
        let fetched = Fetched {
            presented: None,
            status: 200,
            body: body.as_bytes(),
        };
        exchange.finish(&self.oidc, Ok(fetched), at(seconds))
    }

    /// The verified sign-in of `subject` at `issuer` for `intent`, started at `seconds` and finished one second later.
    fn verified(
        &mut self,
        issuer: &'static str,
        subject: &str,
        intent: Intent<'_>,
        max_age: Option<Duration>,
        seconds: u64,
    ) -> oidc::SignIn {
        let login = self.start(issuer, intent, max_age, seconds);
        self.verify(&login, subject, "alice@app.example", seconds + 1)
            .expect("a verified sign-in")
    }

    /// The proposal of the provider sign-in of `sign_in`.
    fn propose(&mut self, sign_in: &oidc::SignIn) -> Result<(Proposal, Plan, rsauthnz::session::Opening), Error> {
        let site = &mut self.site;
        let proposed = site.rp.provider_sign_in(
            &mut site.node.memory,
            sign_in,
            &site.sessions,
            None,
            &mut site.random,
            &mut site.node.driver,
        );
        ready(proposed).map_err(refused)
    }

    /// Commits the provider sign-in of `sign_in`, and gives the opened session.
    fn open(&mut self, sign_in: &oidc::SignIn) -> Result<Opened, Error> {
        let (proposal, plan, opening) = self.propose(sign_in)?;
        let outcome = self.site.node.commit(proposal, plan);
        Ok(opening.release(&outcome).expect("an accepted sign-in"))
    }

    /// Commits the sign-in of `subject` at `issuer` at `seconds`, which asks for `max_age`.
    fn sign_in(
        &mut self,
        issuer: &'static str,
        subject: &str,
        max_age: Option<Duration>,
        seconds: u64,
    ) -> Result<Opened, Error> {
        let sign_in = self.verified(issuer, subject, Intent::SignIn(site()), max_age, seconds);
        self.open(&sign_in)
    }

    /// Commits the sign-up of `account` with the user handle `handle` and the name `text` through `subject` at `issuer`
    /// at `seconds`. It asks for a fresh authentication, so its session is a fresh user verification.
    fn sign_up(
        &mut self,
        issuer: &'static str,
        subject: &str,
        account: &Id<Human>,
        handle: [u8; 32],
        text: &str,
        seconds: u64,
    ) -> Result<Opened, Error> {
        let name = Name::new(text).expect("a name");
        let user = User {
            account,
            handle: UserHandle::from_bytes(handle),
            name: &name,
            display_name: "User",
        };
        let sign_in = self.verified(
            issuer,
            subject,
            Intent::SignUp(site(), user),
            Some(Duration::ZERO),
            seconds,
        );
        self.open(&sign_in)
    }

    /// The session of `opened` at `seconds`.
    fn access(&mut self, opened: &Opened, seconds: u64) -> Access {
        let check = self
            .site
            .sessions
            .check(&mut self.site.node.memory, opened.session.identifier(), at(seconds));
        match ready(check) {
            Ok(Check::Active(access)) => access,
            other => panic!("the session does not serve: {other:?}"),
        }
    }

    /// The proposal of the link of `subject` at `issuer` to the account of `access` with the verification `fresh`,
    /// started at `seconds`.
    fn propose_link(
        &mut self,
        access: &Access,
        fresh: &Fresh,
        issuer: &'static str,
        subject: &str,
        seconds: u64,
    ) -> Result<(Proposal, Plan), Error> {
        let sign_in = self.verified(issuer, subject, Intent::Link(access), None, seconds);
        let site = &mut self.site;
        let link = site.rp.link(
            &mut site.node.memory,
            fresh,
            &sign_in,
            &mut site.random,
            &mut site.node.driver,
        );
        ready(link).map_err(refused)
    }

    /// Commits the link of `subject` at `issuer` to the account of `access` with `fresh`, started at `seconds`.
    fn link(&mut self, access: &Access, fresh: &Fresh, issuer: &'static str, subject: &str, seconds: u64) -> Outcome {
        let (proposal, plan) = self
            .propose_link(access, fresh, issuer, subject, seconds)
            .expect("a link");
        changed(&proposal, fresh, "create");
        self.site.node.commit(proposal, plan)
    }

    /// The links of the account with the user handle `handle`.
    fn links(&mut self, handle: [u8; 32]) -> Vec<Link> {
        let handle = UserHandle::from_bytes(handle);
        let links = self.site.rp.links(&mut self.site.node.memory, &handle);
        ready(links).map_err(refused).expect("the links")
    }

    /// Commits the end of the link of `issuer` of alice with `fresh` at `seconds`.
    fn unlink(&mut self, fresh: &Fresh, issuer: &str, seconds: u64) -> Result<Outcome, Error> {
        let link = self
            .links(HANDLE)
            .into_iter()
            .find(|link| link.issuer() == issuer)
            .expect("a link of the issuer");
        let site = &mut self.site;
        let unlink = site
            .rp
            .unlink(&mut site.node.memory, fresh, &link, at(seconds), &mut site.random);
        let (proposal, plan) = ready(unlink).map_err(refused)?;
        changed(&proposal, fresh, "revoke");
        Ok(site.node.commit(proposal, plan))
    }

    /// The account that `name` finds in the directory.
    fn named(&mut self, text: &str) -> Option<Id<Human>> {
        let found = ready(
            self.site
                .rp
                .find(&mut self.site.node.memory, &Name::new(text).expect("a name")),
        );
        found.expect("a read").map(|account| account.account().clone())
    }

    /// Alice, signed up through subject `a-1` of A at 10: her session at 12 and its fresh user verification.
    fn alice(&mut self) -> (Access, Fresh) {
        let opened = self
            .sign_up(A, "a-1", &alice(), HANDLE, "alice@app.example", 10)
            .expect("a sign-up");
        let access = self.access(&opened, 12);
        let fresh = Fresh::check(&access, FRESH_MAX, at(12)).expect("a fresh verification");
        (access, fresh)
    }
}

/// The event of the change `change` of a provider link of the account of `fresh`.
fn changed(proposal: &Proposal, fresh: &Fresh, change: &str) {
    let user = fresh.account().to_string();
    let members = ["user", &user, "credential_type", "provider-link", "change_type", change];
    crate::events::states(proposal, 4, &members);
}

/// The workload of the site, which the audit of a sign-in start names.
fn site() -> Principal {
    Principal::Workload(Id::<Workload>::new("acme", "app").expect("an identifier"))
}

fn human(opened: &Opened) -> &Principal {
    opened.evidence.subject()
}

/// Contract: a sign-up claims its name, makes its account, and links its identity in one commit. Each later sign-in of
/// the identity opens a session of that account, a sign-up of it too, and a callback after a commit finds no
/// transaction.
#[test]
fn a_sign_up_makes_one_account_that_each_later_sign_in_of_its_identity_reaches() {
    let mut world = World::new();
    let name = Name::new("ann@app.example").expect("a name");
    let user = User {
        account: &alice(),
        handle: UserHandle::from_bytes(HANDLE),
        name: &name,
        display_name: "Ann",
    };
    let login = world.start(A, Intent::SignUp(site(), user), None, 10);
    let sign_in = world.verify(&login, "a-1", "ann@app.example", 11).expect("a sign-in");
    let opened = world.open(&sign_in).expect("a sign-up");
    assert_eq!(human(&opened), &Principal::Human(alice()));
    assert_eq!(opened.evidence.method(), Method::Provider);
    assert_eq!(world.named("ann@app.example"), Some(alice()));
    assert_eq!(
        world.verify(&login, "a-1", "ann@app.example", 12).err(),
        Some(oidc::Error::Transaction)
    );

    let again = world.sign_in(A, "a-1", None, 20).expect("a sign-in");
    assert_eq!(human(&again), &Principal::Human(alice()));
    let other = world
        .sign_up(A, "a-1", &bob(), [8; 32], "bob@app.example", 30)
        .expect("a sign-in of the linked identity");
    assert_eq!(human(&other), &Principal::Human(alice()));
    assert_eq!(world.named("bob@app.example"), None);
    assert_eq!(world.links(HANDLE).len(), 1);
}

/// Contract: a provider identity is its issuer and its subject. A sign-in of an identity that no account links refuses,
/// also when its email address is the name of an account.
#[test]
fn a_sign_in_of_an_unlinked_identity_refuses_although_its_email_names_an_account() {
    let mut world = World::new();
    world.alice();
    assert_eq!(world.named("alice@app.example"), Some(alice()));
    let sign_in = world.verified(B, "b-1", Intent::SignIn(site()), None, 20);
    assert_eq!(world.open(&sign_in).err(), Some(Error::Unlinked));
    assert_eq!(world.links(HANDLE).len(), 1);
}

/// Contract: two accounts that link one identity at one time commit once, and the identity signs in to that account.
/// A login of a sign-in links nothing.
#[test]
fn two_links_of_one_identity_by_two_accounts_commit_once() {
    let mut world = World::new();
    let (alice_access, alice_fresh) = world.alice();
    let bob_opened = world
        .sign_up(A, "a-2", &bob(), [8; 32], "bob@app.example", 10)
        .expect("a sign-up");
    let bob_access = world.access(&bob_opened, 12);
    let bob_fresh = Fresh::check(&bob_access, FRESH_MAX, at(12)).expect("a fresh verification");

    let sign_in = world.verified(B, "b-1", Intent::SignIn(site()), None, 13);
    let site = &mut world.site;
    let refused_link = ready(site.rp.link(
        &mut site.node.memory,
        &alice_fresh,
        &sign_in,
        &mut site.random,
        &mut site.node.driver,
    ));
    assert_eq!(refused_link.map_err(refused).err(), Some(Error::Purpose));

    let first = world
        .propose_link(&alice_access, &alice_fresh, B, "b-1", 14)
        .expect("a link of alice");
    let second = world
        .propose_link(&bob_access, &bob_fresh, B, "b-1", 14)
        .expect("a link of bob");
    let outcomes = [first, second].map(|(proposal, plan)| world.site.node.commit(proposal, plan));
    let accepted = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Outcome::Accepted(_)))
        .count();
    assert_eq!(accepted, 1, "{outcomes:?}");
    assert!(matches!(outcomes[1], Outcome::Conflict), "{outcomes:?}");
    let opened = world.sign_in(B, "b-1", None, 20).expect("a sign-in");
    assert_eq!(human(&opened), &Principal::Human(alice()));
    assert_eq!(world.links([8; 32]).len(), 1);
}

/// Contract: an unlink never ends the last sign-in method of an account, also when the account has a recovery code. An
/// ended link signs in to nothing.
#[test]
fn an_unlink_of_the_last_sign_in_method_refuses_also_with_a_recovery_code() {
    let mut world = World::new();
    let (access, fresh) = world.alice();
    world.site.new_code(&fresh, 13);
    assert_eq!(
        world.unlink(&fresh, A, 14).err(),
        Some(Error::Transition(transition::Error::LastAnchor))
    );
    assert!(matches!(
        world.link(&access, &fresh, B, "b-1", 15),
        Outcome::Accepted(_)
    ));
    assert!(matches!(world.unlink(&fresh, A, 17), Ok(Outcome::Accepted(_))));
    assert_eq!(world.sign_in(A, "a-1", None, 20).err(), Some(Error::Unlinked));
    assert_eq!(
        world.unlink(&fresh, B, 22).err(),
        Some(Error::Transition(transition::Error::LastAnchor))
    );
}

/// Contract: a provider link is a sign-in method, so the removal of the only passkey of an account with a link commits,
/// and the link still signs in.
#[test]
fn a_passkey_removal_commits_when_a_provider_link_stays() {
    let mut world = World::new();
    let passkey = world.site.register(Algorithm::Ed25519, -8, 1, 0);
    let (access, fresh) = world.site.verified(&passkey);
    assert!(matches!(
        world.link(&access, &fresh, A, "a-1", 13),
        Outcome::Accepted(_)
    ));
    let listed = ready(
        world
            .site
            .rp
            .passkeys(&mut world.site.node.memory, &UserHandle::from_bytes(HANDLE)),
    )
    .map_err(refused)
    .expect("the passkeys");
    let site = &mut world.site;
    let remove = site.rp.remove(
        &mut site.node.memory,
        &fresh,
        &listed[0],
        at(15),
        &mut site.random,
        &mut site.node.driver,
    );
    let (proposal, plan) = ready(remove).map_err(refused).expect("a removal");
    assert!(matches!(site.node.commit(proposal, plan), Outcome::Accepted(_)));
    let opened = world.sign_in(A, "a-1", None, 20).expect("a sign-in");
    assert_eq!(human(&opened), &Principal::Human(alice()));
}

/// Contract: a link whose response a crash lost completes once at a restore from a snapshot before it.
#[test]
fn a_link_in_doubt_completes_once_at_restore() {
    let mut world = World::new();
    let (access, fresh) = world.alice();
    let snapshot = world.site.node.memory.snapshot();
    let (proposal, plan) = world.propose_link(&access, &fresh, B, "b-1", 13).expect("a link");
    let operation = proposal.operation().clone();
    world.site.node.memory.inject_application(Fault::LostResponse);
    assert!(matches!(world.site.node.commit(proposal, plan), Outcome::Unknown(_)));
    world.site.node.memory.restore(&snapshot);
    world.site.node.driver.restore(at(0)).expect("a restore");
    world.site.node.run();
    let opened = world.sign_in(B, "b-1", None, 20).expect("a sign-in");
    assert_eq!(human(&opened), &Principal::Human(alice()));
    let ticket = world.site.node.driver.lookup(operation).expect("a lookup");
    world.site.node.run();
    assert!(matches!(
        world.site.node.driver.take(ticket),
        Some(Answer::Lookup(Lookup::Committed(_)))
    ));
}

/// Contract: a recovery that ends the other sign-in methods ends each provider link too, so a link that a thief added
/// signs in to nothing. The identity can then make a new account.
#[test]
fn a_recovery_that_ends_the_other_methods_ends_each_link() {
    let mut world = World::new();
    let lost = world.site.register(Algorithm::Ed25519, -8, 1, 0);
    let (access, fresh) = world.site.verified(&lost);
    let text = world.site.new_code(&fresh, 13);
    assert!(matches!(
        world.link(&access, &fresh, A, "a-1", 14),
        Outcome::Accepted(_)
    ));
    let challenge = world.site.recovery_challenge(&alice(), &text, 20).expect("the options");
    let attempt = world
        .site
        .attempt(&Passkey::new(Algorithm::Ed25519, -8, 2), challenge, 21, Methods::End)
        .expect("a recovery");
    let (proposal, plan, _) = attempt.propose(&[]).expect("a proposal");
    assert!(matches!(world.site.node.commit(proposal, plan), Outcome::Accepted(_)));
    assert_eq!(world.sign_in(A, "a-1", None, 30).err(), Some(Error::Unlinked));
    assert!(world.links(HANDLE).is_empty());
    let opened = world
        .sign_up(A, "a-1", &bob(), [8; 32], "bob@app.example", 40)
        .expect("a sign-up");
    assert_eq!(human(&opened), &Principal::Human(bob()));
}

/// Contract (A735): an identity whose two records have the untagged digest of the earlier releases in their keys signs
/// in to its account, and no account links it again. Its unlink frees it.
#[test]
fn an_identity_from_before_the_key_of_the_names_keeps_its_account() {
    let mut world = World::new();
    let (access, fresh) = world.alice();
    // An earlier release linked B to alice: the records of its link of A, with the other identity and the digest.
    let node = &mut world.site.node;
    let mut first = |kind: Kind| {
        let prefix = kind.key(&[]).expect("a prefix");
        let mut records = ready(node.memory.range(&prefix, None, NonZeroUsize::MIN)).expect("a range read");
        records.pop().expect("a record of the link of A")
    };
    let ((_, pair), (link_key, _)) = (first(Kind::ProviderLink), first(Kind::AccountLink));
    let form = |items| cbor::encode(&Value::Array(items), Limits::default()).expect("a form");
    let identity = form(vec![Value::Text(B), Value::Text("b-1")]);
    let digest = super::digest("rsauthnz.oidc.pair.1", &identity);
    let account = alice();
    let link = form(vec![
        Value::Text("rsauthnz.oidc.link.1"),
        account.to_cbor(),
        Value::Text(B),
        Value::Text("b-1"),
    ]);
    let audit = Audit {
        actor: Principal::Human(alice()),
        action: Id::new("acme", "import").expect("an identifier"),
        time: at(13),
    };
    let operation = OperationId::new(b"an earlier release").expect("an operation");
    let mut proposal = Proposal::new(operation, audit, &Value::Null, Limits::default()).expect("a proposal");
    let mut plan = Plan::default();
    let version = node.driver.allocate().expect("a stamp").version(authority());
    for (key, data, role) in [
        (Kind::ProviderLink.key(&digest), pair.data, Role::Provider(digest)),
        (
            Key::new(&[&link_key.as_bytes()[..33], &digest].concat()),
            link.into(),
            Role::SignIn(alice()),
        ),
    ] {
        let key = key.expect("a key");
        proposal
            .write(key.clone(), None, version.clone(), None, data)
            .expect("a write");
        plan.anchors.push((key, role));
    }
    assert!(matches!(node.commit(proposal, plan), Outcome::Accepted(_)));

    let opened = world.sign_in(B, "b-1", None, 20).expect("a sign-in");
    assert_eq!(human(&opened), &Principal::Human(alice()));
    assert_eq!(
        world.propose_link(&access, &fresh, B, "b-1", 22).err(),
        Some(Error::Linked)
    );
    assert!(matches!(world.unlink(&fresh, B, 24), Ok(Outcome::Accepted(_))));
    let opened = world
        .sign_up(B, "b-1", &bob(), [8; 32], "bob@app.example", 26)
        .expect("a sign-up");
    assert_eq!(human(&opened), &Principal::Human(bob()));
}

/// Contract: a provider sign-in is a fresh user verification only when its start asked for a `max_age` of at most
/// `FRESH_MAX`.
#[test]
fn a_provider_sign_in_is_fresh_only_with_a_max_age_of_at_most_fresh_max() {
    let mut world = World::new();
    world.alice();
    for (max_age, fresh) in [
        (None, false),
        (Some(FRESH_MAX + Duration::from_secs(1)), false),
        (Some(FRESH_MAX), true),
    ] {
        let opened = world.sign_in(A, "a-1", max_age, 20).expect("a sign-in");
        let access = world.access(&opened, 22);
        assert_eq!(Fresh::check(&access, FRESH_MAX, at(22)).is_ok(), fresh, "{max_age:?}");
    }
}

/// Contract: a sign-in without API consent keeps no API token. After the sign-up and a sign-in,
/// no record of the store holds the access token or the refresh token of the token responses. The FAPI 2.0 sign-in of
/// `tests/oidc.rs` checks the files of a custody that holds client keys.
#[test]
fn a_sign_in_keeps_no_provider_api_token_in_the_store() {
    let mut world = World::new();
    world
        .sign_up(A, "248289761001", &alice(), HANDLE, "alice", 10)
        .expect("a sign-up");
    world.sign_in(A, "248289761001", None, 20).expect("a sign-in");
    let holds = |bytes: &[u8]| {
        [ACCESS_TOKEN, REFRESH_TOKEN]
            .iter()
            .any(|token| bytes.windows(token.len()).any(|window| window == token.as_bytes()))
    };
    let mut records = 0;
    for kind in Kind::ALL {
        let prefix = kind.key(&[]).expect("a prefix");
        let mut after = None;
        loop {
            let limit = NonZeroUsize::new(64).expect("a limit");
            let page = ready(world.site.node.memory.range(&prefix, after.as_ref(), limit)).expect("a range read");
            for (key, record) in &page {
                records += 1;
                assert!(!holds(key.as_bytes()) && !holds(&record.data), "{kind:?}");
            }
            match page.last() {
                Some((key, _)) if page.len() == 64 => after = Some(key.clone()),
                _ => break,
            }
        }
    }
    // The positive control: the scan read the records of the account, the link, and the sessions.
    assert!(records >= 4, "{records}");
}
