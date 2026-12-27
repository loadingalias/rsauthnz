//! The site of the cells: an `Auth` on the memory binding, with one person who has an ES256 passkey. The cells call it
//! through its public API.

#[path = "../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the cells use a part of the test authenticator of the core")]
#[expect(
    clippy::panic,
    reason = "the test authenticator stops on a fixture that it cannot make"
)]
mod authenticator;

use core::num::NonZeroUsize;
use core::pin::pin;
use core::sync::atomic::Ordering;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::account::Name;
use rsauthnz::agent::{Enrollment, Finish, Loopback, RedirectCode};
use rsauthnz::auth::{self, Auth, Builder};
use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::credential::ProofDraft;
use rsauthnz::crypto::Algorithm;
use rsauthnz::grant::{self, Approval, Draft, Permission};
use rsauthnz::id::{Id, Resource};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::passkey::{Assertion, Response};
use rsauthnz::session::Access;
use rsauthnz::store::Capacity;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscodec::base64::Profile::Url;
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey};

use crate::tenant::{SECONDS, Vault, clock, configured, read};
use authenticator::{Get, Passkey, Registration};

/// The seed of the key of the passkey.
pub(crate) const SEED: u8 = 1;
const RP_ID: &str = "app.example";
const ORIGIN: &str = "https://app.example";

/// The output of a future of the memory binding, which is ready at its first poll.
pub(crate) fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the memory binding does no I/O")
}

/// The base64url text of `bytes`, with no padding.
pub(crate) fn base64url(bytes: &[u8]) -> String {
    let mut out = vec![0; Url.encoded_len(bytes.len()).expect("a short value")];
    Url.encode(bytes, &mut out).expect("room for the text");
    String::from_utf8(out).expect("base64url is ASCII")
}

/// The resource that an agent of the site can read.
pub(crate) fn document() -> Id<Resource> {
    Id::new("example", "doc-1").expect("an identifier")
}

/// The signature budget of one artifact.
pub(crate) fn budget() -> SignatureBudget {
    SignatureBudget::new(&Limits::default())
}

pub(crate) struct Site {
    pub(crate) auth: Auth<Memory>,
    passkey: Passkey,
    handle: [u8; 32],
}

/// An agent of the person of a site, with a grant of the read of [`document`].
pub(crate) struct Agent {
    pub(crate) key: TrustedKey,
    pub(crate) credential: Vec<u8>,
    secret: MlDsa65EcdsaP256SecretKey,
}

impl Agent {
    /// The signature of the agent over `message`.
    pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.secret.sign_deterministic(message, &[]);
        signature.expect("a signature").as_bytes().to_vec()
    }
}

impl Site {
    /// The site, with the values of `more` in its builder. It lives as long as the process, as the cells need.
    pub(crate) fn new(more: impl FnOnce(Builder) -> Builder) -> &'static Self {
        let vault: Arc<Vault> = Arc::default();
        // The clock stands still, so no record ends. The store and the share of an agent take each record of a run.
        let store = Memory::new(Schedule::None)
            .with_clock(Arc::new(clock))
            .with_capacity(Capacity {
                records_max: 1 << 24,
                share_max: 1 << 24,
                shards: NonZeroUsize::MIN,
            });
        let auth = ready(more(configured(&vault, 1)).build(store, &vault, clock)).expect("an auth");
        // Each challenge and each signature comes after the replay floor of the start.
        SECONDS.fetch_add(100, Ordering::Relaxed);

        let passkey = Passkey::new(Algorithm::Es256, -7, SEED);
        let name = Name::new("alice@app.example").expect("a name");
        let options = ready(auth.sign_up_options(&name)).expect("the options");
        let registration = Registration::new(&passkey, RP_ID, ORIGIN, authenticator::challenge(&options)).json();
        ready(auth.sign_up(&Response::parse(&registration).expect("a response"))).expect("an account");
        let account = ready(auth.relying_party().find(&mut auth.store(), &name));
        let handle = account.expect("a read").expect("the account").handle().to_bytes();
        Box::leak(Box::new(Self { auth, passkey, handle }))
    }

    /// The parts of an assertion for a new challenge.
    pub(crate) fn get(&self) -> Get<'_> {
        let options = self.auth.sign_in_options().expect("the options");
        let challenge = authenticator::challenge(&options);
        Get::new(&self.passkey, RP_ID, ORIGIN, challenge, self.handle)
    }

    /// An assertion for a new challenge.
    pub(crate) fn assertion(&self) -> Assertion {
        Assertion::parse(&self.get().json()).expect("an assertion")
    }

    /// The access of a new session of the person.
    pub(crate) fn access(&self) -> Access {
        let opened = ready(self.auth.sign_in(self.assertion(), None)).expect("a sign-in");
        let session = ready(self.auth.session(opened.session.identifier()));
        session.expect("the session").0
    }

    /// A new agent with a new key, which the person approves with `access` and grants the read of [`document`] for one
    /// hour.
    pub(crate) fn agent(&self, access: &Access) -> Agent {
        let mut random = self.auth.random().expect("a generator");
        let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
            random.fill_bytes(out);
            Ok(())
        })
        .expect("a key pair");
        let public = public.to_bytes();
        let key = Key {
            kid: None,
            alg: None,
            public: PublicKey::MlDsa65EcdsaP256(&public),
        };
        let key = TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key).expect("a composite key");
        let enrollment = Enrollment {
            key: Box::new(public),
            name: "build-agent".into(),
            loopback: Some(Loopback::parse("http://127.0.0.1:4711/callback").expect("a loopback address")),
            bootstrap: None,
        };
        let auth = &self.auth;
        let (started, device) = ready(auth.agent_enroll(&enrollment, None)).expect("a request");
        ready(auth.agent_request(access, &started.code)).expect("the review");
        let draft = Draft {
            audiences: &[auth::audience()],
            permissions: &[Permission {
                resource: document(),
                action: read(),
                approval: Approval::NotRequired,
                budget: None,
            }],
            deadline: clock().estimate() + Duration::from_hours(1),
            allowance: None,
        };
        let redirect = ready(auth.agent_approve(access, &started.code, Some(&draft))).expect("the approval");
        let redirect = redirect.expect("a redirect");
        let (_, code) = redirect.split_once("code=").expect("a redirect code");
        let mut bytes = [0; 32];
        Url.decode(code.as_bytes(), &mut bytes).expect("base64url");
        let finish = Finish {
            code: started.code,
            device,
            redirect: Some(RedirectCode::from_bytes(bytes)),
        };
        ready(auth.agent_finish(&finish)).expect("the agent");

        let audience = auth::audience();
        let mut nonce = [0; 32];
        random.fill_bytes(&mut nonce);
        let statement = grant::statement(&auth::authority(), &started.agent, &audience, None);
        let proof = ProofDraft::new(&key, &statement, &audience, &nonce, clock()).expect("a proof draft");
        let signature = secret
            .sign_deterministic(&proof.to_be_signed(), &[])
            .expect("a signature");
        let body = grant::Body {
            agent: started.agent,
            key: Box::new(public),
            audience,
            lifetime: None,
            nonce,
            proof: proof.finish(signature.as_bytes(), &mut budget()).expect("a proof"),
            token: None,
        };
        let credential = ready(auth.agent_credential(&body)).expect("the credential");
        let credential = credential.as_bytes().to_vec();
        Agent {
            key,
            credential,
            secret,
        }
    }
}
