//! The same site for the memory and PostgreSQL measurements.

use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::{Arc, OnceLock};

use rsauthnz::auth::{self, Auth, Builder};
use rsauthnz::authz::{Permit, Policy, Request, Requirements};
use rsauthnz::bridge::{Client, Format, Resource, Scope};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{self, Custody, Handle, Isolation, KeyId, Operation, Report};
use rsauthnz::id::{Action, AuthorityVersion, Id};
use rsauthnz::time::{Reading, ReadingSource};
use rscrypto::auth::{MlDsa65EcdsaP256, MlDsa65EcdsaP256SecretKey};
use rscrypto::{ChaCha20Rng, SecretBytes};

/// The site secret and the issuer key, in memory.
#[derive(Default)]
pub(crate) struct Vault {
    secret: OnceLock<[u8; 32]>,
    issuer: OnceLock<(Handle, MlDsa65EcdsaP256SecretKey)>,
}

impl Custody for Vault {
    fn report(&self) -> Report {
        Report {
            owner: "the memory of the benchmark",
            plaintext: "the benchmark",
            zeroization: "none",
            recovery: "none",
            isolation: Isolation::User,
        }
    }

    fn enroll<'a>(&'a self, _: KeyId, _: Algorithm, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn rotate<'a>(&'a self, _: &'a Handle, _: KeyId, _: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn sign<'a>(
        &'a self,
        _: &'a Handle,
        _: Algorithm,
        message: &'a [u8],
        _: &'a mut ChaCha20Rng,
    ) -> Operation<'a, Vec<u8>> {
        Box::pin(async {
            let (_, secret) = self.issuer.get().ok_or(custody::Error::Unknown)?;
            let signature = secret.sign_deterministic(message, &[]);
            Ok(signature.expect("a signature").as_bytes().to_vec())
        })
    }

    fn delete(&self, _: KeyId) -> Operation<'_, ()> {
        Box::pin(async { Err(custody::Error::Unknown) })
    }

    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            let (key, _) = self.issuer.get_or_init(|| {
                let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
                    random.fill_bytes(out);
                    Ok(())
                })
                .expect("a composite key");
                let handle = Handle::new(id, algorithm, &public.to_bytes());
                (handle.expect("the issuer handle"), secret)
            });
            (key.id() == id && key.algorithm() == algorithm)
                .then(|| key.clone())
                .ok_or(custody::Error::Unknown)
        })
    }

    fn secret<'a>(&'a self, _: KeyId, random: &'a mut ChaCha20Rng) -> Operation<'a, SecretBytes<32>> {
        Box::pin(async move {
            let secret = self.secret.get_or_init(|| {
                let mut secret = [0; 32];
                random.fill_bytes(&mut secret);
                secret
            });
            Ok(SecretBytes::new(*secret))
        })
    }
}

/// The time of [`clock`], in seconds since the Unix epoch.
pub(crate) static SECONDS: AtomicU64 = AtomicU64::new(1_800_000_000);

/// The clock of the site: the reading of [`SECONDS`] with a bound of one second.
pub(crate) fn clock() -> Reading {
    Reading::new(
        Duration::from_secs(SECONDS.load(Ordering::Relaxed)),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// The action that the policy permits.
pub(crate) fn read() -> Id<Action> {
    Id::new("example", "doc.read").expect("an action")
}

/// The policy of the site: each person can read each resource.
struct Readers(AuthorityVersion);

impl Policy for Readers {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        (*request.action == read()).then(|| Permit {
            principal: request.principal.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            version: self.0.clone(),
            requires: Requirements {
                user_verified: false,
                phishing_resistant: false,
                max_age: Duration::MAX,
            },
            expires: Duration::MAX,
        })
    }
}

/// Each client has one redirect. All clients use the same resource and scope.
pub(crate) fn configured(vault: &Arc<Vault>, clients: usize) -> Builder {
    let version = AuthorityVersion::new(auth::authority(), &[1]).expect("a version");
    let clients = (0..clients)
        .map(|index| Client {
            id: format!("client-{index:02}"),
            name: "Example".into(),
            redirects: vec!["https://client.example/callback".into()],
            jwks: None,
        })
        .collect();
    let resource = Resource {
        uri: "https://app.example/mcp".into(),
        audience: auth::audience(),
        format: Format::Native,
    };
    let scope = Scope {
        name: "doc.read".into(),
        action: read(),
    };
    Auth::builder("https://app.example", "Example")
        .authorization(Readers(version))
        .issuer(Arc::clone(vault))
        .bridge(clients, vec![resource], vec![scope])
}
