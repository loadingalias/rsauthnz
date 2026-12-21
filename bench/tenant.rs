//! The same site for the memory and PostgreSQL measurements.

use core::time::Duration;
use std::sync::{Arc, OnceLock};

use rsauthnz::auth::{self, Auth, Builder};
use rsauthnz::authz::Policy;
use rsauthnz::bridge::{Client, Format, Resource, Scope};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{self, Custody, Handle, Isolation, KeyId, Operation, Report};
use rsauthnz::id::{AuthorityVersion, Id};
use rsauthnz::time::{Reading, ReadingSource};
use rscrypto::auth::MlDsa65EcdsaP256;
use rscrypto::{ChaCha20Rng, SecretBytes};

/// A build needs only the site secret and the public handle of the issuer.
#[derive(Default)]
pub(crate) struct Vault {
    secret: OnceLock<[u8; 32]>,
    issuer: OnceLock<Handle>,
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

    fn sign<'a>(&'a self, _: &'a Handle, _: Algorithm, _: &'a [u8], _: &'a mut ChaCha20Rng) -> Operation<'a, Vec<u8>> {
        Box::pin(async { Err(custody::Error::Algorithm) })
    }

    fn delete(&self, _: KeyId) -> Operation<'_, ()> {
        Box::pin(async { Err(custody::Error::Unknown) })
    }

    fn key<'a>(&'a self, id: KeyId, algorithm: Algorithm, random: &'a mut ChaCha20Rng) -> Operation<'a, Handle> {
        Box::pin(async move {
            let key = self.issuer.get_or_init(|| {
                let (public, _) = MlDsa65EcdsaP256::generate_keypair(|out| {
                    random.fill_bytes(out);
                    Ok(())
                })
                .expect("a composite key");
                Handle::new(id, algorithm, &public.to_bytes()).expect("the issuer handle")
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

/// The clock of the benchmark: a fixed reading with a bound of one second.
pub(crate) fn clock() -> Reading {
    Reading::new(
        Duration::from_secs(1_800_000_000),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// The build checks the policy version. The policy permits no request.
struct Closed(AuthorityVersion);

impl Policy for Closed {
    fn version(&self) -> &AuthorityVersion {
        &self.0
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
        action: Id::new("example", "doc.read").expect("an action"),
    };
    Auth::builder("https://app.example", "Example")
        .authorization(Closed(version))
        .issuer(Arc::clone(vault))
        .bridge(clients, vec![resource], vec![scope])
}
