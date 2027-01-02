//! The Rust blocks of `docs/content`, with the values that each guide gives. They compile here, and nothing runs them.

#![allow(unused, clippy::all, reason = "a block is a fragment")]

use core::future::Ready;
use core::{num::NonZeroUsize, time::Duration};
use std::{fs::File, io, sync::Arc};

use rsauthnz::approval::{FieldValue, Operation};
use rsauthnz::auth::{Auth, Builder, ProviderReply, ProviderRequest};
use rsauthnz::authz::{Granted, Permit, Requirements};
use rsauthnz::cbor::Value;
use rsauthnz::cose::{PublicKey, TrustedKey};
use rsauthnz::credential::{Claims, Serial, Subject};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Handle, Isolation, KeyId};
use rsauthnz::evidence::Evidence;
use rsauthnz::grant::{Refusal, hold::DEADLINE_DEFAULT};
use rsauthnz::id::{
    Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal, Purpose, Resource, Workload,
};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::store::driver::{Driver, Plan};
use rsauthnz::time::Reading;
use rsauthnz::transition::{OperationId, Proposal};
use rsauthnz::trust::{Freshness, Trust};
use rsauthnz::{
    agent, approval, auth, credential, grant, jose, local, oidc, random, receipt, retire, session, store, text,
    workload,
};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::client::{Cli, Client, Listener, open};
use rsauthnz_http::{Backend, Problem, ProblemKind};
use rsauthnz_policy::{By, Change, Relation, Rule, Rules, Stored, Tuple, change};
use rsauthnz_rsnetwork::Tls;

type Store = Memory;
type Routes = rsauthnz_http::Routes<Store>;
type Outcome<E = Box<dyn core::error::Error>> = Result<(), E>;

/// The authorization policy of a site.
mod policy {
    pub struct Notes(pub rsauthnz::id::AuthorityVersion);

    impl rsauthnz::authz::Policy for Notes {
        fn version(&self) -> &rsauthnz::id::AuthorityVersion {
            &self.0
        }

        fn resolve(&self, _: &rsauthnz::authz::Request<'_>) -> Option<rsauthnz::authz::Permit> {
            None
        }
    }
}

/// A value that the reader has.
fn any<T>() -> T {
    unimplemented!("nothing runs a block")
}

async fn sleep(_: Duration) {}

async fn spawn_blocking<T>(run: impl FnOnce() -> T) -> io::Result<T> {
    Ok(run())
}

async fn send(_: ProviderRequest<'_>) -> Result<ProviderReply, oidc::FetchError> {
    any()
}

/// One function for each guide: the common values, then the imports and the other values of the guide, then its blocks.
macro_rules! guides {
    ($values:tt $($(#[$cfg:meta])? $name:ident $(-> $error:ty)? { $($context:tt)* })*) => { $(
        $(#[$cfg])?
        async fn $name $values -> Outcome<$($error)?> {
            $($context)*
            include!(concat!(env!("OUT_DIR"), "/", stringify!($name), ".rs"));
            Ok(())
        }
    )* };
}

guides! {
    (
        auth: Auth<Store>, routes: Routes, builder: Builder, mut store: Store, custody: Arc<FileCustody>,
        clock: fn() -> Reading, now: Reading, limits: Limits, mut random: rscrypto::ChaCha20Rng,
        mut request: http::Request<Vec<u8>>, client: Client, cli: Cli, backend: Backend, action: Id<Action>,
        resource: Id<Resource>, agent: Id<Agent>, authority: Id<Authority>, audience: Id<Audience>, build_api: Id<Audience>,
        runner: Id<Workload>, access: session::Access, evidence: Evidence, policy: policy::Notes, name: &str, permit: Permit,
        mut scope: Granted, id: OperationId, operation: Operation, released: bool, mut driver: Driver, mut proposal: Proposal,
        handle: Handle, key: Handle, credential: Vec<u8>, proof: Vec<u8>, challenge: [u8; 32], digest: [u8; 32],
        mut trust: Trust, freshness: Freshness, mut file: File, client_key: Handle, dpop_key: Handle,
        stream: rsnetwork::tls::Stream,
    )

    algorithm_retirement {} authorization {} budgets {} custody {} memory_binding {} passkeys {} restore {}
    upgrade {} vocabulary {}
    accounts { use rsauthnz::account::Name; }
    admission { use rsauthnz::auth::{Admission, Budget}; }
    agent_enrollment {
        use {http::Request, rsauthnz::{agent::{Binding, Platform, Rotation}, jose::{Kind, Profile}, trust::KeySet}};
        struct Clock;
        impl Clock { fn read(&self) -> Reading { any() } }
        async fn key_set() -> Option<Vec<u8>> { any() }
        let (clock, web, current_key, new_key, generation): (Clock, Handle, [u8; 2017], [u8; 2017], u64) = any();
    }
    backend {
        use rsauthnz_http::Site;
        struct Http;
        impl Http { fn post(&self, _: &str, _: &str, _: Vec<u8>) -> Ready<Option<http::Response<Vec<u8>>>> { any() } }
        const FINGERPRINT: &str = "";
        let client = Http;
        let (document, owner, person): (Id<Resource>, Relation, Principal) = any();
    }
    #[cfg(feature = "tokio")] bearer_bridge { use rsauthnz::bridge::Format; }
    certificates {
        use rsauthnz::{sigstore::TrustedRoot, x509::*};
        let (not_before, not_after, service_key, issuer_key): (Duration, Duration, PublicKey, PublicKey) = any();
        let der: Vec<u8> = any();
        let (trusted_root, bundle, sha256, version): (&[u8], Vec<u8>, [u8; 32], &str) = any();
    }
    cli { let operation: [u8; 16] = any(); }
    client {
        use {agent::ENROLLMENT_LIFETIME, approval::Status};
        fn save(_: &Id<Agent>) -> io::Result<()> { any() }
        let (code, operation, response): (String, [u8; 16], http::Response<Vec<u8>>) = any();
        let (listener, path): (Listener, std::path::PathBuf) = any();
    }
    credential_format {
        use credential::{Draft, Profile};
        let (issuer, subject, purpose, expires): (Id<Authority>, Subject, Id<Purpose>, Duration) = any();
        let (issuer_key, holder_key): (TrustedKey, PublicKey<'_>) = any();
    }
    events { use rsauthnz::{bridge::introspection_secret, event::Receiver}; }
    export {
        use {rsauthnz::custody::Recipient, std::io::Write};
        fn carry(_: &[u8]) {}
        fn next_part(_: &mut File) -> io::Result<Option<Vec<u8>>> { any() }
        let (issuer, with, fingerprint, bytes): (Arc<FileCustody>, KeyId, [u8; 32], Vec<u8>) = any();
    }
    grants {
        use grant::History;
        let (draft, start, at, limit): (grant::Draft<'_>, Duration, Duration, NonZeroUsize) = any();
    }
    #[cfg(feature = "tokio")] host {
        use rsauthnz_rsnetwork::host::{Host, Server};
        fn page() -> http::Response<Vec<u8>> { any() }
        let (host, server, renewed): (Host, Server, rsnetwork::tls::Identity) = any();
    }
    #[cfg(feature = "tokio")] https_client { let (keys, work): (Arc<FileCustody>, oidc::Config<'_>) = any(); }
    http_binding {
        fn save_note(_: &rsauthnz::account::Account, _: &[u8]) {}
        let response: http::Response<Vec<u8>> = any();
    }
    http_signatures { use {http::Request, rsauthnz_http::BodyDigest}; }
    jose { use jose::{Kind, Profile}; let (jwks, token, payload): (&[u8], &str, Vec<u8>) = any(); }
    local_authority {
        use local::{Authority, Bootstrap, HostGrant};
        let (owner, origin, id, alice): (Id<Human>, Id<Audience>, Id<rsauthnz::id::Authority>, Id<Human>) = any();
        let (text, authority, holder, issuer, operation): (String, Authority, [u8; 2017], Handle, OperationId) = any();
    }
    native_sessions {
        use rsauthnz::session_binding::{Challenge, to_be_signed};
        async fn send(_: &[u8]) -> io::Result<()> { any() }
        let (profile, instance, challenge): (Id<Purpose>, [u8; 32], Challenge<'_>) = any();
    }
    operation_approval { let (cents, payee): (u64, &str) = any(); }
    parser_limits { let label: String = any(); }
    policy {
        let (document, owner, viewer): (Id<Resource>, Relation, Relation) = any();
        let (alice, bob, host): (Principal, Principal, Principal) = any();
    }
    #[cfg(feature = "tokio")] postgresql { let (store_password, journal_password): (String, String) = any(); }
    proofs { use receipt::Verifier; let (keys, file): (Vec<u8>, String) = any(); }
    provider_api {}
    provider_sign_in {
        use oidc::*;
        let (keys, issuer, anchor_keys): (Arc<FileCustody>, &str, &[u8]) = any();
        let (federation_key, work): (Handle, Config<'_>) = any();
    }
    receipts {
        use receipt::*;
        fn report(_: impl core::error::Error) {}
        let (interval, keys, checkpoint, receipt): (Duration, Vec<u8>, Vec<u8>, Vec<u8>) = any();
        let (verifier, last): (Verifier, Checkpoint) = any();
    }
    sessions { use session::Policy; }
    short_secret -> Problem { let (push, repository): (Id<Action>, Id<Resource>) = any(); }
    storage { fn alert(_: &str) {} fn archive(_: &[u8]) {} let cursor: Option<rsauthnz::transition::Key> = any(); }
    transitions { let (payment, request): (&[u8], Value<'_>) = any(); }
    trust_snapshots {
        use {grant::Grants, rsauthnz::trust::{Draft, Refresh}};
        async fn fetch(_: &str) -> io::Result<Vec<u8>> { any() }
        let (owner, root, url): (Id<Human>, Handle, &str) = any();
    }
    verification {
        use rsauthnz::cose::{Key, Profile};
        let (issuer_key, profile, artifact): (Vec<u8>, Profile, Vec<u8>) = any();
    }
    workload {
        use {rsauthnz::authz::Policy, store::{Record, Store}, workload::*};
        let (not_after, issuer_key, runner_key): (Duration, PublicKey<'_>, PublicKey<'_>) = any();
        let (operation, operator, issuer): (OperationId, Evidence, workload::Issuer) = any();
        let (registration, retired): (Option<Record>, Option<Record>) = any();
    }
}
