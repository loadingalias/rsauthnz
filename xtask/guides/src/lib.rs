//! Each Rust block of `docs/content`, with the values that its guide gives. A block compiles here, and nothing runs it.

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

/// One function for each block, with the common values. An entry adds its imports and its other values.
macro_rules! blocks {
    ($values:tt $($(#[$cfg:meta])? $name:ident $(-> $error:ty)? { $($context:tt)* })*) => { $(
        $(#[$cfg])?
        async fn $name $values -> Outcome<$($error)?> {
            $($context)*
            include!(concat!(env!("OUT_DIR"), "/", stringify!($name), ".rs"));
            Ok(())
        }
    )* };
}

blocks! {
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

    accounts_1 { use rsauthnz::account::Name; }
    admission_1 { use rsauthnz::auth::{Admission, Budget}; }
    agent_enrollment_1 {}
    agent_enrollment_2 { struct Clock; impl Clock { fn read(&self) -> Reading { any() } } let clock = Clock; }
    agent_enrollment_3 {
        use rsauthnz::{agent::{Binding, Platform}, jose::{Kind, Profile}, trust::KeySet};
        async fn key_set() -> Option<Vec<u8>> { any() }
    }
    agent_enrollment_4 { use agent::Rotation; let (current_key, new_key, generation): ([u8; 2017], [u8; 2017], u64) = any(); }
    agent_enrollment_5 {}
    agent_enrollment_6 { use http::Request; let web: Handle = any(); }
    algorithm_retirement_1 {}
    authorization_1 {} authorization_2 {} authorization_3 {}
    backend_1 {
        use rsauthnz_http::Site;
        struct Http;
        impl Http { fn post(&self, _: &str, _: &str, _: Vec<u8>) -> Ready<Option<http::Response<Vec<u8>>>> { any() } }
        let client = Http;
    }
    backend_2 {} backend_3 {} backend_4 {} backend_5 {}
    #[cfg(feature = "tokio")] bearer_bridge_1 {}
    bearer_bridge_2 {} bearer_bridge_3 { use rsauthnz::bridge::Format; } bearer_bridge_4 {}
    budgets_1 {} budgets_2 {} budgets_3 {}
    certificates_1 {
        use rsauthnz::x509::*;
        let (not_before, not_after, service_key, issuer_key): (Duration, Duration, PublicKey, PublicKey) = any();
    }
    certificates_2 { use rsauthnz::x509::*; let (der, issuer_key): (Vec<u8>, PublicKey) = any(); }
    cli_1 { let operation: [u8; 16] = any(); }
    cli_2 {}
    client_2 { use agent::ENROLLMENT_LIFETIME; fn save(_: &Id<Agent>) -> io::Result<()> { any() } }
    client_3 { let code: String = any(); }
    client_4 {}
    client_5 { use local::enroll::ENROLLMENT_LIFETIME; let (listener, path): (Listener, std::path::PathBuf) = any(); }
    client_6 { let operation: [u8; 16] = any(); }
    credential_format_1 {
        use credential::Draft;
        let (issuer, subject, purpose, expires): (Id<Authority>, Subject, Id<Purpose>, Duration) = any();
        let (issuer_key, holder_key): (TrustedKey, PublicKey<'_>) = any();
    }
    credential_format_2 {
        use credential::Profile;
        let (issuer_key, issuer, purpose): (TrustedKey, Id<Authority>, Id<Purpose>) = any();
    }
    custody_1 {} custody_2 {} custody_3 {}
    events_1 { use rsauthnz::{bridge::introspection_secret, event::Receiver}; }
    events_2 {}
    export_1 { fn carry(_: &[u8]) {} }
    export_2 { use {rsauthnz::custody::Recipient, std::io::Write}; let bytes: Vec<u8> = any(); }
    export_3 {
        fn next_part(_: &mut File) -> io::Result<Option<Vec<u8>>> { any() }
        let (issuer, with, fingerprint): (Arc<FileCustody>, KeyId, [u8; 32]) = any();
    }
    export_4 {}
    grants_1 {} grants_2 {} grants_3 {}
    grants_4 { let draft: grant::Draft<'_> = any(); }
    grants_5 { use grant::History; let (start, at, limit): (Duration, Duration, NonZeroUsize) = any(); }
    http_binding_1 { fn save_note(_: &rsauthnz::account::Account, _: &[u8]) {} }
    http_binding_2 { let response: http::Response<Vec<u8>> = any(); }
    http_signatures_1 {} http_signatures_2 {} http_signatures_3 { use {http::Request, rsauthnz_http::BodyDigest}; }
    jose_1 { use jose::{Kind, Profile}; let (jwks, token): (&[u8], &str) = any(); }
    jose_2 { let payload: Vec<u8> = any(); }
    local_authority_1 {
        use local::{Authority, HostGrant};
        let (owner, origin, id, alice): (Id<Human>, Id<Audience>, Id<rsauthnz::id::Authority>, Id<Human>) = any();
        let (issuer, operation): (Handle, OperationId) = any();
    }
    local_authority_2 {
        use local::{Authority, Bootstrap};
        let (text, authority, holder, issuer, operation): (String, Authority, [u8; 2017], Handle, OperationId) = any();
    }
    memory_binding_1 {} memory_binding_2 {}
    native_sessions_1 { use rsauthnz::session_binding::Challenge; async fn send(_: &[u8]) -> io::Result<()> { any() } }
    native_sessions_2 { use rsauthnz::session_binding::to_be_signed; let (profile, instance): (Id<Purpose>, [u8; 32]) = any(); }
    native_sessions_3 { let challenge: rsauthnz::session_binding::Challenge<'_> = any(); }
    operation_approval_1 {} operation_approval_2 { let (cents, payee): (u64, &str) = any(); }
    parser_limits_1 {} parser_limits_2 { let label: String = any(); }
    passkeys_1 {}
    policy_1 {}
    policy_2 { let (document, owner, alice, host): (Id<Resource>, Relation, Principal, Principal) = any(); }
    policy_3 { let (document, viewer, bob): (Id<Resource>, Relation, Principal) = any(); }
    #[cfg(feature = "tokio")] postgresql_1 { let (store_password, journal_password): (String, String) = any(); }
    provider_api_1 {} provider_api_2 {}
    provider_sign_in_1 { let keys: Arc<FileCustody> = any(); }
    provider_sign_in_2 { let issuer: &str = any(); }
    provider_sign_in_3 { use oidc::{Par, Security}; }
    provider_sign_in_4 { use oidc::*; let anchor_keys: &[u8] = any(); }
    provider_sign_in_5 {
        use oidc::{Config, Entity};
        let (federation_key, keys, work): (Handle, Arc<FileCustody>, Config<'_>) = any();
    }
    receipts_1 {}
    receipts_2 { fn report(_: impl core::error::Error) {} let interval: Duration = any(); }
    receipts_3 { use receipt::*; let (keys, checkpoint, last, receipt): (Vec<u8>, Vec<u8>, Checkpoint, Vec<u8>) = any(); }
    restore_1 {}
    sessions_1 { use session::Policy; }
    sessions_2 {} sessions_3 {} sessions_4 {}
    short_secret_1 {}
    short_secret_2 { let (push, repository): (Id<Action>, Id<Resource>) = any(); }
    short_secret_3 { let (push, repository): (Id<Action>, Id<Resource>) = any(); }
    short_secret_4 -> Problem { let (push, repository): (Id<Action>, Id<Resource>) = any(); }
    storage_1 { fn alert(_: &str) {} fn archive(_: &[u8]) {} let cursor: Option<rsauthnz::transition::Key> = any(); }
    transitions_1 { let (payment, request): (&[u8], Value<'_>) = any(); }
    trust_snapshots_1 {}
    trust_snapshots_2 { use rsauthnz::trust::Draft; let root: Handle = any(); }
    trust_snapshots_3 {
        use rsauthnz::trust::Refresh;
        async fn fetch(_: &str) -> io::Result<Vec<u8>> { any() }
        let url: &str = any();
    }
    trust_snapshots_4 {}
    trust_snapshots_5 { use {grant::Grants, rsauthnz::trust::Draft}; let (owner, root): (Id<Human>, Handle) = any(); }
    trust_snapshots_6 {}
    verification_1 { use rsauthnz::cose::{Key, Profile}; let issuer_key: Vec<u8> = any(); }
    verification_2 { let (profile, artifact): (rsauthnz::cose::Profile, Vec<u8>) = any(); }
    vocabulary_1 {}
    workload_1 {
        use {rsauthnz::authz::Policy, workload::*};
        let (not_after, issuer_key, runner_key): (Duration, PublicKey<'_>, PublicKey<'_>) = any();
    }
    workload_2 {
        use {store::Store, workload::*};
        let (operation, operator): (OperationId, Evidence) = any();
    }
    workload_3 { let operation: OperationId = any(); }
    workload_4 {
        use store::Record;
        let (issuer, registration, retired): (workload::Issuer, Option<Record>, Option<Record>) = any();
    }
}
