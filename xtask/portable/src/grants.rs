//! The authority issues and changes a real grant. The offline reader has only public trust, evidence, policy, and time.

use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::account::Name;
use rsauthnz::agent::{Pairing, PairingCode};
use rsauthnz::auth::{self, Auth};
use rsauthnz::authz::{self, Permit, Policy, Records, Request, Requirements, Step, Undecided};
use rsauthnz::cbor::Value;
use rsauthnz::credential::{ProofDraft, Released, Subject};
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, Handle};
use rsauthnz::evidence::Evidence;
use rsauthnz::grant::{self, Approval, Budget, Grant, Grants, Permission, Window};
use rsauthnz::id::{self, Action, Agent, Audience, AuthorityVersion, Human, Id, Principal, Resource};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::passkey;
use rsauthnz::session::Access;
use rsauthnz::store::driver::Plan;
use rsauthnz::store::{self, Store};
use rsauthnz::time::{Reading, ReadingSource, TimeError};
use rsauthnz::transition::{Audit, Change, Dependency, Key, Proposal};
use rsauthnz::trust::{self, Freshness, OfflineError, Profile, Refresh, Trust};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rscrypto::ChaCha20Rng;

use super::{HostCustody, expect, id, operation, ready, trusted};

#[path = "../../../tests/passkey/authenticator.rs"]
#[expect(
    dead_code,
    clippy::panic,
    reason = "this qualification uses the fixed Ed25519 WebAuthn responses of the test authenticator"
)]
mod authenticator;

type Result<T> = core::result::Result<T, Box<dyn core::error::Error>>;

const ORIGIN: &str = "https://app.example";
const RP: &str = "app.example";

fn reading(time: Duration) -> Reading {
    Reading::new(time, Some(Duration::ZERO), ReadingSource::Caller)
}

fn budget() -> SignatureBudget {
    SignatureBudget::new(&Limits::default())
}

/// The policy of the grant cases. A stored policy also needs the tuple record of the request in the store ([`tuple`]).
#[derive(Clone)]
struct Rules {
    version: AuthorityVersion,
    expires: Duration,
    enabled: bool,
    stored: bool,
}

/// The key of the tuple record that gives the owner the action on the resource: a policy record of an owner of its own.
fn tuple(action: &Id<Action>) -> Key {
    store::policy_key(&Id::<id::Authority>::new("acme.tuple", action.value()).expect("an identifier"))
}

/// Commits the tuple record of `action` at `version`, or its end, through the store of `auth` at `now`.
fn write_tuple(
    auth: &Auth<Memory>,
    action: &Id<Action>,
    version: Option<u8>,
    now: Reading,
    random: &mut ChaCha20Rng,
) -> Result<()> {
    let key = tuple(action);
    let current = ready(Store::read(&mut auth.store(), &key))??;
    let audit = Audit {
        actor: Principal::Human(id("admin")?),
        action: id("tuple.change")?,
        time: now,
    };
    let mut proposal = Proposal::new(operation(random)?, audit, &Value::Null, Limits::default())?;
    proposal.read(match &current {
        Some(record) => Dependency::Version(key.clone(), record.version.clone()),
        None => Dependency::Absent(key.clone()),
    })?;
    proposal.change(match version {
        Some(version) => Change::Write {
            key,
            version: AuthorityVersion::new(id("tuples")?, &[version])?,
            end: None,
            data: Box::from(*b"tuple"),
        },
        None => Change::End(key),
    })?;
    ready(ready(auth.slot())??.commit(proposal, Plan::default(), now))??;
    Ok(())
}

impl Policy for Rules {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        (self.enabled
            && matches!(request.principal, Principal::Human(_))
            && request.resource.value() == "project"
            && matches!(request.action.value(), "read" | "spend" | "publish"))
        .then(|| Permit {
            principal: request.principal.clone(),
            resource: request.resource.clone(),
            action: request.action.clone(),
            version: self.version.clone(),
            expires: self.expires,
            requires: Requirements {
                user_verified: true,
                phishing_resistant: true,
                max_age: Duration::from_secs(300),
            },
        })
    }

    fn step(&self, request: &Request<'_>, records: Records<'_>) -> Step {
        if !self.stored {
            return Step::Decide(self.resolve(request));
        }
        match records.get(&tuple(request.action)) {
            None => Step::Read(vec![tuple(request.action)]),
            Some(record) => Step::Decide(record.and_then(|_| self.resolve(request))),
        }
    }
}

fn sign_in(auth: &Auth<Memory>) -> Result<Access> {
    use authenticator::{Get, Passkey, Registration, challenge};
    let name = Name::new("Alice")?;
    let passkey = Passkey::new(Algorithm::Ed25519, -8, 2);
    let create = ready(auth.sign_up_options(&name))??;
    let response = Registration::new(&passkey, RP, ORIGIN, challenge(&create)).json();
    ready(auth.sign_up(&passkey::Response::parse(&response)?))??;
    let account = ready(auth.relying_party().find(&mut auth.store(), &name))??.ok_or("missing account")?;
    let get = Get::new(
        &passkey,
        RP,
        ORIGIN,
        challenge(&auth.sign_in_options()?),
        account.handle().to_bytes(),
    )
    .json();
    let opened = ready(auth.sign_in(passkey::Assertion::parse(&get)?, None))??;
    Ok(ready(auth.session(opened.session.identifier()))??.0)
}

struct Authority {
    auth: Auth<Memory>,
    grants: Grants,
    custody: Arc<HostCustody>,
    key: Handle,
    root: Handle,
    agent: Id<Agent>,
    owner: Id<Human>,
    holder: Handle,
    audience: Id<Audience>,
    access: Access,
}

impl Authority {
    fn start(
        random: &mut ChaCha20Rng,
        tick: &AtomicU64,
        clock: impl Fn() -> Reading + Clone + Send + Sync + 'static,
        rules: &Rules,
    ) -> Result<Self> {
        let custody = Arc::new(HostCustody::default());
        let store = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
        let auth = ready(
            Auth::builder(ORIGIN, "Offline grant example")
                .authorization(rules.clone())
                .issuer(Arc::clone(&custody))
                .random(random.child(b"grant415", 0))
                .build(store, &*custody, clock),
        )??;
        tick.store(20, Ordering::Relaxed);
        let access = sign_in(&auth)?;
        let code = ready(auth.agent_offer(&access, None))??;
        let holder = custody.new_key(random)?;
        let pairing = Pairing {
            code: PairingCode::parse(code.as_bytes())?,
            key: holder
                .public_key()
                .as_slice()
                .try_into()
                .map(Box::new)
                .map_err(|_| "the holder needs a composite key")?,
            name: "Reader".into(),
        };
        let identity = ready(auth.agent_pair(&pairing))??;
        Ok(Self {
            key: ready(custody.key(auth::issuer_key(RP), Algorithm::MlDsa65EcdsaP256, random))??,
            root: custody.new_key(random)?,
            grants: Grants::new(auth.authority().clone(), Limits::default()),
            auth,
            custody,
            agent: identity.agent,
            owner: identity.owner,
            holder,
            audience: id("report-api")?,
            access,
        })
    }

    fn grant(&self, end: Duration, permissions: &[Permission]) -> Result<Grant> {
        let draft = grant::Draft {
            audiences: core::slice::from_ref(&self.audience),
            permissions,
            deadline: end,
            allowance: None,
        };
        Ok(ready(self.auth.grant(&self.access, &self.agent, &draft))??)
    }

    fn snapshot(&self, now: Reading, random: &mut ChaCha20Rng) -> Result<Vec<u8>> {
        let draft = ready(trust::Draft::agent(
            &mut self.auth.store(),
            &self.grants,
            &self.owner,
            &self.agent,
            &self.root,
            now,
        ))??;
        let signature = self.custody.signature(&self.root, &draft.to_be_signed(), random)?;
        Ok(draft.finish(&signature, &mut budget())?)
    }

    fn proof(&self, key: &Handle, bytes: &[u8], nonce: &[u8; 32], random: &mut ChaCha20Rng) -> Result<Vec<u8>> {
        let draft = ProofDraft::new(&trusted(key)?, bytes, &self.audience, nonce, self.auth.now())?;
        let signature = self.custody.signature(key, &draft.to_be_signed(), random)?;
        Ok(draft.finish(&signature, &mut budget())?)
    }

    fn credential(&self, random: &mut ChaCha20Rng) -> Result<Released> {
        let mut nonce = [0; 32];
        random.fill_bytes(&mut nonce);
        let statement = grant::statement(self.auth.authority(), &self.agent, &self.audience, None);
        let body = grant::Body {
            agent: self.agent.clone(),
            audience: self.audience.clone(),
            lifetime: None,
            nonce,
            proof: self.proof(&self.holder, &statement, &nonce, random)?,
        };
        Ok(ready(self.auth.agent_credential(&body))??)
    }

    fn present(&self, bytes: &[u8], random: &mut ChaCha20Rng) -> Result<Evidence> {
        let profile = self.grants.profile(trusted(&self.key)?, &self.audience)?;
        let verified = profile.verify(bytes, self.auth.now(), &mut budget())?;
        let mut nonce = [0; 32];
        random.fill_bytes(&mut nonce);
        let other = self.custody.new_key(random)?;
        let wrong = self.proof(&other, bytes, &nonce, random)?;
        expect(
            verified
                .possession(&wrong, &nonce, self.auth.now(), &mut budget())
                .is_err(),
            || "another proof key verified".into(),
        )?;
        let proof = self.proof(&self.holder, bytes, &nonce, random)?;
        Ok(verified.possession(&proof, &nonce, self.auth.now(), &mut budget())?)
    }
}

fn install(trust: &mut Trust, bytes: &[u8], now: Reading) -> core::result::Result<(), trust::Error> {
    let Refresh::Fetch(ticket) = trust.refresh(now)? else {
        return Err(trust::Error::Ticket);
    };
    trust.install(ticket, bytes, now)
}

pub(super) fn run(
    random: &mut ChaCha20Rng,
    now: Reading,
    cases: &mut Vec<(&'static str, super::Verdict)>,
) -> Result<()> {
    // One host clock drives the authority on every target. Offline readers get independent bounded readings.
    let base = Duration::from_secs(now.estimate().as_secs());
    let at = |seconds| reading(base.saturating_add(Duration::from_secs(seconds)));
    let tick = Arc::new(AtomicU64::new(0));
    let clock = {
        let tick = Arc::clone(&tick);
        move || reading(base.saturating_add(Duration::from_secs(tick.load(Ordering::Relaxed))))
    };
    let rules = Rules {
        version: AuthorityVersion::new(auth::authority(), &[1])?,
        expires: at(100).estimate(),
        enabled: true,
        stored: false,
    };
    let site = Authority::start(random, &tick, clock, &rules)?;
    let fresh = Freshness {
        max_age: Duration::from_secs(12),
        uncertainty: Duration::from_secs(2),
        propagation: Duration::from_secs(14),
        retry: Duration::from_secs(1),
    };
    let profile = Profile::new(auth::authority(), site.root.clone(), fresh, Limits::default())?
        .for_agent(site.owner.clone(), site.agent.clone());
    expect(profile.residual() == Duration::from_secs(14), || {
        "the declared residual changed".into()
    })?;
    let resource: Id<Resource> = id("project")?;
    let read: Id<Action> = id("read")?;
    let spend = Permission {
        resource: resource.clone(),
        action: id("spend")?,
        approval: Approval::NotRequired,
        budget: Some(Budget::new(id("unit")?, NonZeroU64::MIN, Window::Grant)),
    };
    let publish = Permission {
        action: id("publish")?,
        approval: Approval::Required,
        budget: None,
        resource: resource.clone(),
    };
    let permits = [
        Permission {
            resource: resource.clone(),
            action: read.clone(),
            approval: Approval::NotRequired,
            budget: None,
        },
        spend,
        publish,
    ];
    let first = site.grant(at(70).estimate(), &permits)?;
    let listed = ready(site.auth.agents(&site.access))??;
    expect(
        listed
            .agents
            .first()
            .and_then(|item| item.grant.as_ref())
            .map(|g| g.revision)
            == Some(first.revision),
        || "the owner cannot inspect the grant".into(),
    )?;
    let initial = site.snapshot(at(20), random)?;
    let mut reader = Trust::new(profile.clone());
    let first_evidence = site.present(site.credential(random)?.as_bytes(), random)?;
    let check = |trust: &Trust, evidence: &Evidence, time| {
        trust
            .check_agent(evidence, &site.audience, &read, &resource, &rules, time)
            .map(|scope| scope.end)
    };
    expect(
        check(&reader, &first_evidence, at(20)).err() == Some(OfflineError::Trust(trust::Error::Missing)),
        || "missing trust served".into(),
    )?;
    install(&mut reader, &initial, at(20))?;
    let scope = reader.check_agent(&first_evidence, &site.audience, &read, &resource, &rules, at(21))?;
    expect(
        scope.agent == &site.agent
            && scope.owner == &site.owner
            && scope.end == at(32).estimate()
            && *first_evidence.subject() == Principal::Agent(site.agent.clone())
            && matches!(first_evidence.artifact().map(|a| &a.claims().subject),
        Some(Subject::Agent { owner, agent, revision }) if owner == &site.owner && agent == &site.agent && *revision == first.revision),
        || "the offline read lost its attribution or deadline".into(),
    )?;
    let online = ready(authz::check_agent(
        &site.grants,
        &mut site.auth.store(),
        &first_evidence,
        &read,
        &resource,
        &rules,
        at(21),
    ))??;
    let proposal = online.propose(operation(random)?, Value::Null, at(21))?;
    expect(
        proposal.audit().actor == Principal::Agent(site.agent.clone()) && proposal.owner() == Some(&site.owner),
        || "the audit lost the agent or its owner".into(),
    )?;
    ready(ready(site.auth.slot())??.commit(proposal, Plan::default(), at(21)))??;

    cases.push((
        "offline grant issue and inspection",
        Ok("the signed proof, read, and audit name the agent and its human owner".into()),
    ));

    let denial = |audience, action, resource, policy| {
        reader
            .check_agent(&first_evidence, audience, action, resource, policy, at(21))
            .err()
    };
    let other_audience = id("other-api")?;
    let other_action = id("erase")?;
    let other_resource = id("other-project")?;
    let changed = Rules {
        version: AuthorityVersion::new(auth::authority(), &[2])?,
        ..rules.clone()
    };
    let removed = Rules {
        enabled: false,
        ..rules.clone()
    };
    let stored = Rules {
        stored: true,
        ..rules.clone()
    };
    for (actual, expected) in [
        (
            denial(&other_audience, &read, &resource, &rules),
            OfflineError::Grant(grant::Error::Audience),
        ),
        (
            denial(&site.audience, &other_action, &resource, &rules),
            OfflineError::Grant(grant::Error::Permission),
        ),
        (
            denial(&site.audience, &read, &other_resource, &rules),
            OfflineError::Grant(grant::Error::Permission),
        ),
        (
            denial(&site.audience, &read, &resource, &changed),
            OfflineError::Grant(grant::Error::Policy),
        ),
        (
            denial(&site.audience, &read, &resource, &removed),
            OfflineError::Grant(grant::Error::Authority),
        ),
        (
            denial(&site.audience, &read, &resource, &stored),
            OfflineError::Grant(grant::Error::Undecided(Undecided::Store)),
        ),
        (
            denial(&site.audience, &permits[1].action, &resource, &rules),
            OfflineError::Online,
        ),
        (
            denial(&site.audience, &permits[2].action, &resource, &rules),
            OfflineError::Online,
        ),
    ] {
        expect(actual == Some(expected), || {
            format!("expected {expected:?}, got {actual:?}")
        })?;
    }
    let unknown = Reading::new(at(21).estimate(), None, ReadingSource::Caller);
    expect(
        check(&reader, &first_evidence, unknown).err()
            == Some(OfflineError::Trust(trust::Error::Time(TimeError::UnknownBound))),
        || "an unbounded clock served".into(),
    )?;

    cases.push(("offline grant scope", Ok("audience, key, action, resource, policy, and owner are checked, charges and approvals require an online commit, and a policy that reads a record refuses".into())));

    // The decision of a stored policy in the store of the Worker: the check reads the tuple with the records of the
    // agent, and the removal of the tuple stops the scope at its next use.
    write_tuple(&site.auth, &read, Some(1), at(21), random)?;
    let check_stored = |time| {
        ready(authz::check_agent(
            &site.grants,
            &mut site.auth.store(),
            &first_evidence,
            &read,
            &resource,
            &stored,
            time,
        ))
    };
    let scope = check_stored(at(21))??;
    let enforce = |time| ready(scope.enforce(&mut site.auth.store(), &read, &resource, &stored, time));
    enforce(at(21))??;
    write_tuple(&site.auth, &read, None, at(22), random)?;
    let stopped = enforce(at(22))?.err();
    let refused = check_stored(at(22))?.err();
    expect(
        matches!(stopped, Some(rsauthnz::store::Failure::Refused(grant::Error::Policy)))
            && matches!(
                refused,
                Some(rsauthnz::store::Failure::Refused(grant::Error::Authority))
            ),
        || format!("after the removal of the tuple, the use gave {stopped:?} and the check {refused:?}"),
    )?;
    cases.push((
        "policy decision from a record",
        Ok("a tuple record permits the check of an agent, and its removal stops the scope at its next use".into()),
    ));

    tick.store(26, Ordering::Relaxed);
    let same_issue = site.snapshot(at(26), random)?;
    let changed = site.grant(at(43).estimate(), &permits)?;
    expect(changed.revision != first.revision, || {
        "the grant change reused its revision".into()
    })?;
    let current = site.snapshot(at(26), random)?;
    install(&mut reader, &current, at(26))?;
    expect(
        check(&reader, &first_evidence, at(26)).err() == Some(OfflineError::Grant(grant::Error::Revision)),
        || "the old revision served".into(),
    )?;
    let evidence = site.present(site.credential(random)?.as_bytes(), random)?;
    let record = reader.checkpoint().ok_or("missing protected record")?;
    let mut changed_bytes = Trust::resume(profile.clone(), &record)?;
    expect(
        install(&mut changed_bytes, &same_issue, at(26)) == Err(trust::Error::Inconsistent),
        || "restart accepted different signed bytes at the saved issue time".into(),
    )?;
    let other_profile = Profile::new(auth::authority(), site.root.clone(), fresh, Limits::default())?
        .for_agent(site.owner.clone(), id("another-agent")?);
    let mut other_reader = Trust::resume(other_profile, &record)?;
    expect(
        install(&mut other_reader, &current, at(26)) == Err(trust::Error::Authority),
        || "a restored snapshot crossed the configured agent boundary".into(),
    )?;
    let mut resumed = Trust::resume(profile.clone(), &record)?;
    expect(
        install(&mut resumed, &initial, at(26)) == Err(trust::Error::Rollback),
        || "restart installed a still-live older snapshot".into(),
    )?;
    install(&mut resumed, &current, at(27))?;
    expect(check(&resumed, &evidence, at(27))? == at(38).estimate(), || {
        "restart moved the snapshot deadline".into()
    })?;

    let protected = resumed.checkpoint().ok_or("missing restart time")?;
    let mut earlier = Trust::resume(profile.clone(), &protected)?;
    install(&mut earlier, &current, at(26))?;
    expect(
        check(&earlier, &evidence, at(26)).err() == Some(OfflineError::Trust(trust::Error::Rollback))
            && check(&earlier, &evidence, at(27))? == at(38).estimate(),
        || "an earlier clock served after restart".into(),
    )?;
    let longer = Freshness {
        max_age: Duration::from_secs(40),
        propagation: Duration::from_secs(42),
        ..fresh
    };
    let wider = Profile::new(auth::authority(), site.root.clone(), longer, Limits::default())?
        .for_agent(site.owner.clone(), site.agent.clone());
    let mut wider = Trust::resume(wider, &protected)?;
    install(&mut wider, &current, at(27))?;
    expect(
        check(&wider, &evidence, at(27))? == at(38).estimate() && matches!(wider.refresh(at(32))?, Refresh::Fetch(_)),
        || "a wider restart profile moved the original deadline or refresh".into(),
    )?;

    cases.push((
        "offline grant change and restart",
        Ok("the new revision supersedes the old one, the protected deadline and clock survive restart".into()),
    ));

    tick.store(32, Ordering::Relaxed);
    let live = site.snapshot(at(32), random)?;
    let mut near_grant_end = Trust::resume(profile.clone(), &record)?;
    install(&mut near_grant_end, &live, at(32))?;
    expect(
        check(&near_grant_end, &evidence, at(42))? == at(43).estimate()
            && check(&near_grant_end, &evidence, at(43)).err() == Some(OfflineError::Grant(grant::Error::Expired)),
        || "refresh extended the grant".into(),
    )?;

    tick.store(33, Ordering::Relaxed);
    ready(site.auth.revoke_grant(&site.access, &site.agent))??;
    let revoked = site.snapshot(at(33), random)?;
    let permits_chunk = |reader: &Trust| check(reader, &evidence, at(33)).is_ok();
    let mut chunks = vec![];
    if permits_chunk(&reader) {
        chunks.push(1);
    }
    install(&mut reader, &revoked, at(33))?;
    if permits_chunk(&reader) {
        chunks.push(2);
    }
    expect(
        chunks == [1] && check(&reader, &evidence, at(33)).err() == Some(OfflineError::Grant(grant::Error::NoGrant)),
        || "a chunk followed a known revocation".into(),
    )?;
    let mut restart = Trust::resume(
        profile.clone(),
        &reader.checkpoint().ok_or("missing revocation record")?,
    )?;
    expect(
        install(&mut restart, &current, at(33)) == Err(trust::Error::Rollback),
        || "restart lost a known revocation".into(),
    )?;
    install(&mut restart, &revoked, at(34))?;
    expect(
        check(&restart, &evidence, at(34)).err() == Some(OfflineError::Grant(grant::Error::NoGrant)),
        || "restart served a revoked grant".into(),
    )?;

    cases.push((
        "offline grant revocation",
        Ok("the next chunk refuses, including after restart".into()),
    ));

    // The disconnected reader missed the revocation. Its latest clock bound reaches the exact snapshot end.
    expect(check(&resumed, &evidence, at(37))? == at(38).estimate(), || {
        "the disconnected reader lost its original window".into()
    })?;
    let boundary = Reading::new(at(37).estimate(), Some(Duration::from_secs(1)), ReadingSource::Caller);
    let stale = Some(OfflineError::Trust(trust::Error::Stale));
    expect(
        check(&resumed, &evidence, boundary).err() == stale && check(&resumed, &evidence, at(36)).err() == stale,
        || "a narrower or earlier reading revived an ended window".into(),
    )?;
    let mut ended = Trust::resume(profile.clone(), &resumed.checkpoint().ok_or("missing clock record")?)?;
    expect(
        install(&mut ended, &current, at(36)) == Err(trust::Error::Stale),
        || "a restart extended the disconnected window".into(),
    )?;
    cases.push((
        "offline grant deadlines",
        Ok("the grant and disconnected window expire at their original ends, with a 14-second residual bound".into()),
    ));

    // The one stop of the owner (A447): the next snapshot signs no member for the agent, so an offline check refuses.
    tick.store(38, Ordering::Relaxed);
    site.grant(at(70).estimate(), &permits)?;
    let evidence = site.present(site.credential(random)?.as_bytes(), random)?;
    let mut stopped = Trust::new(profile);
    install(&mut stopped, &site.snapshot(at(38), random)?, at(38))?;
    let served = check(&stopped, &evidence, at(38)).is_ok();
    ready(site.auth.stop_agents(&site.access))??;
    // The reader fetches again when its snapshot is due: 12 seconds after the last one.
    tick.store(51, Ordering::Relaxed);
    install(&mut stopped, &site.snapshot(at(51), random)?, at(51))?;
    expect(
        served && check(&stopped, &evidence, at(51)).err() == Some(OfflineError::Grant(grant::Error::NoGrant)),
        || "a snapshot after the stop served the agent".into(),
    )?;
    cases.push((
        "offline grant stop",
        Ok("the first snapshot after the one stop of the owner refuses each agent".into()),
    ));
    Ok(())
}
