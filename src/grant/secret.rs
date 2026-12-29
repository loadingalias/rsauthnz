//! The short secret of an enrolled agent, for a client that cannot sign its requests, such as `docker push`.
//!
//! One signed request gives a secret for named permissions of the grant ([`Grants::secret`]). The client sends it with
//! each request, as the password of HTTP Basic or as a bearer token ([`short_secret`]). The record of the secret is the
//! evidence that the secret gives ([`Grants::presented`]), with the credential of the signed request. So the check of
//! the secret is the check of the signed request ([`crate::authz::check_agent`]): a revocation, a stop, a change of the
//! grant, a rotation of the key, or a policy change refuses the next request. A restore ends each secret.

use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use rscrypto::{ChaCha20Rng, SecretString};

use super::{Error, Failure, Grants, read};
use crate::authz::{self, Granted, Policy};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::evidence::{Evidence, Secret};
use crate::id::{Action, Id, Principal, Resource};
use crate::limits::Limit;
use crate::store::driver::{Driver, Plan};
use crate::store::{Kind, Store};
use crate::time::Reading;
use crate::transition::{Audit, OperationId, Prepared, Proposal};
use crate::{crypto, form};

/// The characters of a short secret: the base64url text of 32 random bytes.
pub const SECRET_CHARS: usize = crypto::SECRET_CHARS;

/// The longest lifetime of a short secret: 15 minutes.
pub const SECRET_LIFETIME: Duration = Duration::from_secs(900);

/// The most permissions of one short secret.
pub const SECRET_PERMISSIONS_MAX: usize = 8;

/// The action of the audit record of an issue.
const ISSUE: &str = "grant.secret";

/// The short secret in `authorization`, the value of the `Authorization` field of a request: the password of HTTP Basic
/// credentials with any user name (RFC 7617), or a bearer token (RFC 6750). `None` for each other value, also for a
/// password or a token that has not [`SECRET_CHARS`] characters. Give the text to [`Grants::presented`].
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn short_secret(authorization: &str) -> Option<SecretString> {
    // A CPU with no data-independent decoding issues no secret, so the request has none.
    let basic = form::basic(authorization).ok()?;
    let text = match &basic {
        Some(pair) => pair.as_bytes().split_once(|&byte| byte == b':')?.1,
        None => {
            let (scheme, token) = authorization.split_once(' ')?;
            scheme.eq_ignore_ascii_case("Bearer").then_some(token.as_bytes())?
        }
    };
    let text = core::str::from_utf8(text)
        .ok()
        .filter(|text| text.len() == SECRET_CHARS)?;
    Some(SecretString::from_string(String::from(text)))
}

impl Grants {
    /// Proposes a short secret for `permissions`, each a resource and an action, of the agent whose signed request gave
    /// `evidence`. It serves each check of these permissions in place of a signature. It ends at the earliest of
    /// [`SECRET_LIFETIME`] after `now`, the grant deadline, and the end of each permit, in whole seconds. The proposal
    /// comes with that end, which can be after the end of the credential that signed the request.
    ///
    /// The issue runs the check of each later request of the secret ([`authz::check_agent`]), so the policy must permit a
    /// secret for each action ([`Permit::secret`](authz::Permit::secret)). The commit depends on what the check read. The
    /// store keeps the SHA-256 digest of the secret, and only the accepted commit gives its text, as the artifact of its
    /// receipt. After a lost response, sign a new request: the receipt of a lookup has no artifact.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The check of each permission, and its commit.
    ///
    /// # Errors
    ///
    /// [`Error::Draft`] for no permission, and [`Error::Limit`] for more than [`SECRET_PERMISSIONS_MAX`].
    /// [`Error::Unsigned`] if the evidence is not of a signature of the agent, or the policy permits no secret for an
    /// action, and each other refusal of the check. [`Error::Dit`] if this CPU cannot encode the secret with
    /// data-independent timing. [`Error::Driver`] if the driver does not serve, [`Error::Transition`] for the proposal,
    /// and [`Failure::Store`] if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the evidence, the permissions, the policy, the time, the random source, and the counter are each one input of one issue"
    )]
    pub async fn secret<S: Store>(
        &self,
        store: &mut S,
        evidence: &Evidence,
        permissions: &[(Id<Resource>, Id<Action>)],
        policy: &(impl Policy + ?Sized),
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Duration), Failure<S::Error>> {
        (permissions.len() <= SECRET_PERMISSIONS_MAX).ok_or(Error::Limit(Limit::Permissions))?;
        let (text, digest) = crypto::secret_text(random).map_err(|_| Error::Dit)?;
        let key = Kind::AgentSecret.hash_key(&digest);
        let secret = Secret {
            record: key.clone(),
            permissions: permissions.to_vec(),
        };
        let short = |end| evidence.short(&secret, end).ok_or(Error::Unsigned);
        let longest = short(now.estimate().saturating_add(SECRET_LIFETIME))?;
        let mut scopes = Vec::with_capacity(permissions.len());
        for (resource, action) in permissions {
            scopes.push(authz::check_agent(self, store, &longest, action, resource, policy, now).await?);
        }
        // Each scope ends with the longest secret at the latest.
        let end = scopes.iter().map(Granted::deadline).min();
        let (Some(scope), Some(end)) = (scopes.first(), end) else {
            return Err(Error::Draft.into());
        };
        let end = Duration::from_secs(end.as_secs());
        (now.latest()? < end).ok_or(Error::Expired)?;
        let audit = Audit::of(Principal::Agent(scope.agent().clone()), ISSUE, now);
        let request = Value::Bytes(key.as_bytes());
        let mut proposal = Proposal::start(OperationId::random(random), audit, &request, self.limits)?;
        proposal.attribute(scope.owner().clone());
        scopes.iter().try_for_each(|scope| scope.gate(&mut proposal))?;
        let version = driver.allocate()?.version(self.authority.clone());
        let data = cbor::encoded(&short(end)?.to_cbor());
        proposal.write(key.clone(), None, version.clone(), Some(end), data)?;
        let text = text.into_unprotected_string().into_bytes();
        proposal.prepare(Prepared::new(text, key, version))?;
        Ok((proposal, Plan::default(), end))
    }

    /// The evidence of a request with the short secret `secret` at `now`. Give it to [`authz::check_agent`]: it gives no
    /// authority alone.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One SHA-256 digest and one keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::Secret`] for a text that is no secret of [`Self::secret`], or one that ended. [`Error::Record`] for a
    /// record with no valid form, [`Error::Time`] if `now` has no bound, and [`Failure::Store`] if the read fails.
    pub async fn presented<S: Store>(
        &self,
        store: &mut S,
        secret: &str,
        now: Reading,
    ) -> Result<Evidence, Failure<S::Error>> {
        let latest = now.latest()?;
        (secret.len() == SECRET_CHARS).ok_or(Error::Secret)?;
        let digest = cleared(|| crypto::sha256(secret.as_bytes()));
        let record = read(store, &Kind::AgentSecret.hash_key(&digest)).await?;
        let record = record.ok_or(Error::Secret)?;
        let evidence = cbor::decode(&record.data, self.limits).ok();
        let evidence = evidence.and_then(|form| Evidence::from_cbor(&form).ok());
        let evidence = evidence.ok_or(Error::Record)?;
        evidence
            .expires()
            .is_some_and(|end| latest < end)
            .ok_or(Error::Secret)?;
        Ok(evidence)
    }
}
