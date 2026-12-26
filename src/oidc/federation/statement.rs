//! Entity statements, signing keys and subordinate constraints.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use rscodec::json::{self, Profile::IJson, Slot};

use super::super::{CLAIMS, CLOCK_SKEW_MAX, Error, Part, SLOTS, address, text};
use super::policy::{Policy, Provider};
use super::{INVALID, Step, check, strings};
use crate::crypto::{self, Algorithm};
use crate::form;
use crate::jose::{self, Jwk, Profile};

pub(super) struct Statement {
    pub keys: Vec<Profile>,
    pub signer: Signer,
    pub hints: Vec<String>,
    pub fetch: Option<Box<str>>,
    pub provider: Provider,
    pub policy: Policy,
    pub constraints: Constraints,
    pub mark: Mark,
    pub end: Duration,
}

#[derive(Clone, Copy)]
pub(super) struct Mark {
    pub issued: Duration,
    pub digest: [u8; 32],
}

pub(super) struct Signer {
    algorithm: Algorithm,
    kid: String,
    thumbprint: [u8; 32],
}

impl Signer {
    fn verify(token: &str, profiles: &[Profile]) -> Result<Self, Error> {
        for profile in profiles {
            let jws = match profile.verify_excluding(token, &["trust_chain", "peer_trust_chain"]) {
                Err(jose::Error::Algorithm) => continue,
                Err(_) => return Err(Error::Federation),
                Ok(jws) => jws,
            };
            (jws.typ() == Some("entity-statement+jwt")).ok_or(Error::Federation)?;
            let kid = jws.kid().filter(|id| !id.is_empty()).ok_or(Error::Federation)?;
            return Ok(Self {
                algorithm: profile.algorithm(),
                kid: kid.into(),
                thumbprint: profile.thumbprint(kid).ok_or(Error::Federation)?,
            });
        }
        Err(Error::Federation)
    }

    pub(super) fn endorsed(&self, keys: &[Profile]) -> bool {
        keys.iter().any(|profile| {
            profile.algorithm() == self.algorithm && profile.thumbprint(&self.kid) == Some(self.thumbprint)
        })
    }
}

fn jwks<'a>(value: json::Value<'_, 'a, '_>) -> Result<Vec<Jwk<'a>>, json::Error> {
    let mut set = Vec::new();
    let mut members = value.members()?;
    while let Some((name, value)) = members.next()? {
        if name == "keys" {
            let mut keys = value.elements()?;
            while let Some(key) = keys.next()? {
                check(set.len() < jose::KEYS_MAX)?;
                let key = Jwk::read(key)?;
                let kid = key.kid().filter(|id| !id.is_empty()).ok_or(INVALID)?;
                check(!set.iter().any(|other: &Jwk<'_>| other.kid() == Some(kid)))?;
                set.push(key);
            }
        }
    }
    check(!set.is_empty())?;
    Ok(set)
}

fn profiles(base: &[Profile], keys: &[Jwk<'_>]) -> Result<Vec<Profile>, Error> {
    let mut profiles = Vec::new();
    for profile in base {
        let keyed = profile.clone().with_jwks(keys).map_err(Error::Keys)?;
        if keyed.has_keys() {
            profiles.push(keyed);
        }
    }
    (!profiles.is_empty()).ok_or(Error::Federation)?;
    Ok(profiles)
}

pub(super) fn pins(base: &[Profile], bytes: &[u8]) -> Result<Vec<Profile>, Error> {
    let mut scratch = [Slot::EMPTY; SLOTS];
    let keys =
        json::read(bytes, &CLAIMS, IJson, &mut scratch, |reader| jwks(reader.value())).map_err(|_| Error::Config)?;
    profiles(base, &keys)
}

#[derive(Default)]
struct Claims<'a> {
    issued: Option<u64>,
    expires: Option<u64>,
    issuer: Option<String>,
    subject: Option<String>,
    keys: Vec<Jwk<'a>>,
    hints: Vec<String>,
    fetch: Option<Box<str>>,
    provider: Provider,
    policy: Policy,
    constraints: Constraints,
}

impl<'a> Claims<'a> {
    fn read(value: json::Value<'_, 'a, '_>, step: Step) -> Result<Self, json::Error> {
        let mut claims = Self::default();
        let mut members = value.members()?;
        while let Some((name, mut value)) = members.next()? {
            match text(name)?.as_str() {
                "iss" => claims.issuer = Some(text(value.str()?)?),
                "sub" => claims.subject = Some(text(value.str()?)?),
                "iat" => claims.issued = Some(value.number()?.to_u64()?),
                "exp" => claims.expires = Some(value.number()?.to_u64()?),
                "jwks" => claims.keys = jwks(value)?,
                "authority_hints" | "trust_anchor_hints" => {
                    check(step.configuration())?;
                    let hints = strings(value)?;
                    check(!hints.is_empty() && hints.iter().all(|id| host(id).is_some()))?;
                    if name == "authority_hints" {
                        claims.hints = hints;
                    }
                }
                "metadata" | "metadata_policy" => {
                    let policy = name == "metadata_policy";
                    check(!policy || !step.configuration())?;
                    let mut types = value.members()?;
                    while let Some((kind, mut fields)) = types.next()? {
                        check(fields.kind()? == json::Kind::Object)?;
                        if kind == "openid_provider" {
                            if policy {
                                claims.policy = Policy::read(fields)?;
                            } else {
                                claims.provider = Provider::read(fields)?;
                            }
                        } else if kind == "federation_entity" {
                            let mut metadata = fields.members()?;
                            while let Some((parameter, field)) = metadata.next()? {
                                // A provider that can also be a superior has one too. No chain reads it there.
                                if parameter == "federation_fetch_endpoint" {
                                    check(step.configuration())?;
                                    claims.fetch = Some(endpoint(&text(field.str()?)?)?);
                                }
                            }
                        }
                    }
                }
                "constraints" => {
                    check(!step.configuration())?;
                    claims.constraints = Constraints::read(value)?;
                }
                "source_endpoint" => {
                    check(!step.configuration())?;
                    address(&text(value.str()?)?, Part::Endpoint).map_err(|_| INVALID)?;
                }
                // This profile evaluates no trust mark, so a mark changes no result.
                "trust_marks" => check(step.configuration() && value.kind()? == json::Kind::Array)?,
                "trust_mark_issuers" | "trust_mark_owners" => {
                    check(step.configuration() && value.kind()? == json::Kind::Object)?;
                }
                // This profile has no explicit registration or critical extensions.
                "crit" | "metadata_policy_crit" | "aud" | "trust_anchor" => return Err(INVALID),
                _ => {}
            }
        }
        Ok(claims)
    }
}

impl Statement {
    pub(super) fn read(
        bytes: &[u8],
        step: Step,
        resolver: &super::Resolver,
        earliest: Duration,
        latest: Duration,
    ) -> Result<Self, Error> {
        (bytes.len() <= jose::TOKEN_BYTES_MAX).ok_or(Error::FederationLimit)?;
        let token = core::str::from_utf8(bytes).map_err(|_| Error::Federation)?;
        // A self-signature needs the embedded keys. No claim drives a fetch before signature verification.
        let encoded = token.split('.').nth(1).ok_or(Error::Federation)?;
        let payload = jose::base64url(encoded.as_bytes()).map_err(|_| Error::Federation)?;
        let mut scratch = [Slot::EMPTY; SLOTS];
        let claims = json::read(&payload, &CLAIMS, IJson, &mut scratch, |reader| {
            Claims::read(reader.value(), step)
        })
        .map_err(|_| Error::Federation)?;
        let issuer = &resolver.entities[step.issuer];
        let subject = &resolver.entities[step.subject];
        (claims.issuer.as_deref() == Some(&issuer.id) && claims.subject.as_deref() == Some(&subject.id))
            .ok_or(Error::Federation)?;
        let issued = Duration::from_secs(claims.issued.ok_or(Error::Federation)?);
        let expires = Duration::from_secs(claims.expires.ok_or(Error::Federation)?);
        let end = expires.min(issued.saturating_add(resolver.max_age));
        // An entity can sign at the request, with a clock ahead of this one.
        (issued <= earliest.saturating_add(CLOCK_SKEW_MAX) && latest < end).ok_or(Error::Federation)?;
        if step.configuration() {
            if step.issuer == 0 {
                (claims.provider.issuer() == Some(&issuer.id)).ok_or(Error::Federation)?;
            } else {
                claims.fetch.is_some().ok_or(Error::Federation)?;
            }
        }
        let keys = profiles(&resolver.base, &claims.keys)?;
        let signer = if step.configuration() {
            let signer = Signer::verify(token, &keys)?;
            if let Some(pins) = &issuer.pins {
                signer.endorsed(pins).ok_or(Error::Federation)?;
            }
            signer
        } else {
            let parent = resolver.search.statement(Step::entity(step.issuer))?;
            let child = resolver.search.statement(Step::entity(step.subject))?;
            child.signer.endorsed(&keys).ok_or(Error::Federation)?;
            Signer::verify(token, &parent.keys)?
        };
        let mark = Mark {
            issued,
            digest: crypto::sha256(&payload),
        };
        if let Some(previous) = resolver.installed.get(&step) {
            (issued >= previous.issued && (issued != previous.issued || mark.digest == previous.digest))
                .ok_or(Error::Federation)?;
        }
        Ok(Self {
            keys,
            signer,
            mark,
            end,
            hints: claims.hints,
            fetch: claims.fetch,
            provider: claims.provider,
            policy: claims.policy,
            constraints: claims.constraints,
        })
    }
}

fn endpoint(url: &str) -> Result<Box<str>, json::Error> {
    let checked = address(url, Part::Endpoint).map_err(|_| INVALID)?;
    check(!url.contains('\\'))?;
    if let Some((_, query)) = url.split_once('?') {
        let [subject] = form::parameters(query.as_bytes(), ["sub"], super::super::CONFIG_BYTES_MAX).ok_or(INVALID)?;
        check(subject.is_none())?;
    }
    Ok(checked)
}

/// A DNS host for name constraints. A port and a path do not participate in a match.
pub(super) fn host(id: &str) -> Option<&str> {
    address(id, Part::Issuer).ok()?;
    let authority = id.strip_prefix("https://")?.split('/').next()?;
    let name = if let Some((name, port)) = authority.split_once(':') {
        port.parse::<u16>().ok()?;
        name
    } else {
        authority
    };
    (dns(name) && !id.contains('\\')).then_some(name)
}

fn dns(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[derive(Default)]
pub(super) struct Constraints {
    path: Option<u64>,
    permitted: Option<Vec<String>>,
    excluded: Vec<String>,
}

impl Constraints {
    fn read(value: json::Value<'_, '_, '_>) -> Result<Self, json::Error> {
        let mut constraints = Self::default();
        let mut members = value.members()?;
        while let Some((name, value)) = members.next()? {
            if name == "max_path_length" {
                constraints.path = Some(value.number()?.to_u64()?);
            } else if name == "allowed_entity_types" {
                let types = strings(value)?;
                check(
                    !types.iter().any(|kind| kind == "federation_entity")
                        && types.iter().any(|kind| kind == "openid_provider"),
                )?;
            } else if name == "naming_constraints" {
                let mut names = value.members()?;
                while let Some((key, value)) = names.next()? {
                    if key == "permitted" || key == "excluded" {
                        let list = strings(value)?;
                        check(
                            list.iter()
                                .all(|name| dns(name.trim_start_matches('.')) && !name.starts_with("..")),
                        )?;
                        if key == "permitted" {
                            constraints.permitted = Some(list);
                        } else {
                            constraints.excluded = list;
                        }
                    }
                }
            }
        }
        Ok(constraints)
    }

    pub(super) fn allows(&self, subjects: &[usize], entities: &[super::Peer]) -> bool {
        if self
            .path
            .is_some_and(|limit| subjects.len().saturating_sub(1) as u64 > limit)
        {
            return false;
        }
        subjects.iter().all(|&index| {
            let Some(host) = host(&entities[index].id) else {
                return false;
            };
            let matches = |name: &String| {
                if name.starts_with('.') {
                    host.len() > name.len()
                        && host
                            .get(host.len() - name.len()..)
                            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(name))
                } else {
                    host.eq_ignore_ascii_case(name)
                }
            };
            self.permitted.as_ref().is_none_or(|list| list.iter().any(matches)) && !self.excluded.iter().any(matches)
        })
    }
}
