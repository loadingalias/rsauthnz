//! The Entity Configuration of the site, which registers it at each provider of its federations.

use alloc::string::String;
use alloc::vec::Vec;
use core::iter;
use core::time::Duration;
use std::sync::PoisonError;

use rscodec::json;
use rscrypto::ChaCha20Rng;

use super::super::logout::{BACKCHANNEL_LOGOUT, LOGGED_OUT};
use super::super::{Error, Issuer, Origin, RelyingParty, Source, named_static, required};
use super::statement::host;
use crate::crypto::Algorithm;
use crate::custody::{Custody, Handle};
use crate::jose::{self, TOKEN_BYTES_MAX};

/// The lifetime of a signed Entity Configuration of the site: 24 hours.
pub const ENTITY_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The site in its federations ([`Builder::federation_entity`](crate::auth::Builder::federation_entity)).
#[derive(Clone, Debug)]
pub struct Entity {
    /// The keys for the statements of the site, in the custody of the client keys. The first one signs. Give the next one
    /// before a rotation. Use these keys for nothing else.
    pub keys: Vec<Handle>,
    /// The entity identifier of each direct superior of the site: an intermediate or a trust anchor.
    pub superiors: Vec<String>,
    /// More client keys to publish, such as the next one before a rotation. The keys that sign now are always there.
    pub client_keys: Vec<Handle>,
}

impl Issuer {
    /// The first algorithm of the ID tokens of an issuer in a federation, or `None` for another issuer.
    fn federated(&self) -> Option<Algorithm> {
        let Source::Discovery(found) = &self.source else {
            return None;
        };
        let found = found.read().unwrap_or_else(PoisonError::into_inner);
        matches!(found.origin, Origin::Federation(_)).then(|| found.configured[0])
    }
}

/// Writes the member `name` of `object`: the array of the strings `values`.
fn list<'a>(
    object: &mut json::Object<'_>,
    name: &str,
    values: impl IntoIterator<Item = &'a str>,
) -> Result<(), json::Error> {
    let mut values = values.into_iter();
    object
        .member(name)
        .array(|items| values.try_for_each(|value| items.item().str(value)))
}

impl RelyingParty {
    /// The Entity Configuration of the site at `origin` with the name `name`, signed for [`ENTITY_LIFETIME`] from `iat`.
    /// One statement registers the site at each provider of its federations, so these issuers have one client ID, the
    /// origin, and one first algorithm of the ID tokens.
    pub(crate) async fn entity_configuration(
        &self,
        entity: &Entity,
        origin: &str,
        name: &str,
        iat: Duration,
        custody: &dyn Custody,
        random: &mut ChaCha20Rng,
    ) -> Result<String, Error> {
        let federated = || self.issuers.iter().filter(|issuer| issuer.federated().is_some());
        let first = federated().next().ok_or(Error::Config)?;
        let (id, algorithm) = (&*first.client_id, first.federated().ok_or(Error::Config)?);
        let mut client_keys: Vec<&Handle> = Vec::new();
        for key in federated()
            .filter_map(|issuer| issuer.client.key())
            .chain(&entity.client_keys)
        {
            if !client_keys.contains(&key) {
                client_keys.push(key);
            }
        }
        let key = entity.keys.first().ok_or(Error::Config)?;
        (id.trim_suffix('/') == origin
            && federated().all(|issuer| *issuer.client_id == *id && issuer.federated() == Some(algorithm))
            && !entity.keys.iter().any(|key| client_keys.contains(&key))
            && !entity.superiors.is_empty()
            && entity.superiors.iter().all(|id| host(id).is_some()))
        .ok_or(Error::Config)?;
        let keys = jose::key_set(&entity.keys.iter().collect::<Vec<_>>()).map_err(Error::Keys)?;
        let client_keys = jose::key_set(&client_keys).map_err(Error::Keys)?;
        let claims = jose::object(TOKEN_BYTES_MAX, |claims| {
            claims.member("iss").str(id)?;
            claims.member("sub").str(id)?;
            claims.member("iat").u64(iat.as_secs())?;
            claims
                .member("exp")
                .u64(iat.saturating_add(ENTITY_LIFETIME).as_secs())?;
            list(claims, "authority_hints", entity.superiors.iter().map(String::as_str))
        });
        let client = jose::object(TOKEN_BYTES_MAX, |client| {
            client.member("client_name").str(name)?;
            list(client, "client_registration_types", ["automatic"])?;
            list(client, "redirect_uris", federated().map(|issuer| &*issuer.redirect))?;
            list(client, "response_types", ["code"])?;
            let refresh = federated()
                .any(|issuer| issuer.api.is_some())
                .then_some("refresh_token");
            list(client, "grant_types", iter::once("authorization_code").chain(refresh))?;
            client.member("token_endpoint_auth_method").str("private_key_jwt")?;
            client
                .member("id_token_signed_response_alg")
                .str(named_static(algorithm))?;
            list(client, "post_logout_redirect_uris", [&*format!("{origin}{LOGGED_OUT}")])?;
            client
                .member("backchannel_logout_uri")
                .str(&format!("{origin}{BACKCHANNEL_LOGOUT}"))
        });
        // The writer takes no JSON text, so each key set goes in as a last member.
        let [Ok(claims), Ok(client)] = [claims, client] else {
            return Err(Error::Config);
        };
        let (claims, client) = (claims.trim_suffix('}'), client.trim_suffix('}'));
        let claims = format!(
            r#"{claims},"jwks":{keys},"metadata":{{"openid_relying_party":{client},"jwks":{client_keys}}}}}}}"#
        );
        let (alg, kid) = (named_static(key.algorithm()), jose::thumbprint(&required(key)));
        let header = format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"entity-statement+jwt"}}"#);
        let token = jose::sign_with(custody, key, &header, claims.as_bytes(), random).await?;
        (token.len() <= TOKEN_BYTES_MAX).ok_or(Error::FederationLimit)?;
        Ok(token)
    }
}
