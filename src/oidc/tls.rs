//! Client certificates for RFC 8705. Only the host opens a TLS connection.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use core::fmt;

use rscodec::base64::Profile::Standard;
use rscodec::json;

use super::{Error, FetchError, ascii};
use crate::custody::Handle;
use crate::limits::{Limits, SignatureBudget};
use crate::x509::{CERTIFICATE_BYTES_MAX, Certificate, Purpose, Usage};
use crate::{crypto, jose};

/// Only these two endpoints take direct client requests.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Aliases {
    pub(super) token: Option<String>,
    pub(super) par: Option<String>,
}

impl Aliases {
    pub(super) fn read(value: json::Value<'_, '_, '_>) -> Result<Self, json::Error> {
        let mut aliases = Self::default();
        let mut members = value.members()?;
        while let Some((name, value)) = members.next()? {
            if name == "token_endpoint" {
                aliases.token = Some(super::text(value.str()?)?);
            } else if name == "pushed_authorization_request_endpoint" {
                aliases.par = Some(super::text(value.str()?)?);
            }
        }
        Ok(aliases)
    }
}

/// The client authentication method registered with the provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsMethod {
    /// The provider checks the certificate chain and the registered subject or alternative name.
    Pki,
    /// The provider checks the exact certificate in the registered [JWK set](TlsIdentity::key_set).
    SelfSigned,
}

impl TlsMethod {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Pki => "tls_client_auth",
            Self::SelfSigned => "self_signed_tls_client_auth",
        }
    }
}

/// The SHA-256 digest of the client leaf certificate that the host presented on this connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Presented([u8; 32]);

impl Presented {
    /// Take the leaf DER from the completed handshake. Never copy the requested identity as proof of presentation.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`FetchError::TlsIdentity`] for an empty leaf or more than [`CERTIFICATE_BYTES_MAX`] bytes.
    pub fn new(leaf: &[u8]) -> Result<Self, FetchError> {
        (1..=CERTIFICATE_BYTES_MAX)
            .contains(&leaf.len())
            .ok_or(FetchError::TlsIdentity)?;
        Ok(Self(crypto::sha256(leaf)))
    }

    pub(super) const fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(super) fn check(expected: Option<Self>, actual: Option<Self>) -> Result<(), FetchError> {
        (expected == actual).ok_or(FetchError::TlsIdentity)
    }
}

/// A client leaf certificate and its public custody handle. Each request shares the same allocation.
#[derive(Clone)]
pub struct TlsIdentity(Arc<Identity>);

struct Identity {
    key: Handle,
    leaf: Box<[u8]>,
    hash: Presented,
}

impl fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TlsIdentity").field(&self.0.key.id()).finish()
    }
}

impl TlsIdentity {
    /// Pair a [committed certificate](crate::x509::Draft) with the key that signs the TLS handshake.
    /// The host supplies any intermediate certificates. The provider verifies the chain for [`TlsMethod::Pki`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if the leaf is invalid, lacks the client purpose or names another key.
    pub fn new(key: &Handle, leaf: &[u8]) -> Result<Self, Error> {
        let cert = Certificate::parse(leaf).map_err(|_| Error::Config)?;
        let Usage::Identity { purposes, .. } = cert.usage() else {
            return Err(Error::Config);
        };
        (purposes.contains(&Purpose::Client)
            && cert.key().algorithm() == key.algorithm()
            && cert.key().to_bytes() == key.public_key())
        .ok_or(Error::Config)?;
        Ok(Self(Arc::new(Identity {
            key: key.clone(),
            leaf: leaf.into(),
            hash: Presented::new(leaf).map_err(Error::Fetch)?,
        })))
    }

    /// The public handle for [`Custody::sign`](crate::custody::Custody::sign).
    #[must_use]
    pub fn key(&self) -> &Handle {
        &self.0.key
    }

    /// The DER leaf certificate to present.
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        &self.0.leaf
    }

    pub(super) fn hash(&self) -> Presented {
        self.0.hash
    }

    pub(super) fn self_signed(&self, limits: Limits) -> Result<(), Error> {
        let cert = Certificate::parse(self.certificate()).map_err(|_| Error::Config)?;
        (cert.subject() == cert.issuer() && self.jwk().is_some()).ok_or(Error::Config)?;
        cert.verify(cert.key(), &mut SignatureBudget::new(&limits))
            .map_err(|_| Error::Config)
    }

    fn jwk(&self) -> Option<String> {
        jose::required(self.key().algorithm(), &self.key().public_key())
    }

    /// The public JWK set for registration with [`TlsMethod::SelfSigned`]. The `x5c` entry holds the exact leaf.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if the key has no supported JWK encoding.
    pub fn key_set(&self) -> Result<String, Error> {
        let mut key = self.jwk().ok_or(Error::Config)?;
        let leaf = self.certificate();
        let mut buf = vec![0; Standard.encoded_len(leaf.len()).expect("a bounded certificate")];
        let der = Standard
            .encode(leaf, &mut buf)
            .expect("the buffer has the encoded length");
        key.pop();
        Ok(format!(r#"{{"keys":[{key},"x5c":["{}"]}}]}}"#, ascii(der)))
    }
}
