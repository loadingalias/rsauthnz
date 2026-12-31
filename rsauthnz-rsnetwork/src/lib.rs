//! Native agent proofs on rsnetwork connections: a caller-driven TLS stream ([`Tls`]) or a QUIC connection
//! ([`Quic`]). Wrap each end when calling [`rsauthnz::session_binding::to_be_signed`] or
//! [`rsauthnz::session_binding::Challenge::verify`].
//!
//! The optional `tokio` and `rsasync` features add a server for HTTP/3, HTTP/2, and HTTP/1.1 in `host`, and HTTPS fetches of
//! bearer bridge client metadata in `documents`.

#![cfg_attr(
    any(feature = "tokio", feature = "rsasync"),
    feature(allocator_ext),
    expect(unstable_features, reason = "rsnetwork needs the pinned nightly too")
)]

#[cfg(any(
    feature = "tokio",
    all(
        feature = "rsasync",
        any(target_os = "linux", target_os = "macos"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
pub mod documents;
#[cfg(any(
    feature = "tokio",
    all(
        feature = "rsasync",
        any(target_os = "linux", target_os = "macos"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
pub mod host;

use rsauthnz::session_binding::{Connection, Error, KeyExchange, LABEL, Material, Negotiated, PeerAuthentication};
use rsnetwork::quic;
use rsnetwork::tls::{self, Authentication, ExportError, Group, Stream};

/// The established TLS stream on which the agent sends its proof.
#[derive(Debug)]
pub struct Tls<'a>(pub &'a Stream);

impl Connection for Tls<'_> {
    fn export(&self, context: &[u8; 32]) -> Result<(Negotiated, Material), Error> {
        bound(
            |out: &mut [u8; 32]| self.0.export(LABEL, context, out),
            self.0.negotiated(),
        )
    }
}

/// The QUIC connection on which the agent sends its proof. A QUIC connection has no half-close, so it derives
/// nothing after its close.
#[derive(Debug)]
pub struct Quic<'a>(pub &'a quic::Connection);

impl Connection for Quic<'_> {
    fn export(&self, context: &[u8; 32]) -> Result<(Negotiated, Material), Error> {
        bound(
            |out: &mut [u8; 32]| self.0.export(LABEL, context, out),
            self.0.negotiated(),
        )
    }
}

/// The material of `export` and the facts of `negotiated`, both from the same completed handshake.
fn bound(
    export: impl FnOnce(&mut [u8; 32]) -> Result<(), ExportError>,
    negotiated: Option<tls::Negotiated<'_>>,
) -> Result<(Negotiated, Material), Error> {
    let material = Material::try_fill_with(export).map_err(|error| match error {
        ExportError::Closed => Error::Closed,
        _ => Error::Unavailable,
    })?;
    let tls = negotiated.ok_or(Error::Unavailable)?;
    let exchange = match tls.group {
        Group::X25519_MLKEM768 => KeyExchange::X25519MlKem768,
        Group::X25519 => KeyExchange::X25519,
        _ => return Err(Error::Profile),
    };
    let peer = tls.peer.map(|p| match p.authentication {
        Authentication::EcdsaP256 => PeerAuthentication::EcdsaP256,
        Authentication::EcdsaP384 => PeerAuthentication::EcdsaP384,
        Authentication::Ed25519 => PeerAuthentication::Ed25519,
        Authentication::Rsa => PeerAuthentication::Rsa,
        Authentication::MlDsa44 => PeerAuthentication::MlDsa44,
        Authentication::MlDsa65 => PeerAuthentication::MlDsa65,
        Authentication::MlDsa87 => PeerAuthentication::MlDsa87,
    });
    Ok((Negotiated { exchange, peer }, material))
}
