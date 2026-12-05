//! Native agent proofs on a caller-driven rsnetwork TLS stream. Wrap each end in [`Tls`] when
//! calling [`rsauthnz::session_binding::to_be_signed`] or [`rsauthnz::session_binding::Challenge::verify`].

use rsauthnz::session_binding::{Connection, Error, KeyExchange, LABEL, Material, Negotiated, PeerAuthentication};
use rsnetwork::tls::{Authentication, ExportError, Group, Stream};

/// The established TLS stream on which the agent sends its proof.
#[derive(Debug)]
pub struct Tls<'a>(pub &'a Stream);

impl Connection for Tls<'_> {
    fn export(&self, context: &[u8; 32]) -> Result<(Negotiated, Material), Error> {
        let material =
            Material::try_fill_with(|out| self.0.export(LABEL, context, out)).map_err(|error| match error {
                ExportError::Closed => Error::Closed,
                _ => Error::Unavailable,
            })?;
        let tls = self.0.negotiated().ok_or(Error::Unavailable)?;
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
}
