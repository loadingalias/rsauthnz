//! OAuth user information. Only the configured endpoint can identify the owner of the access token.

use core::fmt;

use rscodec::json::{self, Profile::IJson, Slot};
use rscrypto::SecretVec;

use super::{
    Error, Exchange, FetchError, Fetched, Identity, IdentitySource, Issuer, Presented, RelyingParty, Sent, SignIn,
    Transaction, api,
};
use crate::clear::cleared;
use crate::time::Reading;

const RESPONSE: json::Limits = json::Limits {
    input_bytes_max: 16 * 1024,
    depth_max: 4,
    string_bytes_max: 4096,
    members_max: 128,
    elements_max: 64,
    number_digits_max: 20,
};

/// The most bytes of a decoded OAuth user response.
pub const USER_INFO_BYTES_MAX: usize = RESPONSE.input_bytes_max as usize;

/// An authenticated HTTPS GET for the current login. Never follow a redirect or log the header.
pub struct UserInfo<'a> {
    issuer: &'a Issuer,
    url: &'a str,
    authorization: SecretVec,
    transaction: Transaction,
}

impl fmt::Debug for UserInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserInfo(..)")
    }
}

fn body(fetched: Result<Fetched<'_>, FetchError>) -> Result<&[u8], Error> {
    let reply = fetched.map_err(Error::Fetch)?;
    Presented::check(None, reply.presented).map_err(Error::Fetch)?;
    (reply.status == 200).ok_or(Error::Provider)?;
    Ok(reply.body)
}

impl Exchange {
    /// Use the OAuth token response to request the authenticated user's ID.
    /// Send `Accept: application/json` on the token request and on this GET.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One bounded token response.
    ///
    /// # Errors
    ///
    /// [`Error::Requested`] before the token request, [`Error::Config`] for an OpenID provider,
    /// [`Error::Expired`] after expiry, or [`Error::Token`] for an invalid bearer response.
    pub fn user_info<'a>(
        self,
        rp: &'a RelyingParty,
        fetched: Result<Fetched<'_>, FetchError>,
        now: Reading,
    ) -> Result<UserInfo<'a>, Error> {
        (self.sent == Sent::Once).ok_or(Error::Requested)?;
        let issuer = rp.issuer(&self.issuer).ok_or(Error::Record)?;
        let url = issuer.user_endpoint.as_deref().ok_or(Error::Config)?;
        (now.latest().map_err(Error::Time)? < self.transaction.end).ok_or(Error::Expired)?;
        let authorization = cleared(|| {
            let reply = api::Reply::read(body(fetched)?, api::Source::UserInfo)?;
            (reply.id_token.is_none() && reply.expires != Some(0)).ok_or(Error::Token)?;
            let token = api::secret(reply.access.ok_or(Error::Token)?)?;
            Ok::<_, Error>(SecretVec::from_vec([b"Bearer ".as_slice(), token.as_bytes()].concat()))
        })?;
        Ok(UserInfo {
            issuer,
            url,
            authorization,
            transaction: self.transaction,
        })
    }
}

impl UserInfo<'_> {
    /// The configured HTTPS address.
    #[must_use]
    pub const fn url(&self) -> &str {
        self.url
    }

    /// The complete `Authorization` value. Use it only at [`Self::url`].
    #[must_use]
    pub fn authorization(&self) -> &[u8] {
        self.authorization.as_bytes()
    }

    /// Take the complete response of this GET. No token passes to the sign-in.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). At most [`USER_INFO_BYTES_MAX`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Fetch`] for an incomplete response, [`Error::Provider`] for a status other than 200,
    /// [`Error::Claims`] for a missing or invalid account ID, or [`Error::Expired`] at the deadline.
    pub fn finish(self, fetched: Result<Fetched<'_>, FetchError>, now: Reading) -> Result<SignIn, Error> {
        self.transaction.verify(self.issuer, UserReply(body(fetched)?), now)
    }
}

struct UserReply<'a>(&'a [u8]);

impl IdentitySource for UserReply<'_> {
    fn verify(self, _: &Issuer, _: &Transaction, _: Reading) -> Result<Identity, Error> {
        let mut scratch = [Slot::EMPTY; 4 * (128 + 1)];
        let subject = json::read(self.0, &RESPONSE, IJson, &mut scratch, |reader| {
            let mut id = None;
            let mut members = reader.value().members()?;
            while let Some((name, value)) = members.next()? {
                if name == "id" {
                    id = Some(value.number()?.to_u64()?);
                } else if name == "error" {
                    return Ok(None);
                }
            }
            Ok(id)
        })
        .map_err(|_| Error::Claims)?
        .filter(|id| *id != 0)
        .ok_or(Error::Claims)?;
        Ok(Identity {
            subject: subject.to_string().into(),
            open_id: None,
        })
    }
}
