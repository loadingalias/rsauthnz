//! The `http` mapping of the HTTP message signatures of an agent ([`rsauthnz::httpsig`]).

use core::time::Duration;

use http::Request;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use rsauthnz::cose::TrustedKey;
use rsauthnz::credential;
use rsauthnz::custody::{Custody, Handle};
use rsauthnz::httpsig::{self, Body, Checked, Draft, Error, NONCE_BYTES, Profile, Signed};
use rsauthnz::limits::{Limits, SignatureBudget};
use rsauthnz::time::Reading;
use rscrypto::ChaCha20Rng;

/// The body of the request of an agent: each type that gives its bytes, or a [`BodyDigest`].
pub trait SignedBody {
    /// The body, whose digest the signature covers.
    fn covered(&self) -> Body<'_>;
}

impl<B: AsRef<[u8]>> SignedBody for B {
    fn covered(&self) -> Body<'_> {
        Body::Bytes(self.as_ref())
    }
}

/// The SHA-256 digest of a body that is not in memory, such as an upload ([`Body::Digest`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyDigest(pub [u8; 32]);

impl BodyDigest {
    /// The digest that the `Content-Digest` field of `headers` states. Check the request with it as the body, and read
    /// the bytes only after the check. Then compare it with the digest of the bytes before they take effect: the
    /// signature covers only the digest.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Field`] for a missing field or one with no valid form, and [`Error::Digest`] for one with no digest of
    /// SHA-256.
    pub fn stated(headers: &HeaderMap) -> Result<Self, Error> {
        let value = headers
            .get("content-digest")
            .ok_or(Error::Field(httpsig::Field::ContentDigest))?;
        httpsig::content_digest(value.as_bytes(), &Limits::default()).map(Self)
    }
}

impl SignedBody for BodyDigest {
    fn covered(&self) -> Body<'_> {
        Body::Digest(self.0)
    }
}

/// Signs `request` of an agent with the key of `handle` in `custody`, the `cnf` key of `credential`, and adds the four
/// fields of the signature. `random` gives its nonce, so sign each request just before you send it, and never send a
/// signed request again.
///
/// Cost class: [`External`](rsauthnz::limits::Class::External). One custody signature and one signature check.
///
/// # Errors
///
/// Each error of [`Draft::new`]. [`Error::Credential`] if custody refuses to sign, or if `handle` is not the key of a
/// credential of this library ([`Handle::trusted`]). [`Error::Signature`] for a signature that does not verify, which
/// shows a fault of custody.
pub async fn sign_request<B: SignedBody>(
    custody: &dyn Custody,
    handle: &Handle,
    credential: &[u8],
    request: &mut Request<B>,
    lifetime: Duration,
    now: Reading,
    random: &mut ChaCha20Rng,
) -> Result<(), Error> {
    let key = handle.trusted().ok_or(credential::Error::Profile)?;
    let mut nonce = [0; NONCE_BYTES];
    random.fill_bytes(&mut nonce);
    let draft = signature_draft(&key, credential, request, &nonce, lifetime, now)?;
    let signature = custody.sign(handle, handle.algorithm(), draft.to_be_signed(), random);
    let signature = signature.await.map_err(credential::Error::from)?;
    let signed = draft.finish(&signature, &mut SignatureBudget::new(&Limits::default()))?;
    add_signature(request.headers_mut(), &signed);
    Ok(())
}

/// The draft of the signature of the request `request` of an agent by its key `key`, the `cnf` key of `credential`,
/// as [`Draft::new`] gives it, for a key in no [`Custody`]. The holder signs `draft.to_be_signed()`, and
/// [`Draft::finish`] gives the fields that [`add_signature`] adds.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
///
/// # Errors
///
/// Each error of [`Draft::new`].
pub fn signature_draft<B: SignedBody>(
    key: &TrustedKey,
    credential: &[u8],
    request: &Request<B>,
    nonce: &[u8; NONCE_BYTES],
    lifetime: Duration,
    now: Reading,
) -> Result<Draft, Error> {
    let fields = fields(request.headers());
    Draft::new(key, credential, &parts(request, &fields), nonce, lifetime, now)
}

/// Adds the four fields of `signed` to `headers`, each in place of each field of its name. Each one is sensitive
/// ([`HeaderValue::set_sensitive`]): each value changes from request to request, except the credential, which is
/// longer than the default table of HPACK. Thus an HTTP/2 or HTTP/3 encoder that keeps the mark never indexes them.
pub fn add_signature(headers: &mut HeaderMap, signed: &Signed) {
    for (name, value) in signed.fields() {
        let mut value = HeaderValue::try_from(value).expect("each field of a signature is visible ASCII");
        value.set_sensitive(true);
        headers.insert(HeaderName::from_static(name), value);
    }
}

/// Verifies the signature of the request `request` at the physical time `now` with `profile`
/// ([`Profile::verify`]), and gives the [`Checked`] signature. Its replay insert gives the evidence of the agent
/// ([`Checked::accept`], [`Checked::check_agent`]). It reads no authority, so a proxy can change `Host` or `:authority`.
/// Read the body with the body limit of the framework first.
///
/// Cost class: [`Verify`](rsauthnz::limits::Class::Verify).
///
/// # Errors
///
/// Each error of [`Profile::verify`].
pub fn verify_signature<B: SignedBody>(
    profile: &Profile,
    request: &Request<B>,
    now: Reading,
) -> Result<Checked, Error> {
    let fields = fields(request.headers());
    profile.verify(&parts(request, &fields), now)
}

/// Each field of `headers`: its name and its value. Two values of one name keep their order.
fn fields(headers: &HeaderMap) -> Vec<(&str, &[u8])> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect()
}

/// The parts of `request` that a signature covers, with its `fields`.
fn parts<'a, B: SignedBody>(request: &'a Request<B>, fields: &'a [(&'a str, &'a [u8])]) -> httpsig::Request<'a> {
    let uri = request.uri();
    httpsig::Request {
        method: request.method().as_str(),
        path: uri.path(),
        query: uri.query(),
        fields,
        body: request.body().covered(),
    }
}
