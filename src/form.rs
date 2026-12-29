//! The form encoding of URL queries and of request bodies (`application/x-www-form-urlencoded`): one writer and one
//! bounded reader, for the relying party ([`crate::oidc`]) and the bearer bridge ([`crate::bridge`]). Also the one
//! reader of HTTP Basic credentials.

use alloc::string::String;

use rscodec::DitUnknown;
use rscodec::base64::Profile::Standard;
use rscrypto::{SecretString, SecretVec, SecretVecConstructionError};

use crate::bridge::URI_BYTES_MAX;
use crate::crypto;

/// The most characters of HTTP Basic credentials: `Basic `, then the base64 text of the form encoding of a resource URI
/// of the bridge, a colon, and a secret.
const BASIC_CHARS_MAX: usize = 6 + 4 * (3 * URI_BYTES_MAX + 1 + crypto::SECRET_CHARS).div_ceil(3);

/// A form encoding under construction.
pub(crate) struct Form(String);

impl Form {
    /// A form that continues `start`, such as an address that ends with `?`, or an empty text.
    pub(crate) const fn new(start: String) -> Self {
        Self(start)
    }

    /// Adds `name=value`, after a `&` when the form has a pair.
    pub(crate) fn pair(&mut self, name: &str, value: &str) {
        if !self.0.is_empty() && !self.0.ends_with(['?', '&']) {
            self.0.push('&');
        }
        self.value(name);
        self.0.push('=');
        self.value(value);
    }

    /// Adds the form encoding of `value`: a space as `+`, and each byte other than a letter, a digit, `*`, `-`, `.`,
    /// and `_` as `%XX` (the `application/x-www-form-urlencoded` serializer of the WHATWG URL Standard).
    pub(crate) fn value(&mut self, value: &str) {
        for byte in value.bytes() {
            if byte == b' ' {
                self.0.push('+');
            } else if byte.is_ascii_alphanumeric() || b"*-._".contains(&byte) {
                self.0.push(char::from(byte));
            } else {
                let digit = |nibble: u8| char::from(b"0123456789ABCDEF"[usize::from(nibble)]);
                self.0.extend(['%', digit(byte >> 4), digit(byte & 0xf)]);
            }
        }
    }

    /// Adds `text` as it is, with no encoding.
    pub(crate) fn raw(&mut self, text: &str) {
        self.0.push_str(text);
    }

    /// Reserve before writing a secret. Growth can leave its bytes in a freed block.
    pub(crate) fn reserve(&mut self, additional: usize) {
        self.0.reserve(additional);
    }

    /// The encoded text.
    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

/// The values of the parameters `names` of the form encoding `params` of at most `bytes_max` bytes, in order. Each
/// other parameter is ignored. `None` if `params` is longer, does not decode, or has a parameter of `names` twice
/// (RFC 6749, section 3.1). A value can be a secret, such as a code or a code verifier, so each one is in memory that is
/// cleared when it drops.
pub(crate) fn parameters<const N: usize>(
    params: &[u8],
    names: [&str; N],
    bytes_max: usize,
) -> Option<[Option<SecretString>; N]> {
    (params.len() <= bytes_max).then_some(())?;
    let mut found = [const { None }; N];
    for pair in params.split(|&byte| byte == b'&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once(|&byte| byte == b'=').unwrap_or((pair, b""));
        let name = decode(name)?;
        if let Some(at) = names.iter().position(|known| *known == name.as_str()) {
            found[at].is_none().then_some(())?;
            found[at] = Some(decode(value)?);
        }
    }
    Some(found)
}

/// The text of the parameter `value` of [`parameters`], or `None` when the form has no such parameter.
pub(crate) fn text(value: &Option<SecretString>) -> Option<&str> {
    value.as_ref().map(SecretString::as_str)
}

/// The text `name:password` of the HTTP Basic credentials `authorization` (RFC 7617), or `None` for another field value
/// or one over [`BASIC_CHARS_MAX`]. The base64 text holds a secret, so its decoding has data-independent timing.
pub(crate) fn basic(authorization: &str) -> Result<Option<SecretVec>, DitUnknown> {
    let text = authorization
        .split_at_checked(6)
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic ") && authorization.len() <= BASIC_CHARS_MAX)
        .map(|(_, text)| text.as_bytes());
    let Some((text, len)) = text.and_then(|text| Some((text, Standard.decoded_len(text).ok()?))) else {
        return Ok(None);
    };
    let pair = SecretVec::try_fill_with(len, |out| {
        rscodec::with_dit(|dit| Standard.decode_secret(dit, text, out).map(drop))
            .map_err(Some)?
            .map_err(|_| None)
    });
    match pair {
        Ok(pair) => Ok(Some(pair)),
        Err(SecretVecConstructionError::Fill(Some(dit))) => Err(dit),
        Err(_) => Ok(None),
    }
}

/// The text of the form-encoded value `value`: `+` is a space, and `%XX` is the byte `XX`. The text is UTF-8. A first
/// pass checks each escape and counts the bytes, so the text has one allocation of its exact length, which clears
/// itself on each refusal.
pub(crate) fn decode(value: &[u8]) -> Option<SecretString> {
    let digit = |byte: u8| char::from(byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok());
    let mut len = 0_usize;
    let mut at = 0;
    while let Some(&byte) = value.get(at) {
        at += if byte == b'%' {
            digit(*value.get(at + 1)?)?;
            digit(*value.get(at + 2)?)?;
            3
        } else {
            1
        };
        len += 1;
    }
    let text = SecretVec::try_fill_with(len, |out| {
        let (mut from, mut to) = (0, 0);
        while let Some(&byte) = value.get(from) {
            out[to] = match byte {
                b'+' => b' ',
                b'%' => digit(value[from + 1]).ok_or(())? << 4 | digit(value[from + 2]).ok_or(())?,
                byte => byte,
            };
            from += if byte == b'%' { 3 } else { 1 };
            to += 1;
        }
        Ok::<_, ()>(())
    })
    .ok()?;
    core::str::from_utf8(text.as_bytes()).ok()?;
    String::from_utf8(text.into_unprotected_vec())
        .ok()
        .map(SecretString::from_string)
}
