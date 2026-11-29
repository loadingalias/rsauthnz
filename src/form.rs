//! The form encoding of URL queries and of request bodies (`application/x-www-form-urlencoded`): one writer and one
//! bounded reader, for the relying party ([`crate::oidc`]) and the bearer bridge ([`crate::bridge`]).

use alloc::string::String;
use alloc::vec::Vec;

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

    /// The encoded text.
    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

/// The values of the parameters `names` of the form encoding `params` of at most `bytes_max` bytes, in order. Each
/// other parameter is ignored. `None` if `params` is longer, does not decode, or has a parameter of `names` twice
/// (RFC 6749, section 3.1).
pub(crate) fn parameters<const N: usize>(
    params: &[u8],
    names: [&str; N],
    bytes_max: usize,
) -> Option<[Option<String>; N]> {
    (params.len() <= bytes_max).then_some(())?;
    let mut found = [const { None }; N];
    for pair in params.split(|&byte| byte == b'&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once(|&byte| byte == b'=').unwrap_or((pair, b""));
        let name = decode(name)?;
        if let Some(at) = names.iter().position(|known| *known == name) {
            found[at].is_none().then_some(())?;
            found[at] = Some(decode(value)?);
        }
    }
    Some(found)
}

/// The text of the form-encoded value `value`: `+` is a space, and `%XX` is the byte `XX`. The text is UTF-8.
fn decode(value: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.iter();
    while let Some(&byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let mut digit = || bytes.next().and_then(|digit| char::from(*digit).to_digit(16));
                let (high, low) = (digit()?, digit()?);
                u8::try_from(high * 16 + low).ok()?
            }
            byte => byte,
        });
    }
    String::from_utf8(out).ok()
}
