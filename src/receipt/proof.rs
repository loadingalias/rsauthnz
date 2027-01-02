//! The proof of a person: one change of the [activity](crate::account::Activity) of an account, which the site signs when
//! its person asks ([`Auth::activity_proof`](crate::auth::Auth::activity_proof)).

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::iter;
use core::time::Duration;

use rscodec::base64::Profile::Standard;

use super::{Error, SIGN1, Verifier, header};
use crate::account::{Account, Activity};
use crate::cbor::{self, Value};
use crate::cose::{self, Sign1, TrustedKey};
use crate::id::{Human, Id};

/// The type of a proof in its protected header (`typ`, 16). Its number changes with the form.
const TYPE: &str = "application/vnd.rsauthnz.activity.1";

/// The private claim of the name of the account, in its CBOR form: -65544.
const NAME: u64 = 65_543;

/// The lines around the base64 text of a proof.
const BEGIN: &str = "-----BEGIN RSAUTHNZ PROOF-----";
const END: &str = "-----END RSAUTHNZ PROOF-----";

/// One change of the access of an account, which its site signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// The account.
    pub account: Id<Human>,
    /// The name of the account at the time of the signature. Another account can take the name later.
    pub name: String,
    /// The time of the signature from the clock of the site, as the time since the Unix epoch in whole seconds.
    pub time: Duration,
    /// The change, such as a decision with its operation.
    pub activity: Activity,
}

impl Proof {
    /// The protected header of a proof of `account` that the site at `origin` signs at `time` with the key `key`.
    pub(crate) fn header(origin: &str, account: &Account, time: Duration, key: &TrustedKey) -> Box<[u8]> {
        let id = account.account().to_string();
        let claims = vec![
            (Value::Unsigned(1), Value::Text(origin)),
            (Value::Unsigned(2), Value::Text(&id)),
            (Value::Unsigned(6), Value::Unsigned(time.as_secs())),
            (Value::Negative(NAME), Value::Text(account.name().as_str())),
        ];
        cbor::encoded(&Value::Map(header(key, claims, TYPE)))
    }

    /// The text of the proof with the protected header `header`, the record `record`, and the signature `signature`.
    pub(crate) fn text(header: &[u8], record: &[u8], signature: &[u8]) -> String {
        let sign1 = vec![
            Value::Bytes(header),
            Value::Map(Vec::new()),
            Value::Bytes(record),
            Value::Bytes(signature),
        ];
        let bytes = cbor::encoded(&Value::Tag(SIGN1, Box::new(Value::Array(sign1))));
        let len = Standard.encoded_len(bytes.len()).expect("a record is short");
        let mut text = vec![0; len];
        let text = Standard.encode(&bytes, &mut text).expect("the text has this length");
        let lines = text
            .chunks(64)
            .map(|line| core::str::from_utf8(line).expect("base64 is ASCII"));
        let lines: Vec<&str> = iter::once(BEGIN).chain(lines).chain([END, ""]).collect();
        lines.join("\n")
    }
}

/// The bytes of the last proof in `file`, or `None` for a file with none. A text of an agent is before it, and that text can
/// look like a proof.
fn last(file: &str) -> Option<Vec<u8>> {
    let (text, _) = file.rsplit_once(BEGIN)?.1.split_once(END)?;
    let text: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    let mut bytes = vec![0; Standard.decoded_len(&text).ok()?];
    Standard.decode(&text, &mut bytes).ok()?;
    Some(bytes)
}

/// The origin, the `kid`, the account, its name, and the time of a protected header.
type Header<'a> = (&'a str, &'a [u8], Id<Human>, &'a str, Duration);

/// The items of the protected header `header`, or `None` for another header.
fn read<'a>(header: &[(Value<'a>, Value<'a>)]) -> Option<Header<'a>> {
    let [
        (Value::Unsigned(1), _),
        (Value::Unsigned(4), Value::Bytes(kid)),
        (Value::Unsigned(15), Value::Map(claims)),
        (Value::Unsigned(16), Value::Text(TYPE)),
    ] = header
    else {
        return None;
    };
    let [
        (Value::Unsigned(1), Value::Text(origin)),
        (Value::Unsigned(2), Value::Text(account)),
        (Value::Unsigned(6), Value::Unsigned(time)),
        (Value::Negative(NAME), Value::Text(name)),
    ] = claims.as_slice()
    else {
        return None;
    };
    Some((origin, kid, account.parse().ok()?, name, Duration::from_secs(*time)))
}

impl Verifier {
    /// The proof that a person saved ([`Auth::activity_proof`](crate::auth::Auth::activity_proof)): the last one in the
    /// text `file`. The rest of the text proves nothing, so show the person only what this call gives.
    ///
    /// The site signed the change. For an approval, the check also calculates again from the [`Decision`] what the passkey
    /// of the person signed. So no site can put another operation under that signature. The proof does not show that the
    /// operation ran, or who held the device.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The signature check of the site, and one of the passkey for
    /// an approval.
    ///
    /// # Errors
    ///
    /// [`Error::Cose`] with [`cose::Error::Malformed`] for a text with no proof, with [`cose::Error::Issuer`] for a proof
    /// of another site, with [`cose::Error::KeyId`] for a key that this verifier does not hold, and with
    /// [`cose::Error::Signature`] for a changed proof. [`Error::Proof`] for an approval of another operation than the
    /// passkey signed.
    ///
    /// [`Decision`]: crate::approval::Decision
    pub fn proof(&self, file: &str) -> Result<Proof, Error> {
        let malformed = || Error::Cose(cose::Error::Malformed);
        let bytes = last(file).ok_or_else(malformed)?;
        let sign1 = Sign1::decode(&bytes, self.limits)?;
        let header = read(sign1.protected().entries());
        let (origin, kid, account, name, time) = header.ok_or_else(malformed)?;
        self.signed(&sign1, origin, kid)?;
        let activity = Activity::parse(sign1.payload(), self.limits).ok_or_else(malformed)?;
        if let Some(decision) = &activity.decision {
            let request = &decision.request;
            (request.owner == account && activity.agent.as_ref() == Some(&request.agent)).ok_or(Error::Proof)?;
            decision.check(&self.origin, self.limits).map_err(|_| Error::Proof)?;
        }
        let name = name.into();
        Ok(Proof {
            account,
            name,
            time,
            activity,
        })
    }
}
