//! The record forms of the release before this one, `0.1.0`. This release reads them, and it writes them until the upgrade
//! of the store ([`Driver::upgrade`](super::driver::Driver::upgrade)). The next release that changes a form replaces
//! this file.

use alloc::boxed::Box;

use super::Kind;
use super::driver::record::Forms;
use crate::cbor::{self, Value};
use crate::cose::Claims;
use crate::credential::Unsigned;
use crate::limits::Limits;
use crate::local::{BINDING_FORM, enroll::ACCOUNT_FORM};

/// The first item of the mark record.
pub(super) const MARK: &str = "rsauthnz.store.mark.8";
/// The first item of the binding of the CLI of an account.
const CLI: &str = "rsauthnz.local.cli.4";
/// The first item of the binding of an administrator.
const ADMINISTRATOR: &str = "rsauthnz.local.administrator.5";

/// The kinds of the records with a changed form, which an upgrade reads whole.
pub(super) const KINDS: [Kind; 2] = [Kind::Credential, Kind::Administrator];

/// The release of the record form `data`, or `None` for a form that did not change. It reads only the first item.
pub(super) fn forms(data: &[u8]) -> Option<Forms> {
    let names = |form: &str| {
        let head = 1 + cbor::head_len(form.len() as u64);
        data.get(head..).is_some_and(|rest| rest.starts_with(form.as_bytes()))
    };
    if names(CLI) || names(ADMINISTRATOR) {
        Some(Forms::Earlier)
    } else if names(ACCOUNT_FORM) || names(BINDING_FORM) {
        Some(Forms::Current)
    } else {
        None
    }
}

/// The current form of the record form `data` of the earlier release, or `None` for each other form.
pub(crate) fn current(data: &[u8], limits: Limits) -> Option<Box<[u8]>> {
    (forms(data) == Some(Forms::Earlier)).then_some(())?;
    let Value::Array(items) = cbor::decode(data, limits).ok()? else {
        return None;
    };
    let ([
        Value::Text(form @ CLI),
        owner,
        origin,
        _,
        kid,
        expires,
        holder,
        first,
        _,
        Value::Bytes(payload),
    ]
    | [
        Value::Text(form @ ADMINISTRATOR),
        first,
        owner,
        origin,
        _,
        kid,
        expires,
        holder,
        _,
        Value::Bytes(payload),
    ]) = items.as_slice()
    else {
        return None;
    };
    let form = if *form == CLI { ACCOUNT_FORM } else { BINDING_FORM };
    let issued = Claims::decode(payload, limits).ok()?.iat?.as_secs();
    let [first, owner, origin, kid, expires, holder] = [first, owner, origin, kid, expires, holder].map(Clone::clone);
    let issued = Value::Unsigned(issued);
    Some(cbor::form([
        Value::Text(form),
        first,
        owner,
        origin,
        kid,
        issued,
        expires,
        holder,
    ]))
}

/// The earlier form of a binding whose current form is `form` and `fields`. That form also holds the custody ID `issuer`
/// of the issuer key, and the bytes `unsigned` of the CLI credential.
pub(crate) fn binding(
    form: &str,
    [first, owner, origin, kid, _, expires, holder]: [Value<'_>; 7],
    issuer: &[u8],
    unsigned: &Unsigned,
) -> Box<[u8]> {
    let (issuer, protected) = (Value::Bytes(issuer), Value::Bytes(unsigned.protected()));
    let payload = Value::Bytes(unsigned.payload());
    if form == ACCOUNT_FORM {
        let form = Value::Text(CLI);
        cbor::form([
            form, owner, origin, issuer, kid, expires, holder, first, protected, payload,
        ])
    } else {
        let form = Value::Text(ADMINISTRATOR);
        cbor::form([
            form, first, owner, origin, issuer, kid, expires, holder, protected, payload,
        ])
    }
}
