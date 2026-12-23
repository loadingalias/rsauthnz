//! The security events that the audit record of a commit holds for the receivers of a site ([`rsauthnz::event`]).

use rsauthnz::cbor::{self, Value};
use rsauthnz::limits::Limits;
use rsauthnz::store;
use rsauthnz::transition::Proposal;

/// Contract: a change of access gives its receivers one event of its type, which names whom it is about. `kind` is the
/// number of the type in the audit record, and `members` has the name and the text of each member.
pub(super) fn states(proposal: &Proposal, kind: u64, members: &[&str]) {
    let audit = store::audit_record(proposal);
    let Ok(Value::Array(fields)) = cbor::decode(&audit, Limits::default()) else {
        panic!("the audit record has no valid form");
    };
    let members = members.iter().map(|text| Value::Text(text));
    let event = [Value::Unsigned(kind)].into_iter().chain(members).collect();
    assert_eq!(fields.last(), Some(&Value::Array(vec![Value::Array(event)])));
}
