//! The decision of an owner with its evidence, which the [activity](crate::account::Activity) of the owner keeps.

use alloc::boxed::Box;
use alloc::vec;
use core::time::Duration;

use super::{Error, Instance, InstanceId, NONCE_BYTES, Request, challenge, digest, digests};
use crate::cbor::Value;
use crate::limits::Limits;
use crate::passkey::Signature;

/// The decision of an owner about one operation of an agent: the instance as it was, and the answer with its evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The identity of the instance. The audit record of the decision and its event `approval-ended-1` name it too.
    pub id: InstanceId,
    /// The nonce of the instance.
    pub nonce: [u8; NONCE_BYTES],
    /// The end of the instance, as the time since the Unix epoch in whole seconds.
    pub expires: Duration,
    /// The complete request.
    pub request: Request,
    /// The answer of the owner.
    pub answer: Answer,
}

/// The answer of an owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The owner approved the operation with a passkey.
    Approved {
        /// The [digests](digest) of each instance that the owner approved with this signature, in ascending byte order.
        set: Box<[[u8; 32]]>,
        /// The signature of the passkey over the [challenge] of `set`.
        signature: Signature,
    },
    /// The owner denied the operation, with this reason or with none. No passkey signs a denial.
    Denied(Option<Box<str>>),
}

impl Decision {
    /// The decision `answer` about `instance`.
    pub(super) fn new(instance: &Instance, answer: Answer) -> Self {
        Self {
            id: instance.id,
            nonce: instance.nonce,
            expires: instance.expires,
            request: instance.request.clone(),
            answer,
        }
    }

    /// Checks the evidence of an approval again: the passkey signed a set with exactly this instance, for the site at
    /// `origin`. A denial has no such evidence.
    pub(crate) fn check(&self, origin: &str, limits: Limits) -> Result<(), Error> {
        let Answer::Approved { set, signature } = &self.answer else {
            return Ok(());
        };
        let digest = digest(&self.id, &self.nonce, self.expires, &self.request.form()?)?;
        set.contains(&digest).ok_or(Error::Set)?;
        Ok(signature.check(origin, &challenge(set)?, limits)?)
    }

    /// The form `[id, nonce, expires, request, descriptor, answer]`, with the form `request` of the request and the
    /// descriptor of its type. The answer is `[[digest, …], signature]` for an approval, and the reason or null for a denial.
    pub(crate) fn to_cbor<'a>(&'a self, request: &'a [u8]) -> Value<'a> {
        Value::Array(vec![
            Value::Bytes(self.id.as_bytes()),
            Value::Bytes(&self.nonce),
            Value::Unsigned(self.expires.as_secs()),
            Value::Bytes(request),
            Value::Bytes(self.request.operation.operation_type().descriptor()),
            match &self.answer {
                Answer::Approved { set, signature } => {
                    let set = set.iter().map(|digest| Value::Bytes(digest)).collect();
                    Value::Array(vec![Value::Array(set), signature.to_cbor()])
                }
                Answer::Denied(reason) => reason.as_deref().map_or(Value::Null, Value::Text),
            },
        ])
    }

    /// The decision of the form `value` ([`Self::to_cbor`]), or `None` for another form.
    pub(crate) fn from_cbor(value: &Value<'_>) -> Option<Self> {
        let Value::Array(items) = value else { return None };
        let [
            Value::Bytes(id),
            Value::Bytes(nonce),
            Value::Unsigned(expires),
            Value::Bytes(request),
            Value::Bytes(descriptor),
            answer,
        ] = items.as_slice()
        else {
            return None;
        };
        let answer = match answer {
            Value::Null => Answer::Denied(None),
            Value::Text(reason) => Answer::Denied(Some((*reason).into())),
            Value::Array(approval) => {
                let [Value::Array(set), signature] = approval.as_slice() else {
                    return None;
                };
                let (set, signature) = (digests(set)?, Signature::from_cbor(signature)?);
                Answer::Approved { set, signature }
            }
            _ => return None,
        };
        Some(Self {
            id: InstanceId((*id).try_into().ok()?),
            nonce: (*nonce).try_into().ok()?,
            expires: Duration::from_secs(*expires),
            request: Request::parse(request, descriptor).ok()?,
            answer,
        })
    }
}
