//! The approval routes of the route set ([`rsauthnz::approval`]): the request of an agent for the approval of one
//! operation and its status, and the review and the passkey approval of the owner of the agent.

use http::{Request, Response};
use rsauthnz::approval::{
    self, FIELDS_MAX, FieldKind, FieldValue, HTTPS_BYTES_MAX, InstanceId, Operation, Status, Type,
};
use rsauthnz::id::{Action, OperationType, Resource};
use rsauthnz::passkey::Assertion;
use rsauthnz::store::{Journal, Store};
use rscodec::json::{self, Kind, Profile::Rfc8259, Slot};

use super::agents::id;
use super::{BODY_BYTES_MAX, MEMBERS_MAX, Routes, done, fields, problem, refuse, reply};
use crate::{Problem, machine_json};

/// The path of the approval page of an operation, which the application serves: the owner opens it with the identity
/// of the instance in the query, `?instance=…`.
pub const APPROVAL_PAGE: &str = "/approve";

/// The limits of the JSON body of an approval request: one object of members within [`BODY_BYTES_MAX`], whose member
/// `values` is an object of at most [`FIELDS_MAX`] values, each a number of at most 20 digits or a string of at most
/// [`HTTPS_BYTES_MAX`] bytes.
#[expect(
    clippy::cast_possible_truncation,
    reason = "FIELDS_MAX (16) and HTTPS_BYTES_MAX (2,048) fit in a u32"
)]
const REQUEST: json::Limits = json::Limits {
    input_bytes_max: 16 * 1024,
    depth_max: 2,
    string_bytes_max: HTTPS_BYTES_MAX as u32,
    members_max: FIELDS_MAX as u32,
    elements_max: 0,
    number_digits_max: 20,
};

impl<S: Store + Journal + Clone> Routes<S> {
    /// The request of an agent for the approval of one typed operation,
    /// `{"resource","action","type","version","values"}`, with each value of `values` under the name of its field: the
    /// check of each value against its kind ([`Operation::new`]), the checks of [`Routes::agent`] for the action on the
    /// resource of the body, then the instance after its commit, with the address of the approval page.
    pub(super) async fn approval_request<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let body = ApprovalBody::read(machine_json(request, BODY_BYTES_MAX)?)?;
        let (resource, action) = (id::<Resource>(&body.resource)?, id::<Action>(&body.action)?);
        let declared = self
            .auth
            .operation_type(&id::<OperationType>(&body.kind)?, body.version)?;
        let operation = body.operation(declared)?;
        let scope = self.agent(request, &action, &resource).await?;
        let instance = self.auth.approval_request(&scope, &operation).await;
        let instance = instance.map_err(problem)?;
        let id = instance.id.text();
        let page = format!("{}{APPROVAL_PAGE}?instance={id}", self.auth.relying_party().origin());
        reply(|place| {
            place.object(|out| {
                out.member("instance").str(&id)?;
                out.member("expires").u64(instance.request.expires.as_secs())?;
                out.member("page").str(&page)
            })
        })
    }

    /// The status of an instance, for its agent: `{"status":"pending"}` or `{"status":"approved"}`.
    pub(super) async fn approval_status<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let [instance] = fields(machine_json(request, BODY_BYTES_MAX)?, ["instance"])?;
        let status = self.auth.approval_status(&InstanceId::parse(&instance)?).await;
        let status = match status.map_err(problem)? {
            Status::Pending => "pending",
            Status::Approved => "approved",
        };
        reply(|place| place.object(|out| out.member("status").str(status)))
    }

    /// The pending instance for the review of its owner, with the options of the passkey assertion over its challenge.
    pub(super) async fn approval_review<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let [instance] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["instance"])?;
        let id = InstanceId::parse(&instance)?;
        let (access, _) = self.session(request).await?;
        let instance = self.auth.approval_review(&access, &id).await.map_err(problem)?;
        let challenge = instance.challenge()?;
        let request = &instance.request;
        let timeout = request.expires.saturating_sub(self.auth.now().estimate());
        reply(|place| {
            place.object(|out| {
                out.member("instance").str(&instance.id.text())?;
                out.member("agent").str(&request.agent.to_string())?;
                out.member("audience").str(&request.audience.to_string())?;
                out.member("action").str(&request.action.to_string())?;
                out.member("resource").str(&request.resource.to_string())?;
                out.member("operation").object(|out| card(out, &request.operation))?;
                out.member("expires").u64(request.expires.as_secs())?;
                out.member("options").object(|options| {
                    options.member("challenge").base64url(&challenge)?;
                    let timeout = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                    options.member("timeout").u64(timeout)?;
                    options.member("rpId").str(self.auth.relying_party().id())?;
                    options.member("userVerification").str("required")
                })
            })
        })
    }

    /// The approval of the instance of the query `?instance=…` by its owner, with the passkey assertion of the body:
    /// `{}` after its commit.
    pub(super) async fn approval_approve<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let query = request.uri().query().unwrap_or_default();
        let instance = query.split('&').find_map(|pair| pair.strip_prefix("instance="));
        let id = InstanceId::parse(instance.ok_or_else(refuse)?)?;
        let assertion = Assertion::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let (access, _) = self.session(request).await?;
        let approved = self.auth.approval_approve(&access, &id, &assertion).await;
        approved.map_err(problem)?;
        Ok(done())
    }
}

/// The card data of `operation`: `{"type","version","title","descriptor","fields"}`, with the descriptor digest in
/// base64url and each field `{"name","label","kind",…,"value"}`. An amount adds `"unit"` and `"decimals"`, a count
/// `"unit"` and `"unit_label"`, a choice `"choices"`, and a text `"max"`. The value of a choice is its index.
fn card(out: &mut json::Object<'_>, operation: &Operation) -> Result<(), json::Error> {
    let declared = operation.operation_type();
    out.member("type").str(&declared.id().to_string())?;
    out.member("version").u64(declared.version())?;
    out.member("title").str(declared.title())?;
    out.member("descriptor").base64url(declared.digest())?;
    out.member("fields").array(|fields| {
        for (field, value) in declared.fields().iter().zip(operation.values()) {
            fields.item().object(|out| {
                out.member("name").str(&field.name)?;
                out.member("label").str(&field.label)?;
                let kind = match &field.kind {
                    FieldKind::Amount { unit, decimals } => {
                        out.member("unit").str(&unit.to_string())?;
                        out.member("decimals").u64((*decimals).into())?;
                        "amount"
                    }
                    FieldKind::Count { unit, label } => {
                        out.member("unit").str(&unit.to_string())?;
                        out.member("unit_label").str(label)?;
                        "count"
                    }
                    FieldKind::Choice(labels) => {
                        out.member("choices")
                            .array(|items| labels.iter().try_for_each(|label| items.item().str(label)))?;
                        "choice"
                    }
                    FieldKind::Iban => "iban",
                    FieldKind::Https => "https",
                    FieldKind::Resource => "resource",
                    FieldKind::Time => "time",
                    FieldKind::Text { max } => {
                        out.member("max").u64((*max).into())?;
                        "text"
                    }
                };
                out.member("kind").str(kind)?;
                match value {
                    FieldValue::Number(number) => out.member("value").u64(*number),
                    FieldValue::Text(text) => out.member("value").str(text),
                }
            })?;
        }
        Ok(())
    })
}

/// The body of an approval request: the resource, the action, the type and its version, and each value under the name
/// of its field.
struct ApprovalBody {
    resource: Box<str>,
    action: Box<str>,
    kind: Box<str>,
    version: u64,
    values: Vec<(Box<str>, FieldValue)>,
}

impl ApprovalBody {
    /// The body of the JSON text `body`. A missing member, a value that is not a number or a string, or a member of
    /// another type refuses.
    fn read(body: &[u8]) -> Result<Self, Problem> {
        let mut scratch = [Slot::EMPTY; 2 + MEMBERS_MAX as usize + FIELDS_MAX];
        let read = json::read(body, &REQUEST, Rfc8259, &mut scratch, |reader| {
            let mut buffer = [0; HTTPS_BYTES_MAX];
            let (mut resource, mut action, mut kind, mut version) = (None, None, None, None);
            let mut values = Vec::new();
            let mut members = reader.value().members()?;
            while let Some((key, value)) = members.next()? {
                if key == "resource" {
                    resource = Some(Box::<str>::from(value.str()?.decode(&mut buffer)?));
                } else if key == "action" {
                    action = Some(Box::<str>::from(value.str()?.decode(&mut buffer)?));
                } else if key == "type" {
                    kind = Some(Box::<str>::from(value.str()?.decode(&mut buffer)?));
                } else if key == "version" {
                    version = Some(value.number()?.to_u64()?);
                } else if key == "values" {
                    let mut fields = value.members()?;
                    while let Some((name, mut value)) = fields.next()? {
                        let name = Box::<str>::from(name.decode(&mut buffer)?);
                        let value = match value.kind()? {
                            Kind::Number => FieldValue::Number(value.number()?.to_u64()?),
                            _ => FieldValue::Text(value.str()?.decode(&mut buffer)?.into()),
                        };
                        values.push((name, value));
                    }
                } else {
                    value.skip()?;
                }
            }
            Ok((resource, action, kind, version, values))
        });
        match read.map_err(|_| refuse())? {
            (Some(resource), Some(action), Some(kind), Some(version), values) => Ok(Self {
                resource,
                action,
                kind,
                version,
                values,
            }),
            _ => Err(refuse()),
        }
    }

    /// The operation of the type `declared` with the values of the body in the order of its fields.
    fn operation(mut self, declared: &Type) -> Result<Operation, approval::Error> {
        let index = |at: usize| approval::Error::Value(u8::try_from(at).unwrap_or(u8::MAX));
        let mut ordered = Vec::with_capacity(declared.fields().len());
        for (at, field) in declared.fields().iter().enumerate() {
            let found = self.values.iter().position(|(name, _)| *name == field.name);
            ordered.push(self.values.swap_remove(found.ok_or_else(|| index(at))?).1);
        }
        self.values
            .is_empty()
            .then_some(())
            .ok_or_else(|| index(ordered.len()))?;
        Operation::new(declared, ordered)
    }
}
