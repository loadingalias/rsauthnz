//! The approval routes of the route set ([`rsauthnz::approval`]): the request of an agent for the approval of one
//! operation and its status, and the review, the passkey approval, and the denial of a set of operations by the owner
//! of the agent. The grant request of an agent with no credential, its status, and the review, the approval, and the
//! denial of its owner. The list of what waits for the decision of an owner.

use http::{Request, Response, StatusCode};
use rsauthnz::approval::{
    self, Ask, Asked, FIELDS_MAX, FieldKind, FieldValue, HTTPS_BYTES_MAX, Instance, InstanceId, Operation, PENDING_MAX,
    Set, Status, Type,
};
use rsauthnz::auth;
use rsauthnz::authz::Granted;
use rsauthnz::grant::Draft;
use rsauthnz::passkey::Assertion;
use rsauthnz::store::{Journal, Store};
use rscodec::json::{self, Profile::Rfc8259, Slot};

use super::agents::{allowance, grant_body, granted, permissions, public_key};
use super::{
    Answer, BODY_BYTES_MAX, MEMBERS_MAX, Routes, base64url, done, fields, invalid, parameter, refuse, reply, required,
    text, texts,
};
use crate::{Problem, machine_json};

/// The limits of the JSON body of an approval request: one object of members within [`BODY_BYTES_MAX`], whose member
/// `values` is an object of at most [`FIELDS_MAX`] strings of at most [`HTTPS_BYTES_MAX`] bytes each.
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
    /// `{"resource","action","type","version","values"}`, with each value of `values` a string under the name of its
    /// field, and a number in its decimal digits: the check of each value against its kind ([`Operation::new`]), the
    /// checks of [`Routes::agent_limited`] for the action on the resource of the body, then the instance after its commit,
    /// with the address of the approval page.
    pub(super) async fn approval_request<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = ApprovalBody::read(machine_json(request, BODY_BYTES_MAX)?)?;
        let (resource, action) = (body.resource.parse()?, body.action.parse()?);
        let declared = self.auth.operation_type(&body.kind.parse()?, body.version)?;
        let operation = body.operation(declared)?;
        let scope = self.agent_limited(request, &action, &resource).await?;
        self.ask_owner(&scope, &operation).await
    }

    /// The answer to an agent whose operation needs the approval of its owner, after the commit of a pending instance of
    /// `operation` ([`Auth::approval_request`](rsauthnz::auth::Auth::approval_request)): `202 Accepted` with
    /// `{"instance","expires","page"}`. The agent gives `page` to its owner and waits for `POST /approvals/status`. Then
    /// it sends the operation again with the instance, and the route executes it
    /// ([`Auth::execute`](rsauthnz::auth::Auth::execute)).
    ///
    /// Cost class: [`Mutate`](rsauthnz::limits::Class::Mutate). The work of
    /// [`Auth::approval_request`](rsauthnz::auth::Auth::approval_request).
    ///
    /// # Errors
    ///
    /// The [`Problem`] of each refusal of [`Auth::approval_request`](rsauthnz::auth::Auth::approval_request).
    pub async fn ask_owner(&self, scope: &Granted, operation: &Operation) -> Result<Response<Vec<u8>>, Problem> {
        self.asked(&self.auth.approval_request(scope, operation).await?)
    }

    /// The answer of [`Self::ask_owner`] for the pending instance `instance`.
    pub(super) fn asked(&self, instance: &Instance) -> Answer {
        let id = instance.id.text();
        let page = format!("{}?instance={id}", self.auth.approval_page());
        let mut response = reply(|place| {
            place.object(|out| {
                out.member("instance").str(&id)?;
                out.member("expires").u64(instance.request.expires.as_secs())?;
                out.member("page").str(&page)
            })
        })?;
        *response.status_mut() = StatusCode::ACCEPTED;
        Ok(response)
    }

    /// The status of an instance, for its agent: `{"status":"pending"}`, `{"status":"approved"}`, or
    /// `{"status":"denied"}`.
    pub(super) async fn approval_status<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [instance] = fields(machine_json(request, BODY_BYTES_MAX)?, ["instance"])?;
        let status = match self.auth.approval_status(&InstanceId::parse(&instance)?).await {
            Ok(Status::Pending) => "pending",
            Ok(Status::Approved) => "approved",
            Err(auth::Error::Approval(approval::Error::Denied)) => "denied",
            Err(error) => return Err(error.into()),
        };
        reply(|place| place.object(|out| out.member("status").str(status)))
    }

    /// What waits for the decision of the account of the session, each in the order of its end:
    /// `{"approvals":[…],"requests":[…]}`, with the members of [`instance`] and of [`asked`].
    pub(super) async fn approval_list<B>(&self, request: &Request<B>) -> Answer {
        let (access, _) = self.session(request).await?;
        let (instances, requests) = self.auth.approval_list(&access).await?;
        reply(|place| {
            place.object(|out| {
                out.member("approvals").array(|items| {
                    let mut pending = instances.iter();
                    pending.try_for_each(|pending| items.item().object(|out| instance(out, pending)))
                })?;
                out.member("requests").array(|items| {
                    let mut pending = requests.iter();
                    pending.try_for_each(|pending| items.item().object(|out| asked(out, pending)))
                })
            })
        })
    }

    /// The pending instances of the query of an approval page, `{"query":"?instance=…&instance=…"}`, for the review of
    /// their owner: each one that is still pending, its set, and the options of the passkey assertion over the challenge
    /// of the set.
    pub(super) async fn approval_review<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [query] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["query"])?;
        let ids = instances(&query)?;
        let (access, _) = self.session(request).await?;
        let (instances, set) = self.auth.approval_review(&access, &ids).await?;
        let challenge = set.challenge();
        let first = &instances.first().expect("a review holds a pending instance").request;
        let ends = instances.iter().map(|instance| instance.request.expires);
        let expires = ends.min().unwrap_or(first.expires);
        let timeout = expires.saturating_sub(self.auth.now().estimate());
        reply(|place| {
            place.object(|out| {
                out.member("agent").str(&first.agent.to_string())?;
                out.member("expires").u64(expires.as_secs())?;
                out.member("set").str(&set.text())?;
                out.member("operations").array(|items| {
                    let mut pending = instances.iter();
                    pending.try_for_each(|pending| items.item().object(|out| instance(out, pending)))
                })?;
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

    /// The denial of the set of a review by its owner, `{"set"}`: `{}` after its commit.
    pub(super) async fn approval_deny<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [set] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["set"])?;
        let set = Set::parse(&set)?;
        let (access, _) = self.session(request).await?;
        self.auth.approval_deny(&access, set.ids()).await?;
        Ok(done())
    }

    /// The grant request of an agent with no credential, `{"agent","key","deadline","permissions","reason","nonce",
    /// "proof"}`, whose proof covers [`approval::ask_statement`] for the audience of the site:
    /// `{"request","expires","page"}` after its commit, with the address of the approval page.
    pub(super) async fn grant_request<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let names = ["agent", "key", "nonce", "proof", "reason"];
        let ([agent, key, nonce, proof, reason], body) = grant_body(machine_json(request, BODY_BYTES_MAX)?, names)?;
        let (agent, key, proof) = (agent.parse()?, public_key(&key)?, base64url(&proof)?);
        let nonce = base64url(&nonce)?.try_into().map_err(|_| refuse())?;
        let audiences = [auth::audience()];
        let ask = Ask {
            agent: &agent,
            key: &key,
            draft: Draft {
                allowance: None,
                ..body.draft(&audiences).ok_or_else(refuse)?
            },
            reason: &reason,
            nonce: &nonce,
            proof: &proof,
        };
        let asked = self.auth.grant_request(&ask).await?;
        let id = asked.id.text();
        let page = format!("{}?request={id}", self.auth.approval_page());
        reply(|place| {
            place.object(|out| {
                out.member("request").str(&id)?;
                out.member("expires").u64(asked.expires.as_secs())?;
                out.member("page").str(&page)
            })
        })
    }

    /// The status of a grant request, for its agent: `{"status":"pending"}`, `{"status":"granted"}`, or
    /// `{"status":"denied"}`.
    pub(super) async fn grant_request_status<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [id] = fields(machine_json(request, BODY_BYTES_MAX)?, ["request"])?;
        let status = match self.auth.grant_request_status(&InstanceId::parse(&id)?).await {
            Ok(Status::Pending) => "pending",
            Ok(Status::Approved) => "granted",
            Err(auth::Error::Approval(approval::Error::Denied)) => "denied",
            Err(error) => return Err(error.into()),
        };
        reply(|place| place.object(|out| out.member("status").str(status)))
    }

    /// The pending grant request for the review of its owner: the agent, its name, the reason, the deadline, the end of
    /// the request, the permissions that the agent asks for, those that the owner holds now (`"held"`), and the
    /// allowance that the approval keeps.
    pub(super) async fn grant_request_review<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [id] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["request"])?;
        let id = InstanceId::parse(&id)?;
        let (access, _) = self.session(request).await?;
        let (pending, held) = self.auth.grant_request_review(&access, &id).await?;
        reply(|place| {
            place.object(|out| {
                asked(out, &pending)?;
                out.member("held").array(|items| permissions(items, &held))?;
                allowance(out, pending.allowance)
            })
        })
    }

    /// The approval of a grant request by its owner with a fresh user verification: `{"request"}` for the request, or
    /// `{"request","deadline","permissions"}` for a narrower grant. It gives the grant after its commit.
    pub(super) async fn grant_request_approve<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let ([id], body) = grant_body(self.site.json_change(request, BODY_BYTES_MAX)?, ["request"])?;
        let id = InstanceId::parse(&id)?;
        let (access, _) = self.session(request).await?;
        let audiences = [auth::audience()];
        let narrower = body.draft(&audiences);
        let grant = self.auth.grant_request_approve(&access, &id, narrower.as_ref()).await;
        granted(&grant?)
    }

    /// The denial of a grant request by its owner, `{"request"}`: `{}` after its commit. The agent waits for the
    /// cool-down before its next request.
    pub(super) async fn grant_request_deny<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [id] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["request"])?;
        let id = InstanceId::parse(&id)?;
        let (access, _) = self.session(request).await?;
        self.auth.approval_deny(&access, &[id]).await?;
        Ok(done())
    }

    /// The approval of the set of the query `?set=…` by its owner, with the passkey assertion of the body:
    /// `{"instances":[…]}` after its commit, with each approved instance.
    pub(super) async fn approval_approve<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let set = Set::parse(parameter(request.uri(), "set=").ok_or_else(refuse)?)?;
        let assertion = Assertion::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let (access, _) = self.session(request).await?;
        let approved = self.auth.approval_approve(&access, &set, &assertion).await?;
        reply(|place| {
            place.object(|out| {
                out.member("instances").array(|items| {
                    approved
                        .iter()
                        .try_for_each(|receipt| items.item().str(&receipt.instance.id.text()))
                })
            })
        })
    }
}

/// The members of a pending instance: `{"instance","agent","audience","action","resource","operation","expires"}`, with
/// the [`card`] of its operation.
fn instance(out: &mut json::Object<'_>, instance: &Instance) -> Result<(), json::Error> {
    let request = &instance.request;
    out.member("instance").str(&instance.id.text())?;
    out.member("agent").str(&request.agent.to_string())?;
    out.member("audience").str(&request.audience.to_string())?;
    out.member("action").str(&request.action.to_string())?;
    out.member("resource").str(&request.resource.to_string())?;
    out.member("operation").object(|out| card(out, &request.operation))?;
    out.member("expires").u64(request.expires.as_secs())
}

/// The members of a pending grant request: `{"request","agent","name","reason","deadline","expires","permissions"}`.
fn asked(out: &mut json::Object<'_>, asked: &Asked) -> Result<(), json::Error> {
    out.member("request").str(&asked.id.text())?;
    out.member("agent").str(&asked.agent.to_string())?;
    out.member("name").str(&asked.name)?;
    out.member("reason").str(&asked.reason)?;
    out.member("deadline").u64(asked.deadline.as_secs())?;
    out.member("expires").u64(asked.expires.as_secs())?;
    out.member("permissions")
        .array(|items| permissions(items, &asked.permissions))
}

/// The identities of the instances of the query `query` of an approval page, `?instance=…` once for each. Another
/// parameter does not count. More than [`PENDING_MAX`] refuses before any parse of an identity.
fn instances(query: &str) -> Result<Vec<InstanceId>, Problem> {
    let query = query.strip_prefix('?').unwrap_or(query);
    let ids: Vec<&str> = query
        .split('&')
        .filter_map(|pair| pair.strip_prefix("instance="))
        .collect();
    (ids.len() <= PENDING_MAX).ok_or(approval::Error::Set)?;
    Ok(ids.into_iter().map(InstanceId::parse).collect::<Result<_, _>>()?)
}

/// The card data of `operation`: `{"type","version","title","descriptor","fields"}`, with the descriptor digest in
/// base64url and each field `{"name","label","kind",…,"value"}`. An amount adds `"unit"` and `"decimals"`, a count
/// `"unit"` and `"unit_label"`, a choice `"choices"`, and a text `"max"`. Each value is a string, and a number is its
/// decimal digits, because JavaScript rounds a JSON number above 2^53 − 1. The value of a choice is its index.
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
                    FieldValue::Number(number) => out.member("value").str(&number.to_string()),
                    FieldValue::Text(text) => out.member("value").str(text),
                }
            })?;
        }
        Ok(())
    })
}

/// The body of an approval request: the resource, the action, the type and its version, and the text of each value
/// under the name of its field.
struct ApprovalBody {
    resource: String,
    action: String,
    kind: String,
    version: u64,
    values: Vec<(String, String)>,
}

impl ApprovalBody {
    /// The body of the JSON text `body`. A missing member, a value that is not a string, or a member of another type
    /// refuses.
    fn read(body: &[u8]) -> Result<Self, Problem> {
        let mut scratch = [Slot::EMPTY; 2 + MEMBERS_MAX as usize + FIELDS_MAX];
        let read = json::read(body, &REQUEST, Rfc8259, &mut scratch, |reader| {
            let (mut version, mut values) = (None, Vec::new());
            let found = texts(reader.value(), ["resource", "action", "type"], |key, value| {
                if *key == "version" {
                    version = Some(value.number()?.to_u64()?);
                } else if *key == "values" {
                    let mut fields = value.members()?;
                    while let Some((name, value)) = fields.next()? {
                        values.push((text(&name)?, text(&value.str()?)?));
                    }
                } else {
                    value.skip()?;
                }
                Ok(())
            })?;
            Ok((found, version, values))
        });
        let (found, version, values) = read.map_err(invalid)?;
        let [resource, action, kind] = required(found)?;
        Ok(Self {
            resource,
            action,
            kind,
            version: version.ok_or_else(refuse)?,
            values,
        })
    }

    /// The operation of the type `declared` with the values of the body in the order of its fields. The value of an
    /// amount, a count, a choice, or a time is a number in its decimal digits.
    fn operation(mut self, declared: &Type) -> Result<Operation, approval::Error> {
        let index = |at: usize| approval::Error::Value(u8::try_from(at).unwrap_or(u8::MAX));
        let mut ordered = Vec::with_capacity(declared.fields().len());
        for (at, field) in declared.fields().iter().enumerate() {
            let found = self.values.iter().position(|(name, _)| **name == *field.name);
            let text = self.values.swap_remove(found.ok_or_else(|| index(at))?).1;
            ordered.push(match field.kind {
                FieldKind::Amount { .. } | FieldKind::Count { .. } | FieldKind::Choice(_) | FieldKind::Time => {
                    FieldValue::Number(decimal(&text).ok_or_else(|| index(at))?)
                }
                FieldKind::Iban | FieldKind::Https | FieldKind::Resource | FieldKind::Text { .. } => {
                    FieldValue::Text(text.into())
                }
            });
        }
        self.values.is_empty().ok_or_else(|| index(ordered.len()))?;
        Operation::new(declared, ordered)
    }
}

/// The number of the decimal digits `text`, with no sign and no leading zero: the one form that [`card`] writes.
fn decimal(text: &str) -> Option<u64> {
    let canonical = text.bytes().all(|byte| byte.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}
