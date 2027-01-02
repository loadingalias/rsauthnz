//! The approval routes of the route set ([`rsauthnz::approval`]): the status of an operation that waits for its approval,
//! for its agent, and the review, the passkey approval, and the denial of a set of operations by the owner
//! of the agent. The grant request of an agent with no credential, its status, and the review, the approval, and the
//! denial of its owner. The list of what waits for the decision of an owner.

use core::fmt;
use core::mem::DropGuard;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use http::{HeaderMap, Request};
use rsauthnz::approval::{
    self, Ask, Asked, FieldKind, FieldValue, Instance, InstanceId, Operation, PENDING_MAX, Set, Status,
};
use rsauthnz::auth;
use rsauthnz::grant::Draft;
use rsauthnz::passkey::{Assertion, SIGN_IN_LIFETIME};
use rsauthnz::store::{Journal, Store};
use rscodec::json;

use super::agents::{allowance, grant_body, granted, named, permissions, public_key};
use super::{
    Answer, BODY_BYTES_MAX, FIELDS, Routes, base64url, done, fields, optional_fields, parameter, refuse, reply,
};
use crate::{Problem, machine_json};

/// The longest time that a request for a status stays open: 50 seconds. Many clients and proxies end a request after 60
/// seconds.
pub const DECISION_WAIT_MAX: Duration = Duration::from_secs(50);

/// The most requests for a status that stay open at one time in one process: 256. One more has its answer at once.
pub const DECISION_WAITS_MAX: usize = 256;

/// The time between two reads of the status of an open request. The decision can be on another server of the site.
const LOOK_INTERVAL: Duration = Duration::from_secs(1);

/// A pause of the timer of the runtime.
type Pause = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What keeps a request for a status open ([`Routes::with_timer`]).
pub(super) struct Timer {
    sleep: Box<dyn Fn(Duration) -> Pause + Send + Sync>,
    open: AtomicUsize,
}

impl fmt::Debug for Timer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Timer")
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// The routes with `sleep`, the timer of the runtime, such as `tokio::time::sleep`. With it, a request for a status
    /// with the field `Prefer: wait=50` stays open until the decision of the person, so the agent learns it in about one
    /// second. Without it, each request for a status has its answer at once.
    #[must_use]
    pub fn with_timer<F: Future<Output = ()> + Send + 'static>(
        mut self,
        sleep: impl Fn(Duration) -> F + Send + Sync + 'static,
    ) -> Self {
        self.timer = Some(Arc::new(Timer {
            sleep: Box::new(move |time| Box::pin(sleep(time))),
            open: AtomicUsize::new(0),
        }));
        self
    }

    /// The status of the instance or the grant request `id` ([`Auth::approval_status`](auth::Auth::approval_status)),
    /// with its decision, or after `wait`, at most [`DECISION_WAIT_MAX`]. It is for a route of the application that serves
    /// an agent in another protocol. [`Status::Pending`] comes before the end of `wait` with no timer
    /// ([`Self::with_timer`]), and while [`DECISION_WAITS_MAX`] others wait.
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). One keyed read at once, and one for each second.
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::approval_status`](auth::Auth::approval_status).
    pub async fn approval_status(
        &self,
        id: &InstanceId,
        wait: Duration,
    ) -> Result<Status, auth::Error<<S as Store>::Error>> {
        let mut status = self.auth.approval_status(id).await?;
        let Some(timer) = &self.timer else {
            return Ok(status);
        };
        let others = timer.open.fetch_add(1, Ordering::Relaxed);
        let _open = DropGuard::new(&timer.open, |open| {
            open.fetch_sub(1, Ordering::Relaxed);
        });
        if others >= DECISION_WAITS_MAX {
            return Ok(status);
        }
        for _ in 0..wait.min(DECISION_WAIT_MAX).as_secs() {
            if status != Status::Pending {
                break;
            }
            (timer.sleep)(LOOK_INTERVAL).await;
            status = self.auth.approval_status(id).await?;
        }
        Ok(status)
    }

    /// The status of an instance, for its agent: `{"status":"pending"}`, `{"status":"approved"}`, or
    /// `{"status":"denied"}` with the `"reason"` of the owner.
    pub(super) async fn instance_status<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [instance] = fields(machine_json(request, BODY_BYTES_MAX)?, ["instance"])?;
        self.decision(request.headers(), &instance, "approved").await
    }

    /// The answer to a request with the fields `headers` for the status of `id`, with `approved` as the name of its
    /// approval.
    async fn decision(&self, headers: &HeaderMap, id: &str, approved: &str) -> Answer {
        let status = self
            .approval_status(&InstanceId::parse(id)?, preferred_wait(headers))
            .await?;
        let (name, reason) = match &status {
            Status::Pending => ("pending", None),
            Status::Approved => (approved, None),
            Status::Denied(reason) => ("denied", reason.as_deref()),
        };
        reply(|place| {
            place.object(|out| {
                out.member("status").str(name)?;
                reason.map_or(Ok(()), |reason| out.member("reason").str(reason))
            })
        })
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
                    pending.try_for_each(|pending| items.item().object(|out| waiting(out, pending)))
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
        let agent = &instances[0].request.agent;
        let ends = instances.iter().map(|instance| instance.expires);
        let expires = ends.min().expect("a review holds a pending instance");
        let timeout = expires.saturating_sub(self.auth.now().estimate()).min(SIGN_IN_LIFETIME);
        reply(|place| {
            place.object(|out| {
                out.member("agent").str(&agent.to_string())?;
                out.member("expires").u64(expires.as_secs())?;
                out.member("set").str(&set.text())?;
                out.member("operations").array(|items| {
                    let mut pending = instances.iter();
                    pending.try_for_each(|pending| items.item().object(|out| waiting(out, pending)))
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

    /// The denial of the set of a review by its owner, `{"set"}`, or `{"set","reason"}`: `{}` after its commit.
    pub(super) async fn approval_deny<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        self.deny(request, "set", |set| Ok(Set::parse(set)?.ids().into())).await
    }

    /// The denial of the requests that the member `name` of `request` gives with `ids`, with the reason of its member
    /// `"reason"`.
    async fn deny<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
        name: &str,
        ids: impl FnOnce(&str) -> Result<Vec<InstanceId>, Problem>,
    ) -> Answer {
        let body = self.site.json_change(request, BODY_BYTES_MAX)?;
        let [asked, reason] = optional_fields(body, &FIELDS, [name, "reason"])?;
        let ids = ids(&asked.ok_or_else(refuse)?)?;
        let (access, _) = self.session(request).await?;
        self.auth.approval_deny(&access, &ids, reason.as_deref()).await?;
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
    /// `{"status":"denied"}` with the `"reason"` of the owner.
    pub(super) async fn grant_request_status<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [id] = fields(machine_json(request, BODY_BYTES_MAX)?, ["request"])?;
        self.decision(request.headers(), &id, "granted").await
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

    /// The denial of a grant request by its owner, `{"request"}`, or `{"request","reason"}`: `{}` after its commit. The
    /// agent waits for the cool-down before its next request.
    pub(super) async fn grant_request_deny<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        self.deny(request, "request", |id| Ok(vec![InstanceId::parse(id)?]))
            .await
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

/// The time of the preference `wait` of `headers`, such as `Prefer: wait=50`
/// ([RFC 7240](https://www.rfc-editor.org/rfc/rfc7240#section-4.3)), or zero. The first one counts.
fn preferred_wait(headers: &HeaderMap) -> Duration {
    let fields = headers.get_all("prefer").iter().filter_map(|field| field.to_str().ok());
    let wait = fields.flat_map(|field| field.split(',')).find_map(|preference| {
        let (name, value) = preference.split(';').next()?.split_once('=')?;
        let wait = name.trim().eq_ignore_ascii_case("wait");
        wait.then(|| value.trim().trim_matches('"').parse().ok())
    });
    Duration::from_secs(wait.flatten().unwrap_or(0))
}

fn waiting(out: &mut json::Object<'_>, pending: &Instance) -> Result<(), json::Error> {
    instance(out, &pending.id, &pending.request, pending.expires)
}

/// The members of the instance `id` of `request` with the end `expires`:
/// `{"instance","agent","audience","permissions","operation","expires"}`, with each permission as `{"resource","action"}`
/// and the [`card`] of its operation.
pub(super) fn instance(
    out: &mut json::Object<'_>,
    id: &InstanceId,
    request: &approval::Request,
    expires: Duration,
) -> Result<(), json::Error> {
    out.member("instance").str(&id.text())?;
    out.member("agent").str(&request.agent.to_string())?;
    out.member("audience").str(&request.audience.to_string())?;
    out.member("permissions")
        .array(|items| named(items, &request.permissions))?;
    out.member("operation").object(|out| card(out, &request.operation))?;
    out.member("expires").u64(expires.as_secs())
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
/// `"unit"` and `"unit_label"`, a choice `"choices"`, and a text or a text of several lines `"max"`. Each value is a string,
/// and a number is its decimal digits, because JavaScript rounds a JSON number above 2^53 − 1. The value of a choice is its
/// index. An absent value is null.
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
                    FieldKind::Lines { max } => {
                        out.member("max").u64((*max).into())?;
                        "lines"
                    }
                    FieldKind::Content => "content",
                };
                out.member("kind").str(kind)?;
                match value {
                    FieldValue::Number(number) => out.member("value").str(&number.to_string()),
                    FieldValue::Text(text) => out.member("value").str(text),
                    FieldValue::Absent => out.member("value").null(),
                }
            })?;
        }
        Ok(())
    })
}
