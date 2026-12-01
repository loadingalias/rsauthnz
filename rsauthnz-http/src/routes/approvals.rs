//! The approval routes of the route set ([`rsauthnz::approval`]): the request of an agent for the approval of one
//! operation and its status, and the review and the passkey approval of the owner of the agent.

use http::{Request, Response};
use rsauthnz::approval::{DESCRIPTION_BYTES_MAX, InstanceId, Status};
use rsauthnz::id::{Action, Resource};
use rsauthnz::passkey::Assertion;
use rsauthnz::store::{Journal, Store};
use rscodec::json;

use super::agents::id;
use super::{BODY_BYTES_MAX, MEMBERS_MAX, Routes, done, fields, fields_within, problem, refuse, reply};
use crate::{Problem, machine_json};

/// The path of the approval page of an operation, which the application serves: the owner opens it with the identity
/// of the instance in the query, `?instance=…`.
pub const APPROVAL_PAGE: &str = "/approve";

/// The limits of the JSON body of an approval request: one object of string members within [`BODY_BYTES_MAX`], with a
/// description of at most [`DESCRIPTION_BYTES_MAX`] bytes.
const REQUEST: json::Limits = json::Limits {
    input_bytes_max: 16 * 1024,
    depth_max: 1,
    string_bytes_max: 16 * 1024,
    members_max: MEMBERS_MAX,
    elements_max: 0,
    number_digits_max: 1,
};

impl<S: Store + Journal + Clone> Routes<S> {
    /// The request of an agent for the approval of one operation: the checks of [`Routes::agent`] for the action on
    /// the resource of the body, then the instance after its commit, with the address of the approval page.
    pub(super) async fn approval_request<B: AsRef<[u8]>>(
        &self,
        request: &Request<B>,
    ) -> Result<Response<Vec<u8>>, Problem> {
        let body = machine_json(request, BODY_BYTES_MAX)?;
        let names = ["resource", "action", "description"];
        let [resource, action, description] = fields_within::<3, DESCRIPTION_BYTES_MAX>(body, &REQUEST, names)?;
        let (resource, action) = (id::<Resource>(&resource)?, id::<Action>(&action)?);
        let scope = self.agent(request, &action, &resource).await?;
        let instance = self.auth.approval_request(&scope, description.as_bytes()).await;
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
        // The page shows the description as it is, so a description that is not UTF-8 refuses, never a changed text.
        let description = core::str::from_utf8(&request.description).map_err(|_| refuse())?;
        let timeout = request.expires.saturating_sub(self.auth.now().estimate());
        reply(|place| {
            place.object(|out| {
                out.member("instance").str(&instance.id.text())?;
                out.member("agent").str(&request.agent.to_string())?;
                out.member("audience").str(&request.audience.to_string())?;
                out.member("action").str(&request.action.to_string())?;
                out.member("resource").str(&request.resource.to_string())?;
                out.member("description").str(description)?;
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
