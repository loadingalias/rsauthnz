//! The route set of an [`Auth`] serves passkeys, provider sign-in, sessions, account management, invitations and recovery.
//!
//! | Route | Body | Answer |
//! | --- | --- | --- |
//! | `GET /rsauthnz.js` | | The browser adapter ([`browser_module`]) |
//! | `GET /rsauthnz-provider.js` | | The script of the provider callback page |
//! | `GET /rsauthnz-components.js` | | The components ([`browser_components`]) |
//! | `POST /sign-up/options` | `{"name":…}` | The creation options of a new account with the name |
//! | `POST /sign-up/finish` | `credential.toJSON()` | `{}` after the commit of the first passkey |
//! | `POST /sign-in/options` | `{}` | The request options, or `503` with `Retry-After` just after a start of the store |
//! | `POST /sign-in/finish` | `credential.toJSON()` | `{}` and the session cookie, only after the commit |
//! | `POST /provider/sign-up` | `{"issuer","name"}` | The binding cookie and `{"address"}` of a provider sign-up |
//! | `POST /provider/sign-in`, `/provider/link` or `/provider/connect` | `{"issuer"}` | The cookie and address. A link needs fresh verification. A connection asks for the registered scopes of the [provider API](rsauthnz::auth::Builder::provider_api) |
//! | `POST /provider/fedcm/options` | `{"issuer":…}` | The binding cookie and the FedCM options or a redirect address for an issuer without FedCM |
//! | `POST /provider/fedcm/finish` | The ID token as `application/jwt` | `{}` and the session cookie after a committed sign-in |
//! | `GET` or `POST /provider/callback/{name}` | Query or form of the provider | A page that calls `fetch` once. Only the same-origin binary POST can commit. It sets the session cookie, except for a link. A sign-in with an identity of no account refuses with the type of [`Cause::NoAccount`](rsauthnz::transition::Cause::NoAccount) |
//! | `POST /provider/sign-out` | `{}` | The provider endpoint and the POST fields after local revocation. Keep the body secret |
//! | `GET /provider/logged-out` | The returned state | The return page. Its script checks the state in this tab |
//! | `GET /rsauthnz-logout.js` | | The script of the logout return page |
//! | `POST /provider/backchannel-logout` | The form field `logout_token` of a provider | `200` on completion or `400` on refusal |
//! | `GET /.well-known/openid-federation` | | The signed Entity Configuration of the site. Needs [`Builder::federation_entity`](rsauthnz::auth::Builder::federation_entity) |
//! | `GET /provider/links` | | `{"links":[{"issuer","subject"}]}` of this account |
//! | `POST /provider/unlink` | `{"issuer","subject"}` | `{}` after fresh verification. The last sign-in method stays |
//! | Each method on `/provider/api/{name}/{path}` | The body of an agent, of at most [`API_BYTES_MAX`](rsauthnz::oidc::API_BYTES_MAX) bytes | The answer of the provider API at `{path}` with the connection of the owner ([`Auth::provider_call`]) and `Proxy-Status`. A call that needs an approval refuses with the approval page ([`Problem::waiting`]). After the approval, the agent sends the same call again |
//! | `POST /sign-out` | `{}` | `{}`, and the cookie ends |
//! | `GET /session` | | `{"rpId":…,"userId":…,"name":…,"displayName":…,"renew":…}` of the session. `"renew"` is true when the session is due for `POST /sessions/renew` ([`Access::renewal_due`]) |
//! | `GET /sessions`, or `GET /sessions?after=…` with the `next` of the page before | | `{"sessions":[{"key":…,"current":…,"client":…,"started":…,"used":…}],"next":…}`: one page of the sessions of the account ([`Auth::list`]), each with the client label of its sign-in, such as `"Chrome on macOS"`, its start, and its last use within half the idle time, in seconds since the Unix epoch. `"next"` is the cursor of the next page, or `null` |
//! | `POST /sessions/revoke` | `{"key":…}` | `{}`: the session ends. Another session needs a fresh user verification |
//! | `POST /sessions/assertion` | `{}` | The refreshed application assertion cookie, and `{"renew":…}` as in `GET /session` |
//! | `POST /backend` | CBOR `[credential, proof, call]` of a backend in another process | The answer to the call, in CBOR: the assertion keys, the check of the request of an agent, or the hold of a budget for its operation, its capture, its void, or its lookup. [`Backend`](crate::Backend) is the client. At most [`BACKEND_BYTES_MAX`] bytes. Needs [`Builder::workloads`](rsauthnz::auth::Builder::workloads) |
//! | `POST /sessions/renew` | `{}` | `{}`, and the cookie of the next identifier when the renewal is due. So two tabs of a browser renew one time |
//! | `GET /account` | | The members of `GET /session`, `"passkeys":[{"id":…,"name":…,"provider":…,"client":…,"created":…,"used":…,"synced":…,"retired":…}]` with each ID in base64url, the provider of its AAGUID or `null`, the client label and the time of its registration, the day of its last use, whether its provider syncs it, and `retired` for a passkey of a retired algorithm, the first page of `GET /sessions`, and `"retired":[…]`: the name of each primitive that the site retired |
//! | `GET /activity`, or `GET /activity?after=…` with the `next` of the page before | | `{"activity":[{"key","action","time","client","agent","name","decision"}],"next":…}`: one page of the changes of the access of the account, the newest first ([`Auth::activity`]). `"name"` is the name of the agent at the change. `"decision"` is the answer of the person to an operation of the agent: its `"status"`, `"approved"` or `"denied"`, the `"reason"` of a denial, and the members of an item of `GET /approvals`. Each member after `"time"` can be `null` |
//! | `POST /activity/proof` | `{"key":…}` | `{"proof":…}`: the text of the proof of this change, which the site signs now ([`Auth::activity_proof`]) |
//! | `POST /activity/check` | `{"proof":…}`, a text with a proof, of at most [`PROOF_BYTES_MAX`] bytes | `{"account","name","signed","activity"}`: what the site signed ([`proof_json`]). Needs no session |
//! | `POST /passkeys/add/options` | `{}` | The creation options of another passkey. Needs a fresh user verification. The first passkey of an account needs only a [recent sign-in](rsauthnz::account::Recent) at a provider |
//! | `POST /passkeys/add/finish` | `credential.toJSON()` | `{}` after the commit of the passkey |
//! | `POST /passkeys/rename` | `{"id":…,"name":…}` | `{}`: the passkey has the new name |
//! | `POST /passkeys/remove` | `{"id":…}` | `{"rpId":…}`: the server never accepts the passkey again. Needs a fresh user verification |
//! | `POST /account/rename` | `{"name":…,"displayName":…}` | The names of `GET /session`. A new account name needs a fresh user verification |
//! | `POST /account/export` | `{}`, or `{"after":…}` with the `next` of the page before | One page of the data of the account ([`Auth::export_account`]): `{"form":"rsauthnz.account.export.1","accountId":…}`, the names of `GET /session`, `"passkeys"` as in `GET /account` with no `"retired"`, `"links"` as in `GET /provider/links`, `"clis"` as in `GET /clis`, `"sessions"` as in `GET /sessions`, `"agents"` as in `GET /agents`, and `"next"`: the cursor of the next page, or `null`. Only the first page has items in `"passkeys"`, `"links"`, and `"clis"`. Needs a fresh user verification |
//! | `POST /account/erase` | `{"name":…}` | `{"rpId":…,"userId":…}`, and the cookie ends: the account of the session is erased for good ([`Auth::erase_account`]). `202`, also with the members of `GET /grants/pending`, while an open hold of an agent can still commit its effect. The name must be the name of the account. Needs a fresh user verification |
//! | `POST /invitations` | `{"name":…}` | `{"invitation":…}` after the commit: the value, in base64url, for the recipient |
//! | `POST /issuer/rotate` | `{"rotation":"routine"}`, or `{"rotation":"emergency","compromise":…}` with the time of compromise in decimal seconds since the Unix epoch | `{}` after the commit of the rotation of the issuer key ([`Auth::rotate_issuer`]). A routine rotation has the lead [`LEAD_DEFAULT`]. Needs a fresh user verification and a permit of [`issuer::action`](rsauthnz::auth::issuer::action) |
//! | `POST /invitation/options` | `{"invitation":…}` | The creation options of the first passkey of the invitation |
//! | `POST /invitation/finish` | `credential.toJSON()` | `{}` after the commit of the activation. Then sign in |
//! | `POST /recovery-code` | `{}` | `{"code":…}` after the commit: a new recovery code. Needs a fresh user verification |
//! | `POST /recover/options` | `{"name":…,"code":…}` | The creation options of the passkey of a recovery |
//! | `POST /recover/finish` | `credential.toJSON()` | `{}` and the session cookie, only after the commit. Each other passkey and session of the account ends |
//! | `POST /cli/request` | `{"code":…}` | The CLI of the user code for the review: `{"name","account","accountId","fingerprint","loopback","approved"}` |
//! | `POST /cli/approve` | `{"code":…,"accountId":…}` | `{}`, or `{"redirect":…}` for a loopback CLI. Needs a fresh user verification |
//! | `POST /cli/decline` | `{"code":…}` | `{}`: the request ends |
//! | `POST /cli/enroll` | CBOR `[name, holder, loopback or null]` | CBOR `[user code, device code]` |
//! | `POST /cli/poll` | CBOR `[user code, device code, redirect code or null]` | CBOR null while it waits, or `[account, serial, account name]` |
//! | `POST /cli/finish` | CBOR `[user code, device code, account, redirect code or null]` | CBOR bytes: the credential of the CLI, after the commit |
//! | `POST /cli/credential` | CBOR `[account, serial, holder]` | CBOR bytes: a new credential of the bound CLI |
//! | `POST /cli/challenge` | CBOR `[account, serial, holder]` | CBOR bytes: the challenge of the next call of the CLI |
//! | `GET /clis` | | `{"clis":[{"serial":…,"name":…,"fingerprint":…,"expires":…}]}`: the live CLIs of the account, with the serial and the key fingerprint in base64url, and the end in seconds since the Unix epoch |
//! | `POST /clis/disconnect` | `{"serial":…}` | `{}`: the CLI ends, and its next call refuses. Needs a fresh user verification |
//! | `POST /agents/enroll` | JSON of an agent: `{"name","key","loopback"}`, for a first grant `"deadline"`, `"permissions"`, and `"reason"`, and for a hosted agent the `"token"` of its platform, or its workload `"credential"` with a `"proof"` | The device authorization response, with the page [`AGENT_PAGE`]. A token needs [`Builder::platform`](rsauthnz::auth::Builder::platform), and a credential needs [`Builder::workloads`](rsauthnz::auth::Builder::workloads). With no workload and no loopback address, it needs [`Builder::remote_agents`](rsauthnz::auth::Builder::remote_agents) |
//! | `POST /agents/finish` | JSON of an agent: `{"user_code","device_code","redirect_code"}` | `202` while it waits, `{}` after the commit of the identity |
//! | `POST /agents/offer` | `{}`, or `{"deadline","permissions"}` for the first grant of the agent that pairs | `{"code":…}` after the commit: a pairing code that the person gives the agent. The pairing writes the identity and the grant together. Needs a fresh user verification |
//! | `POST /agents/pair` | JSON of an agent: `{"code","key","name"}` | `{"agent","owner","generation"}` after the commit of the identity |
//! | `POST /agents/paired` | The body of `POST /agents/pair` | `{"agent","owner","generation"}` of the identity of the pairing, after a lost reply. It commits nothing |
//! | `POST /agents/rotate` | JSON of an agent: `{"agent","old_key","new_key","old_signature","new_signature"}`, with a signature of the [statement](rsauthnz::agent::Rotation::statement) by each key | `{}` |
//! | `POST /agents/web-key` | `{"key"}` of an agent, the 32 bytes of an Ed25519 public key in base64url, with its HTTP message signature | `{}` after the commit: the key signs the requests of the agent for other sites (Web Bot Auth), in place of an earlier one |
//! | `POST /agents/secret` | `{"permissions":[{"resource","action"}]}` of an agent, with its HTTP message signature | `{"secret","expires"}` after the commit: a [short secret](rsauthnz::grant::Grants::secret) for a client that cannot sign, which [`Routes::agent`] takes as an HTTP Basic password or a bearer token until `expires`, in seconds since the Unix epoch. `403` for an action whose permit has no [`secret`](rsauthnz::authz::Permit::secret) |
//! | `GET /agents/keys/<value>` | | The JWK set with the key of `POST /agents/web-key` of the agent with that identifier value, or `{"keys":[]}` when it ended or has none. A verifier can keep it for 60 seconds |
//! | `POST /agents/workload` | `{"name","issuer","subject","claims":{…},"deadline","permissions"}`: the workload that the account approves for each of its runs ([`Standing`](rsauthnz::agent::Standing)), and the grant | `{"agent","permissions","deadline"}` after the commit. The person puts `agent` into the workload. Needs a fresh user verification |
//! | `POST /agents/child` | JSON of a parent agent: `{"agent","key","child_key","name","deadline","permissions","allowance","nonce","proof"}`, with its own key as `key`, whose proof covers [`child_statement`](rsauthnz::agent::child_statement) | `{"agent","permissions","deadline"}`: the grant of the child after its commit. `403` for more than the grant or the allowance of the parent gives, and `409` when the parent has the most live children |
//! | `POST /agents/child/end` | JSON of a parent agent: `{"agent","key","child","nonce","proof"}`, whose proof covers [`end_statement`](rsauthnz::agent::end_statement) | `{}` after the end of the child |
//! | `POST /agents/credential` | JSON of an agent: `{"agent","key","audience","nonce","proof","lifetime"}`. A run of an approved workload gives its own key, and the `"token"` of its platform for that key | `{"credential","expires","renew_at"}` after the commit |
//! | `POST /agents/request` | `{"code":…}` | The agent of the user code for the review: `{"agent","workload","name","fingerprint","route","loopback","approved","created","ends","account","accountId","grant"}`, with `"grant"` the first grant that the agent asks for, `{"reason","deadline","permissions"}`, or `null` |
//! | `POST /agents/approve` | `{"code":…,"accountId":…}`, and `"deadline"` and `"permissions"` for the first grant: the request of the agent or a narrower grant | `{"redirect":…}` to the loopback listener of the agent, or `{}`. The finish writes the identity and the grant together. Needs a fresh user verification |
//! | `POST /agents/decline` | `{"code":…}` | `{}`: the request ends |
//! | `POST /agents/revoke` | `{"agent":…}` | `{}`: the agent, each of its grants, and each of its requests end. `202` with the answer of `GET /grants/pending` while an open hold of a grant can still commit its effect |
//! | `POST /agents/stop` | `{}` | `{}`: each agent of the account and each of their grants end in one commit, or `202` as `POST /agents/revoke`. `403` with `{"recovery":"refuse"}` when the account has no agent |
//! | `GET /agents`, or `GET /agents?after=…` with the `next` of the page before | | `{"agents":[{"agent","workload","name","fingerprint","route","created","grant"}],"next":…}`: one page of the agents ([`Auth::agents`]). `workload` is `{"issuer","subject","claims"}`, or null, and `fingerprint` is null for an approved workload and for an OAuth client. `grant` is `{"revision","parent","permissions","allowance","deadline","issued","lastUse","spent","alone"}`, or null for an agent with no access. `parent` is the agent that enrolled a child, or null, and `allowance` is `{"children","depth","approval"}`, or null. `spent` gives the current window of each budget: `{"resource","action","start","end","sum"}`. `alone` is the most that the agent can still do with no approval, `{"most":{"<unit>":"<digits>"},"unlimited":[{"resource","action"}]}`, or null for a child |
//! | `POST /grants` | `{"agent":…,"deadline":…,"permissions":[{"resource","action","approval","budget"}]}`, with the optional budget `{"unit","limit","period","threshold"}`, and the optional `"allowance":{"children","depth","approval"}` for child agents | The grant after the commit. Needs a fresh user verification |
//! | `POST /grants/revoke` | `{"agent":…}` | `{}`: the grant ends, or `202` as `POST /agents/revoke` |
//! | `GET /grants/pending?agent=…` | | `{}` when no effect that the end or the change of the grant of the agent covers can commit, or `202` with `{"until":…,"holds":[{"operation":…,"agent":…,"deadline":…}]}`: at most 64 open holds, each operation in base64url, and each time in seconds since the Unix epoch. The application starts no covered effect after `until`, and only its settlement of each covered hold gives `{}`. With no query, of the stop of each agent of the account |
//! | `POST /oauth/authorization` | `{"query":…}` | The OAuth request of the consent page: `{"client","resource","requested"}`, or `{"redirect":…}` for a request that is not valid. `client` is `{"id","name","described"}`, with `described` the host of the metadata document of the client, or `null` for a configured client. `503` while [`DOCUMENT_FETCHES_MAX`](rsauthnz::auth::DOCUMENT_FETCHES_MAX) documents are in fetch |
//! | `POST /oauth/approve` | `{"query":…,"deadline":…,"permissions":[…]}` | `{"redirect":…}` to the client with its code. Needs a fresh user verification |
//! | `POST /oauth/deny` | `{"query":…}` | `{"redirect":…}` to the client with `access_denied` |
//! | `POST /oauth/token` | The form of a token request | The token response, or the error of OAuth with its code |
//! | `POST /oauth/introspect` | The form `token=…`, with the HTTP Basic credentials of a resource of reference tokens | The introspection answer of RFC 7662, or `401` with `WWW-Authenticate: Basic` |
//! | `GET /approvals` | | What waits for the decision of the account, each in the order of its end: `{"approvals":[…],"requests":[…]}`, with at most [`OWNER_PENDING_MAX`](rsauthnz::approval::OWNER_PENDING_MAX) items together. Each approval has the members of an operation of `POST /approvals/review`, and each request has the members of `POST /grant-requests/review` with no `"held"` |
//! | `POST /approvals/status` | JSON of an agent: `{"instance":…}` | `{"status":"pending"}`, `{"status":"approved"}`, or `{"status":"denied"}` with the `"reason"` of the owner if there is one, and `409` for an instance that ended. With the field `Prefer: wait=50`, the answer comes with the decision, or after that number of seconds, at most [`DECISION_WAIT_MAX`] ([`Routes::with_timer`]). The identity of the instance is a capability for its status |
//! | `POST /approvals/review` | `{"query":"?instance=…&instance=…"}`, the query of the approval page | The pending instances of one agent for their owner, at most [`PENDING_MAX`](rsauthnz::approval::PENDING_MAX): `{"agent","expires","set","operations","options"}`, with each operation `{"instance","audience","permissions","operation","expires"}` and its card data, and the request options of the passkey assertion over the challenge of the set |
//! | `POST /approvals/approve?set=…` | `credential.toJSON()` | `{"instances":[…]}` after the commit of the approval of the set of a review by the owner, with user verification: each approved instance |
//! | `POST /approvals/deny` | `{"set":…}`, or `{"set","reason"}` with a text of the owner for the agent | `{}` after the commit of the denial of the set of a review by the owner. Each new request of the agent refuses with `409` until the end of [`COOL_DOWN`](rsauthnz::approval::COOL_DOWN) |
//! | `POST /grant-requests` | JSON of an agent with no credential: `{"agent","key","deadline","permissions","reason","nonce","proof"}`, whose proof covers `approval::ask_statement` for the audience of the site | `{"request","expires","page"}` after the commit, with the address of the approval page for it. The request shares the slots, the denial, and the cool-down of `/approvals` |
//! | `POST /grant-requests/status` | JSON of an agent: `{"request":…}` | As `POST /approvals/status`, with `{"status":"granted"}` for an approval |
//! | `POST /grant-requests/review` | `{"request":…}` | `{"request","agent","name","reason","deadline","expires","permissions","allowance","held"}`: `"held"` lists the permissions that the owner holds now, the only ones that an approval grants. The approval keeps `"allowance"`, what the agent can give child agents now, or null |
//! | `POST /grant-requests/approve` | `{"request":…}`, or `{"request","deadline","permissions"}` for a narrower grant | The grant, as for `POST /grants`. Needs a fresh user verification |
//! | `POST /grant-requests/deny` | `{"request":…}`, or `{"request","reason"}` | `{}` after the commit of the denial |
//! | `GET /.well-known/oauth-authorization-server` and `GET /.well-known/oauth-protected-resource…` | | The metadata of the bridge |
//! | `GET /.well-known/jwks.json` | | The JWK set of the keys that sign the JWT access tokens and the security events ([`Auth::key_set`]) |
//! | `POST /access/v1/evaluation` and `POST /access/v1/evaluations` | The evaluation request of AuthZEN 1.0, with the secret of an enforcement point as a bearer token | `{"decision":…}`, or `{"evaluations":[{"decision":…}]}`: the decision of the authorization policy for each evaluation, at most [`EVALUATIONS_MAX`]. Needs [`Builder::enforcement`](rsauthnz::auth::Builder::enforcement) |
//! | `GET /.well-known/authzen-configuration` | | The metadata of the decision point of AuthZEN 1.0 |
//! | `GET /.well-known/ssf-configuration` | | The metadata of the transmitter of security events of the Shared Signals Framework 1.0. Needs [`Builder::events`](rsauthnz::auth::Builder::events) |
//! | `GET`, `POST`, `PATCH`, `PUT`, or `DELETE /ssf/stream` | The configuration of the framework, with the secret of a receiver as a bearer token | The stream of the receiver |
//! | `GET` or `POST /ssf/status` | `{"stream_id","status"}` with that secret | The status of the stream |
//! | `POST /ssf/verify` | `{"stream_id","state"}` with that secret | `204`. The stream gives a verification event |
//! | `POST /ssf/poll` | The poll request of RFC 8936 with that secret | `{"sets":{…},"moreAvailable":…}` at once ([`Auth::poll_events`]) |
//! | `GET /audit/receipt?txn=…` | | The receipt of the commit of a security event, as `application/cbor` ([`Auth::receipt`]), or `204` with `Retry-After` before the first checkpoint that covers it. `&size=…` as below. Needs [`Builder::receipts`](rsauthnz::auth::Builder::receipts) and the secret of an auditor as a bearer token |
//! | `GET /audit/checkpoint` | | The last checkpoint ([`Auth::checkpoint`]), with that secret. `?size=…`, the number of records of an earlier checkpoint, adds the proof that the log extends it |
//! | `GET /audit/keys` | | The `COSE_KeySet` of the keys that sign the checkpoints and the proofs of the activity ([`Auth::receipt_keys`]). Needs only [`Builder::issuer`](rsauthnz::auth::Builder::issuer) |
//!
//! Each other path gets `404` with no body. A browser change passes [`Site::check_change`] with at most [`BODY_BYTES_MAX`] bytes.
//! Back-channel logout needs a signed token and at most [`rsauthnz::oidc::LOGOUT_BYTES_MAX`] bytes. It ignores cookies.
//! A fresh user verification is a sign-in with user verification at most
//! [`FRESH_MAX`](rsauthnz::account::FRESH_MAX) ago. The session cookie is `__Host-session`. A refusal has the problem
//! response of its recovery ([`Problem`]): an overload gives `503`, and a session that does not serve clears its
//! cookie. The CLI routes need [`Builder::issuer`](rsauthnz::auth::Builder::issuer). A machine route of the CLI takes the body of
//! [`machine_cbor`](crate::machine_cbor) and no session. The agent routes need [`Builder::issuer`](rsauthnz::auth::Builder::issuer)
//! and [`Builder::authorization`](rsauthnz::auth::Builder::authorization), and the OAuth routes also
//! [`Builder::bridge`](rsauthnz::auth::Builder::bridge). A route of the application checks the request of an agent with
//! [`Routes::agent`] and the call of a CLI with [`Routes::cli`], and executes an operation that the owner limits with
//! [`Auth::execute`]. The application serves the pages
//! [`AGENT_PAGE`] and [`CONSENT_PAGE`], and the approval page
//! ([`Builder::approval_page`](rsauthnz::auth::Builder::approval_page)).

use core::pin::Pin;
use core::time::Duration;
use std::sync::Arc;

use http::header::{CACHE_CONTROL, HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use rsauthnz::account::{self, Account, Name};
use rsauthnz::auth::Auth;
use rsauthnz::auth::issuer::{LEAD_DEFAULT, Rotation};
use rsauthnz::client::Client;
use rsauthnz::evidence::Backup;
use rsauthnz::passkey::{self, Assertion};
use rsauthnz::recovery::Code;
use rsauthnz::session::assertion::Checked;
use rsauthnz::session::{self, Access, Identifier, Issued, Session};
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::{Key, Recovery};
use rscodec::base64::Profile::Url;
use rscodec::json::{self, Profile::Rfc8259, Slot};

mod activity;
mod agents;
mod approvals;
mod audit;
pub(crate) mod backend;
mod cli;
mod decisions;
mod events;
mod providers;

pub use self::activity::{PROOF_BYTES_MAX, proof_json};
pub use self::approvals::{DECISION_WAIT_MAX, DECISION_WAITS_MAX};
pub use self::backend::BACKEND_BYTES_MAX;
pub use self::decisions::{DECISION_METADATA, EVALUATION, EVALUATIONS, EVALUATIONS_MAX};
pub use self::events::TRANSMITTER_METADATA;

pub(crate) use agents::WEB_KEYS;
pub use agents::{AGENT_PAGE, CONSENT_PAGE, INTROSPECT, TOKEN};

use crate::response::{NO_STORE, Script};
use crate::{CookieName, Error, Problem, ProblemKind, Site, browser_components, browser_module, json as json_reply};

/// The most bytes of a request body: a registration response with an RSA key fits.
pub const BODY_BYTES_MAX: usize = 16 * 1024;

/// The session cookie of the route set: `__Host-session`.
pub const SESSION: CookieName = CookieName::new("session").expect("a token");

/// The most members of a JSON object of a route.
pub(crate) const MEMBERS_MAX: u32 = 16;

/// The limits of a JSON body of a route: one object of string members.
pub(crate) const FIELDS: json::Limits = json::Limits {
    input_bytes_max: 4 * 1024,
    depth_max: 1,
    string_bytes_max: 1024,
    members_max: MEMBERS_MAX,
    elements_max: 0,
    number_digits_max: 1,
};

/// The limits of a JSON answer of the site that a client reads: a credential is its longest string.
pub(crate) const ANSWER: json::Limits = json::Limits {
    input_bytes_max: 16 * 1024,
    string_bytes_max: 16 * 1024,
    number_digits_max: 20,
    ..FIELDS
};

/// The most bytes of a JSON answer. The longest one is a page of an export with 32 agents with 32 permissions each. With
/// the longest identifiers and units, it has about 11 MiB.
const REPLY_BYTES_MAX: usize = 16 * 1024 * 1024;

/// The name of the form of an export of an account.
const EXPORT_FORM: &str = "rsauthnz.account.export.1";

/// The answer of a route.
type Answer = Result<Response<Vec<u8>>, Problem>;

/// The route set of an [`Auth`] on `http` 1.x values. A clone serves the same `Auth`.
#[derive(Clone, Debug)]
pub struct Routes<S> {
    auth: Auth<S>,
    site: Site,
    timer: Option<Arc<approvals::Timer>>,
}

impl<S: Store + Journal + Clone> Routes<S> {
    /// The routes of `auth`, at the origin of its relying party, with cookies of `SameSite=Lax`.
    ///
    /// # Errors
    ///
    /// [`Error::Origin`] for an invalid site or a provider redirect outside `/provider/callback/{name}` on the site.
    pub fn new(auth: Auth<S>) -> Result<Self, Error> {
        let mut site = Site::new(auth.relying_party().origin())?;
        if let Some(resource) = auth.resource() {
            site = site.resource(&resource.uri);
        }
        providers::check_callbacks(&auth)?;
        Ok(Self {
            auth,
            site,
            timer: None,
        })
    }

    /// The routes with the site `site`, such as one with `SameSite=Strict` cookies.
    #[must_use]
    pub fn with_site(mut self, site: Site) -> Self {
        let metadata = self.site.metadata.take();
        self.site = Site { metadata, ..site };
        self
    }

    /// The `Auth` of the routes, for a route of the application.
    #[must_use]
    pub const fn auth(&self) -> &Auth<S> {
        &self.auth
    }

    /// The site of the routes.
    #[must_use]
    pub const fn site(&self) -> &Site {
        &self.site
    }

    /// The response to `request`, whose body the framework read within its body limit.
    ///
    /// Cost class: [`Mutate`](rsauthnz::limits::Class::Mutate). The operation of the route.
    pub async fn serve<B: AsRef<[u8]>>(&self, request: Request<B>) -> Response<Vec<u8>> {
        let get = request.method() == Method::GET;
        let served = match request.uri().path() {
            "/rsauthnz.js" if get => Ok(browser_module(&request)),
            "/rsauthnz-components.js" if get => Ok(browser_components(&request)),
            "/rsauthnz-provider.js" if get => {
                Ok(const { Script::new(include_str!("../browser/provider.js")) }.serve(&request))
            }
            "/rsauthnz-logout.js" if get => {
                Ok(const { Script::new(include_str!("../browser/logout.js")) }.serve(&request))
            }
            "/provider/logged-out" if get => Ok(providers::logged_out()),
            "/provider/sign-out" => boxed(|| self.provider_sign_out(&request)).await,
            "/provider/backchannel-logout" => return boxed(|| self.backchannel_logout(&request)).await,
            "/.well-known/openid-federation" if get => boxed(|| self.entity_configuration()).await,
            "/provider/sign-in"
            | "/provider/sign-up"
            | "/provider/link"
            | "/provider/connect"
            | "/provider/fedcm/options" => boxed(|| self.provider_start(&request)).await,
            "/provider/fedcm/finish" => boxed(|| self.fedcm_finish(&request)).await,
            "/provider/links" if get => boxed(|| self.provider_links(&request)).await,
            "/provider/unlink" => boxed(|| self.unlink_provider(&request)).await,
            path if path.starts_with(providers::CALLBACK) => boxed(|| self.provider_callback(&request)).await,
            path if path.starts_with(providers::API) => boxed(|| self.provider_api(&request)).await,
            "/sign-up/options" => boxed(|| self.sign_up_options(&request)).await,
            "/sign-up/finish" => boxed(|| self.sign_up(&request)).await,
            "/sign-in/options" => self.sign_in_options(&request),
            "/sign-in/finish" => boxed(|| self.sign_in(&request)).await,
            "/sign-out" => boxed(|| self.sign_out(&request)).await,
            "/session" if get => boxed(|| self.account(&request)).await,
            "/sessions" if get => boxed(|| self.sessions(&request)).await,
            "/sessions/revoke" => boxed(|| self.revoke(&request)).await,
            "/sessions/assertion" => boxed(|| self.refresh_assertion(&request)).await,
            "/backend" => boxed(|| self.backend(&request)).await,
            "/sessions/renew" => boxed(|| self.renew(&request)).await,
            "/account" if get => boxed(|| self.account_page(&request)).await,
            "/activity" if get => boxed(|| self.activity(&request)).await,
            "/activity/proof" => boxed(|| self.activity_proof(&request)).await,
            "/activity/check" => boxed(|| self.activity_check(&request)).await,
            "/passkeys/add/options" => boxed(|| self.add_passkey_options(&request)).await,
            "/passkeys/add/finish" => boxed(|| self.add_passkey(&request)).await,
            "/passkeys/rename" => boxed(|| self.rename_passkey(&request)).await,
            "/passkeys/remove" => boxed(|| self.remove_passkey(&request)).await,
            "/account/rename" => boxed(|| self.rename_account(&request)).await,
            "/account/export" => boxed(|| self.export_account(&request)).await,
            "/account/erase" => boxed(|| self.erase_account(&request)).await,
            "/invitations" => boxed(|| self.invite(&request)).await,
            "/issuer/rotate" => boxed(|| self.rotate_issuer(&request)).await,
            "/invitation/options" => boxed(|| self.activation_options(&request)).await,
            "/invitation/finish" => boxed(|| self.activate(&request)).await,
            "/recovery-code" => boxed(|| self.recovery_code(&request)).await,
            "/recover/options" => boxed(|| self.recovery_options(&request)).await,
            "/recover/finish" => boxed(|| self.recover(&request)).await,
            "/cli/request" => boxed(|| self.cli_request(&request)).await,
            "/cli/approve" => boxed(|| self.cli_approve(&request)).await,
            "/cli/decline" => boxed(|| self.cli_decline(&request)).await,
            "/cli/enroll" => boxed(|| self.cli_enroll(&request)).await,
            "/cli/poll" => boxed(|| self.cli_poll(&request)).await,
            "/cli/finish" => boxed(|| self.cli_finish(&request)).await,
            "/cli/credential" => boxed(|| self.cli_credential(&request)).await,
            "/cli/challenge" => boxed(|| self.cli_challenge(&request)).await,
            "/clis" if get => boxed(|| self.clis(&request)).await,
            "/clis/disconnect" => boxed(|| self.disconnect_cli(&request)).await,
            "/agents/enroll" => boxed(|| self.agent_enroll(&request)).await,
            "/agents/finish" => boxed(|| self.agent_finish(&request)).await,
            "/agents/offer" => boxed(|| self.agent_offer(&request)).await,
            "/agents/pair" => boxed(|| self.agent_pair(&request)).await,
            "/agents/paired" => boxed(|| self.agent_paired(&request)).await,
            "/agents/rotate" => boxed(|| self.agent_rotate(&request)).await,
            "/agents/web-key" => boxed(|| self.agent_web_key(&request)).await,
            "/agents/secret" => boxed(|| self.agent_secret(&request)).await,
            path if get && let Some(agent) = path.strip_prefix(WEB_KEYS) => boxed(|| self.agent_web_keys(agent)).await,
            "/agents/workload" => boxed(|| self.agent_workload(&request)).await,
            "/agents/child" => boxed(|| self.agent_child(&request)).await,
            "/agents/child/end" => boxed(|| self.agent_end_child(&request)).await,
            "/agents/credential" => boxed(|| self.agent_credential(&request)).await,
            "/agents/request" => boxed(|| self.agent_request(&request)).await,
            "/agents/approve" => boxed(|| self.agent_approve(&request)).await,
            "/agents/decline" => boxed(|| self.agent_decline(&request)).await,
            "/agents/revoke" => boxed(|| self.revoke_agent(&request)).await,
            "/agents/stop" => boxed(|| self.stop_agents(&request)).await,
            "/agents" if get => boxed(|| self.list_agents(&request)).await,
            "/grants" => boxed(|| self.grant(&request)).await,
            "/grants/revoke" => boxed(|| self.revoke_grant(&request)).await,
            "/grants/pending" if get => boxed(|| self.pending(&request)).await,
            "/oauth/authorization" => boxed(|| self.authorization(&request)).await,
            "/oauth/approve" => boxed(|| self.approve_client(&request)).await,
            "/oauth/deny" => boxed(|| self.deny_client(&request)).await,
            "/approvals" if get => boxed(|| self.approval_list(&request)).await,
            "/approvals/status" => boxed(|| self.instance_status(&request)).await,
            "/approvals/review" => boxed(|| self.approval_review(&request)).await,
            "/approvals/approve" => boxed(|| self.approval_approve(&request)).await,
            "/approvals/deny" => boxed(|| self.approval_deny(&request)).await,
            "/grant-requests" => boxed(|| self.grant_request(&request)).await,
            "/grant-requests/status" => boxed(|| self.grant_request_status(&request)).await,
            "/grant-requests/review" => boxed(|| self.grant_request_review(&request)).await,
            "/grant-requests/approve" => boxed(|| self.grant_request_approve(&request)).await,
            "/grant-requests/deny" => boxed(|| self.grant_request_deny(&request)).await,
            TOKEN => return boxed(|| self.token(&request)).await,
            INTROSPECT => return boxed(|| self.introspect(&request)).await,
            EVALUATION | EVALUATIONS => return boxed(|| self.evaluate(&request)).await,
            DECISION_METADATA if get => return self.decision_metadata(),
            TRANSMITTER_METADATA if get => self.transmitter_metadata(),
            path if path.starts_with(events::ENDPOINTS) => boxed(|| self.transmit(&request)).await,
            path if get && path.starts_with(audit::AUDIT) => boxed(|| self.audit(&request)).await,
            crate::bridge::SERVER_METADATA if get => self.server_metadata(),
            crate::bridge::KEY_SET if get => match boxed(|| self.auth.key_set()).await {
                Ok(keys) => Ok(json_reply(keys.into_bytes())),
                Err(error) => Err(error.into()),
            },
            path if get && agents::metadata_path(path) => self.resource_metadata(path),
            _ => return status(StatusCode::NOT_FOUND),
        };
        served.unwrap_or_else(|problem| problem.response(&self.site))
    }

    /// The session of `request` and its account, for a route of the application. A request with no session cookie
    /// gives [`Recovery::SignIn`]. A cookie that serves no session gives [`ProblemKind::SignedOut`], whose response also
    /// clears it.
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). The reads of [`Auth::session`], and its commit at the
    /// first use of a new cookie.
    ///
    /// # Errors
    ///
    /// The [`Problem`] of the refusal.
    pub fn session<B>(
        &self,
        request: &Request<B>,
    ) -> impl Future<Output = Result<(Access, Account), Problem>> + use<'_, S, B> {
        // The cookie is read first, so the future holds no part of the request. A handler can then await it with a
        // body that is not `Sync`, such as the body of axum, and stay `Send`.
        let identifier = identifier(request.headers());
        async move { self.auth.session(&identifier?).await.map_err(Problem::from) }
    }

    /// The checked assertion of the request of a browser with the fields `headers`, for a route of the application that
    /// needs no store read. An ended session serves here until the end of its last assertion. Call it before any effect
    /// of the request.
    ///
    /// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). The keys of [`Auth::assertion_keys`] and one MAC.
    ///
    /// # Errors
    ///
    /// The refusals of [`Site::assertion`].
    pub fn assertion(&self, headers: &HeaderMap) -> Result<Checked, Problem> {
        let now = self.auth.now();
        let keys = self.auth.assertion_keys(now).map_err(session::Error::Time)?;
        self.site.assertion(headers, &keys, now)
    }

    async fn sign_up_options<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [name] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["name"])?;
        let options = self.auth.sign_up_options(&Name::new(&name)?).await?;
        Ok(json_reply(options))
    }

    async fn sign_up<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let response = passkey::Response::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let response = response.with_client(client(request));
        self.auth.sign_up(&response).await?;
        Ok(done())
    }

    fn sign_in_options<B>(&self, request: &Request<B>) -> Answer {
        self.site.check_change(request)?;
        Ok(json_reply(self.auth.sign_in_options()?))
    }

    /// A sign-in, which replaces the session of the request.
    async fn sign_in<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let assertion = Assertion::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?.with_client(client(request));
        let replaces = self.session(request).await.ok().map(|(access, _)| access);
        let opened = self.auth.sign_in(assertion, replaces.as_ref()).await?;
        self.with_session(&opened.session)
    }

    async fn sign_out<B>(&self, request: &Request<B>) -> Answer {
        self.site.check_change(request)?;
        let (access, _) = self.session(request).await?;
        self.auth.sign_out(&access).await?;
        let mut response = done();
        self.site.clear_session(response.headers_mut(), SESSION);
        Ok(response)
    }

    async fn account<B>(&self, request: &Request<B>) -> Answer {
        let (access, account) = self.session(request).await?;
        reply(|place| {
            place.object(|object| {
                self.names(object, &account)?;
                self.due(object, &access)
            })
        })
    }

    /// The member `renew`, which asks the browser adapter to renew the session of `access`.
    fn due(&self, object: &mut json::Object<'_>, access: &Access) -> Result<(), json::Error> {
        object.member("renew").bool(access.renewal_due(self.auth.now()))
    }

    /// The members `rpId`, `userId`, `name`, and `displayName` of `account`.
    fn names(&self, object: &mut json::Object<'_>, account: &Account) -> Result<(), json::Error> {
        object.member("rpId").str(self.auth.relying_party().id())?;
        object.member("userId").base64url(&account.handle().to_bytes())?;
        object.member("name").str(account.name().as_str())?;
        object.member("displayName").str(account.display_name())
    }

    async fn sessions<B>(&self, request: &Request<B>) -> Answer {
        let after = after(request)?;
        let (access, _) = self.session(request).await?;
        let page = self.auth.list(&access, after.as_ref()).await?;
        reply(|place| {
            place.object(|object| {
                object
                    .member("sessions")
                    .array(|items| sessions(items, &page.sessions, &access))?;
                next(object, page.next.as_ref())
            })
        })
    }

    async fn revoke<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [session] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["key"])?;
        let session = key(&session)?;
        let (access, _) = self.session(request).await?;
        self.auth.revoke(&access, &session).await?;
        let mut response = done();
        if *access.session().key() == session {
            self.site.clear_session(response.headers_mut(), SESSION);
        }
        Ok(response)
    }

    async fn refresh_assertion<B>(&self, request: &Request<B>) -> Answer {
        self.site.check_change(request)?;
        let (access, assertion) = self.auth.refresh_assertion(&identifier(request.headers())?).await?;
        let mut response = reply(|place| place.object(|object| self.due(object, &access)))?;
        self.site
            .write_assertion(response.headers_mut(), Some(&assertion), self.auth.now());
        Ok(response)
    }

    async fn renew<B>(&self, request: &Request<B>) -> Answer {
        self.site.check_change(request)?;
        let (access, _) = self.session(request).await?;
        if !access.renewal_due(self.auth.now()) {
            return Ok(done());
        }
        let issued = self.auth.renew(&access).await?;
        self.with_session(&issued)
    }

    /// The account page: one session check, the passkeys, and the sessions.
    async fn account_page<B>(&self, request: &Request<B>) -> Answer {
        let (access, account) = self.session(request).await?;
        let passkeys = self.auth.passkeys(&account).await?;
        let page = self.auth.list(&access, None).await?;
        let retired = self.auth.retired().await?;
        reply(|place| {
            place.object(|object| {
                self.names(object, &account)?;
                self.due(object, &access)?;
                object.member("passkeys").array(|items| {
                    for passkey in &passkeys {
                        items.item().object(|item| {
                            self.passkey(item, passkey)?;
                            let algorithm = passkey.credential().algorithm();
                            item.member("retired").bool(!retired.accepts(algorithm))
                        })?;
                    }
                    Ok(())
                })?;
                object
                    .member("sessions")
                    .array(|items| sessions(items, &page.sessions, &access))?;
                next(object, page.next.as_ref())?;
                object.member("retired").array(|items| {
                    for retirement in retired.retirements() {
                        items.item().str(retirement.primitive.name())?;
                    }
                    Ok(())
                })
            })
        })
    }

    /// The members `id`, `name`, `provider`, `client`, `created`, `used`, and `synced` of `passkey`.
    fn passkey(&self, item: &mut json::Object<'_>, passkey: &account::Passkey) -> Result<(), json::Error> {
        let credential = passkey.credential();
        item.member("id").base64url(credential.id())?;
        item.member("name").str(credential.name())?;
        match self.auth.relying_party().provider(credential.aaguid()) {
            Some(provider) => item.member("provider").str(provider)?,
            None => item.member("provider").null()?,
        }
        item.member("client").str(&credential.client().to_string())?;
        item.member("created").u64(credential.created().as_secs())?;
        item.member("used").u64(credential.used().as_secs())?;
        item.member("synced").bool(credential.backup() == Backup::BackedUp)
    }

    async fn add_passkey_options<B>(&self, request: &Request<B>) -> Answer {
        self.site.check_change(request)?;
        let (access, account) = self.session(request).await?;
        let options = self.auth.add_passkey_options(&access, &account).await;
        Ok(json_reply(options?))
    }

    async fn add_passkey<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let response = passkey::Response::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let response = response.with_client(client(request));
        let (access, _) = self.session(request).await?;
        self.auth.add_passkey(&access, &response).await?;
        Ok(done())
    }

    async fn rename_passkey<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [id, name] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["id", "name"])?;
        let id = base64url(&id)?;
        let (access, account) = self.session(request).await?;
        let renamed = self.auth.rename_passkey(&access, &account, &id, &name).await;
        renamed?;
        Ok(done())
    }

    async fn remove_passkey<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [id] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["id"])?;
        let id = base64url(&id)?;
        let (access, account) = self.session(request).await?;
        self.auth.remove_passkey(&access, &account, &id).await?;
        let rp_id = self.auth.relying_party().id();
        reply(|place| place.object(|object| object.member("rpId").str(rp_id)))
    }

    async fn rename_account<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = self.site.json_change(request, BODY_BYTES_MAX)?;
        let [name, display_name] = fields(body, ["name", "displayName"])?;
        let name = Name::new(&name)?;
        let (access, account) = self.session(request).await?;
        let renamed = self.auth.rename_account(&access, &account, &name, &display_name).await;
        renamed?;
        let rp_id = self.auth.relying_party().id();
        reply(|place| {
            place.object(|object| {
                object.member("rpId").str(rp_id)?;
                object.member("userId").base64url(&account.handle().to_bytes())?;
                object.member("name").str(name.as_str())?;
                object.member("displayName").str(&display_name)
            })
        })
    }

    /// One page of the data of the account of the session, after the cursor of the body.
    async fn export_account<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [after] = optional_fields(self.site.json_change(request, BODY_BYTES_MAX)?, &FIELDS, ["after"])?;
        let after = after.map(|after| key(&after)).transpose()?;
        let (access, account) = self.session(request).await?;
        let export = self.auth.export_account(&access, &account, after.as_ref()).await;
        let export = export?;
        reply(|place| {
            place.object(|object| {
                object.member("form").str(EXPORT_FORM)?;
                object.member("accountId").str(&account.account().to_string())?;
                self.names(object, &account)?;
                object.member("passkeys").array(|items| {
                    let mut passkeys = export.passkeys.iter();
                    passkeys.try_for_each(|passkey| items.item().object(|item| self.passkey(item, passkey)))
                })?;
                object
                    .member("links")
                    .array(|items| providers::identities(items, &export.links))?;
                object
                    .member("clis")
                    .array(|items| cli::connected(items, &export.clis))?;
                object
                    .member("sessions")
                    .array(|items| sessions(items, &export.sessions, &access))?;
                object
                    .member("agents")
                    .array(|items| agents::listed(items, &export.agents))?;
                object
                    .member("activity")
                    .array(|items| activity::activity(items, &export.activity))?;
                next(object, export.next.as_ref())
            })
        })
    }

    /// The erasure of the account of the session, which the body names. So a page of an earlier session never erases the
    /// account of the current one.
    async fn erase_account<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [name] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["name"])?;
        let (access, account) = self.session(request).await?;
        (Name::new(&name)? == *account.name()).ok_or_else(refuse)?;
        let ack = self.auth.erase_account(&access, &account).await?;
        let rp_id = self.auth.relying_party().id();
        let mut response = agents::acked(&ack, |object| {
            object.member("rpId").str(rp_id)?;
            object.member("userId").base64url(&account.handle().to_bytes())
        })?;
        self.site.clear_session(response.headers_mut(), SESSION);
        Ok(response)
    }

    async fn invite<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [name] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["name"])?;
        let name = Name::new(&name)?;
        let (access, _) = self.session(request).await?;
        let invitation = self.auth.invite(&access, &name).await?;
        reply(|place| place.object(|object| object.member("invitation").str(invitation.as_str())))
    }

    async fn rotate_issuer<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = self.site.json_change(request, BODY_BYTES_MAX)?;
        let rotation = match &*fields(body, ["rotation"])?[0] {
            "routine" => Rotation::Routine { lead: LEAD_DEFAULT },
            "emergency" => {
                let [compromise] = fields(body, ["compromise"])?;
                let compromise = compromise.parse().map_err(|_| refuse())?;
                Rotation::Emergency {
                    compromise: Duration::from_secs(compromise),
                }
            }
            _ => return Err(refuse()),
        };
        let (access, _) = self.session(request).await?;
        self.auth.rotate_issuer(&access, rotation).await?;
        Ok(done())
    }

    async fn activation_options<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [value] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["invitation"])?;
        Ok(json_reply(self.auth.activation_options(&value).await?))
    }

    async fn activate<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let response = passkey::Response::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let response = response.with_client(client(request));
        self.auth.activate(&response).await?;
        Ok(done())
    }

    async fn recovery_code<B>(&self, request: &Request<B>) -> Answer {
        self.site.check_change(request)?;
        let (access, account) = self.session(request).await?;
        let code = self.auth.recovery_code(&access, &account).await?;
        reply(|place| place.object(|object| object.member("code").str(code.as_str())))
    }

    async fn recovery_options<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [name, code] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["name", "code"])?;
        let (name, code) = (Name::new(&name)?, Code::parse(code.as_bytes())?);
        let options = self.auth.recovery_options(&name, &code).await;
        Ok(json_reply(options?))
    }

    /// A recovery, which opens a new session.
    async fn recover<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let response = passkey::Response::parse(self.site.json_change(request, BODY_BYTES_MAX)?)?;
        let response = response.with_client(client(request));
        let opened = self.auth.recover(&response).await?;
        self.with_session(&opened.session)
    }

    /// The answer `{}` with the cookie of the session `issued`. A commit gave it, so a refused cookie gives
    /// [`Recovery::Lookup`]: the client loads the current state, and never sends the request again.
    fn with_session(&self, issued: &Issued) -> Answer {
        let mut response = done();
        self.site
            .set_session(
                response.headers_mut(),
                SESSION,
                issued.identifier(),
                issued.max_age(self.auth.now()),
            )
            .map_err(|error| Problem::new(ProblemKind::Recovery(Recovery::Lookup), error))?;
        self.site
            .write_assertion(response.headers_mut(), issued.assertion(), self.auth.now());
        Ok(response)
    }
}

/// The future of a route, in an allocation of its own. `start` makes it in the frame of this function, which ends before
/// the first poll. A debug build keeps the future of each arm of [`Routes::serve`] in the frame of that function. They
/// take 1.2 MiB with the memory binding, and the main thread of a Windows program has a stack of 1 MiB.
fn boxed<F: Future>(start: impl FnOnce() -> F) -> Pin<Box<F>> {
    Box::pin(start())
}

pub(crate) fn refuse() -> Problem {
    ProblemKind::Recovery(Recovery::Refuse).into()
}

/// The refusal of a value of the request that `error` finds not valid.
pub(crate) fn invalid(error: impl core::error::Error + Send + Sync + 'static) -> Problem {
    Problem::new(ProblemKind::Recovery(Recovery::Refuse), error)
}

/// The string members `names` of the JSON object `body`, in their order. A missing member refuses.
fn fields<const N: usize>(body: &[u8], names: [&str; N]) -> Result<[String; N], Problem> {
    fields_within(body, &FIELDS, names)
}

/// The string members `names` of the JSON object `body` within `limits`, in their order. A missing member refuses.
pub(crate) fn fields_within<const N: usize>(
    body: &[u8],
    limits: &json::Limits,
    names: [&str; N],
) -> Result<[String; N], Problem> {
    required(optional_fields(body, limits, names)?)
}

/// The string members `names` that the JSON object `body` has within `limits`, whose `members_max` is at most
/// [`MEMBERS_MAX`], in their order.
pub(crate) fn optional_fields<const N: usize>(
    body: &[u8],
    limits: &json::Limits,
    names: [&str; N],
) -> Result<[Option<String>; N], Problem> {
    assert!(limits.members_max <= MEMBERS_MAX, "the scratch holds each member");
    let mut scratch = [Slot::EMPTY; 1 + MEMBERS_MAX as usize];
    let found = json::read(body, limits, Rfc8259, &mut scratch, |reader| {
        texts(reader.value(), names, |_, value| value.skip())
    });
    found.map_err(invalid)
}

/// The string members `names` that the JSON object `body` has within `limits`, as in [`optional_fields`], and its member
/// `time`, in seconds since the Unix epoch.
pub(crate) fn timed<const N: usize>(
    body: &[u8],
    limits: &json::Limits,
    names: [&str; N],
    time: &str,
) -> Result<([Option<String>; N], Option<Duration>), Problem> {
    let (mut at, mut scratch) = (None, [Slot::EMPTY; 1 + MEMBERS_MAX as usize]);
    let found = json::read(body, limits, Rfc8259, &mut scratch, |reader| {
        texts(reader.value(), names, |name, value| {
            if *name != time {
                return value.skip();
            }
            at = Some(Duration::from_secs(value.number()?.to_u64()?));
            Ok(())
        })
    });
    Ok((found.map_err(invalid)?, at))
}

/// Each text of `found`. A missing one refuses.
fn required<const N: usize>(found: [Option<String>; N]) -> Result<[String; N], Problem> {
    found.iter().all(Option::is_some).ok_or_else(refuse)?;
    Ok(found.map(Option::unwrap_or_default))
}

/// The string members `names` of the object `value`, in their order. `other` reads each other member.
pub(crate) fn texts<'a, const N: usize>(
    value: json::Value<'_, 'a, '_>,
    names: [&str; N],
    other: impl FnMut(&json::Str<'a>, json::Value<'_, 'a, '_>) -> Result<(), json::Error>,
) -> Result<[Option<String>; N], json::Error> {
    members(value, names, |value| text(&value.str()?), other)
}

/// The members `names` of the object `value` that `read` gives, in their order. `other` reads each other member. A null
/// member is absent, so a page can send the grant of an answer back.
fn members<'a, T, const N: usize>(
    value: json::Value<'_, 'a, '_>,
    names: [&str; N],
    read: impl Fn(json::Value<'_, 'a, '_>) -> Result<T, json::Error>,
    mut other: impl FnMut(&json::Str<'a>, json::Value<'_, 'a, '_>) -> Result<(), json::Error>,
) -> Result<[Option<T>; N], json::Error> {
    let mut found = [const { None }; N];
    let mut members = value.members()?;
    while let Some((key, mut value)) = members.next()? {
        match names.iter().position(|name| key == *name) {
            _ if value.kind()? == json::Kind::Null => value.null()?,
            Some(at) => found[at] = Some(read(value)?),
            None => other(&key, value)?,
        }
    }
    Ok(found)
}

/// The string `text` with no escape.
fn text(text: &json::Str<'_>) -> Result<String, json::Error> {
    Ok(text.decode(&mut vec![0; text.len()])?.into())
}

/// The bytes of the base64url text `text`. Text that is not base64url refuses.
pub(crate) fn base64url(text: &str) -> Result<Vec<u8>, Problem> {
    let mut bytes = vec![0; Url.decoded_len(text.as_bytes()).map_err(invalid)?];
    Url.decode(text.as_bytes(), &mut bytes).map_err(invalid)?;
    Ok(bytes)
}

/// The key of the base64url text `text`.
fn key(text: &str) -> Result<Key, Problem> {
    Ok(Key::new(&base64url(text)?)?)
}

/// The session identifier in the cookie of a request with the fields `headers`. The answer to a request with no cookie
/// clears none, because another tab can sign in before the answer arrives.
fn identifier(headers: &HeaderMap) -> Result<Identifier, Problem> {
    let found = SESSION.session(headers);
    let found = found.map_err(|error| Problem::new(ProblemKind::SignedOut(SESSION), error))?;
    Ok(found.ok_or(ProblemKind::Recovery(Recovery::SignIn))?)
}

/// The value of the parameter `name`, such as `after=`, of the query of `uri`.
fn parameter<'a>(uri: &'a Uri, name: &str) -> Option<&'a str> {
    uri.query()?.split('&').find_map(|pair| pair.strip_prefix(name))
}

/// The cursor of the query `?after=…` of `request`, or `None` for the first page of a list.
fn after<B>(request: &Request<B>) -> Result<Option<Key>, Problem> {
    parameter(request.uri(), "after=").map(key).transpose()
}

/// The member `next` of a page of a list: the cursor of the page after it, or null.
fn next(object: &mut json::Object<'_>, next: Option<&Key>) -> Result<(), json::Error> {
    match next {
        Some(next) => object.member("next").base64url(next.as_bytes()),
        None => object.member("next").null(),
    }
}

/// The items of `sessions`, from the session of `access`: `{"key":…,"current":…,"client":…,"started":…,"used":…}`.
fn sessions(items: &mut json::Array<'_>, sessions: &[Session], access: &Access) -> Result<(), json::Error> {
    for session in sessions {
        items.item().object(|item| {
            item.member("key").base64url(session.key().as_bytes())?;
            item.member("current").bool(session.key() == access.session().key())?;
            item.member("client").str(&session.client().to_string())?;
            item.member("started").u64(session.started().as_secs())?;
            item.member("used").u64(session.issued().as_secs())
        })?;
    }
    Ok(())
}

/// The client label of the `User-Agent` field of `request`: [`Client::UNKNOWN`] for no field, or a field that names no
/// browser and no system of the set.
fn client<B>(request: &Request<B>) -> Client {
    request
        .headers()
        .get(http::header::USER_AGENT)
        .map_or(Client::UNKNOWN, |field| Client::from_user_agent(field.as_bytes()))
}

/// A response of `status` with no body. `401` asks for a bearer token.
fn status(status: StatusCode) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
    if status == StatusCode::UNAUTHORIZED {
        let challenge = HeaderValue::from_static("Bearer");
        response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
    }
    response
}

/// The answer `{}` of a change.
fn done() -> Response<Vec<u8>> {
    json_reply(b"{}".to_vec())
}

/// A JSON answer that `value` writes ([`written`]).
pub(crate) fn reply(value: impl Fn(json::Place<'_>) -> Result<(), json::Error>) -> Answer {
    written(value).map(json_reply)
}

/// The JSON that `value` writes. It writes again into a buffer of twice the size until the JSON fits [`REPLY_BYTES_MAX`]. A
/// route writes it after its commit, so a refused write gives [`Recovery::Lookup`].
fn written(value: impl Fn(json::Place<'_>) -> Result<(), json::Error>) -> Result<Vec<u8>, Problem> {
    let mut out = vec![0; 4 * 1024];
    loop {
        match json::write(&mut out, &value) {
            Ok(len) => {
                out.truncate(len);
                return Ok(out);
            }
            Err(error) if error.kind() == json::ErrorKind::Full && out.len() < REPLY_BYTES_MAX => {
                out = vec![0; 2 * out.len()];
            }
            Err(error) => return Err(Problem::new(ProblemKind::Recovery(Recovery::Lookup), error)),
        }
    }
}
