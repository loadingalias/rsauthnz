//! The browser consents with a passkey session. The CLI uses its device code for enrollment and signs its status call.

use axum::body::Bytes;
use http::{Method, Request, Response, header};
use rsauthnz::account::{FRESH_MAX, Fresh};
use rsauthnz::agent::{DeviceCode, Loopback, RedirectCode, UserCode};
use rsauthnz::cbor::{self, Value};
use rsauthnz::cli::{Call, Challenge};
use rsauthnz::credential::Serial;
use rsauthnz::custody::Custody;
use rsauthnz::id::{Human, Id};
use rsauthnz::limits::Limits;
use rsauthnz::local::{
    Holder, Offer,
    enroll::{CliId, Status},
};
use rsauthnz::store::driver::Plan;
use rsauthnz::transition::{OperationId, Outcome, Recovery};
use rsauthnz_http::{Problem, Refusal};
use rscrypto::ChaCha20Rng;

use rsauthnz::store::{Journal, Store};
use rsauthnz_http::routes::problem;

use super::{App, BODY_BYTES_MAX, fields, reply};

const REFUSE: Problem = Problem::Recovery(Recovery::Refuse);
/// The answer to a wrong user code and to a check that did not commit: the human gives the code again.
const AGAIN: Problem = Problem::Recovery(Recovery::Restart);
type Reply = Result<Response<Vec<u8>>, Problem>;

/// The machine routes take bounded CBOR by POST. Only the browser routes use a session.
fn input<const N: usize>(request: &Request<Bytes>) -> Result<[Value<'_>; N], Problem> {
    if request.method() != Method::POST {
        return Err(Refusal::Method.into());
    }
    let headers = request.headers();
    if headers.contains_key(header::ORIGIN)
        || headers.contains_key("sec-fetch-site")
        || headers.contains_key(header::COOKIE)
    {
        return Err(Refusal::Origin.into());
    }
    if headers.get(header::CONTENT_TYPE).map(http::HeaderValue::as_bytes) != Some(b"application/cbor") {
        return Err(Refusal::ContentType.into());
    }
    let mut limits = Limits::default();
    limits.bytes = BODY_BYTES_MAX;
    let Value::Array(values) = cbor::decode(request.body(), limits).map_err(|_| REFUSE)? else {
        return Err(REFUSE);
    };
    values.try_into().map_err(|_| REFUSE)
}

fn output(value: &Value<'_>) -> Reply {
    let body = cbor::encode(value, Limits::default()).map_err(|_| Problem::Recovery(Recovery::Lookup))?;
    Response::builder()
        .header(header::CONTENT_TYPE, "application/cbor")
        .header(header::CACHE_CONTROL, "no-store")
        .body(body)
        .map_err(|_| Problem::Recovery(Recovery::Lookup))
}

fn device(bytes: &[u8]) -> Result<DeviceCode, Problem> {
    Ok(DeviceCode::from_bytes(bytes.try_into().map_err(|_| REFUSE)?))
}

/// The redirect code of a loopback request, or null.
fn redirect(value: &Value<'_>) -> Result<Option<RedirectCode>, Problem> {
    match value {
        Value::Null => Ok(None),
        Value::Bytes(bytes) => Ok(Some(RedirectCode::from_bytes((*bytes).try_into().map_err(|_| REFUSE)?))),
        _ => Err(REFUSE),
    }
}

fn identity(account: &Value<'_>, serial: u64) -> Result<CliId, Problem> {
    Ok(CliId {
        account: Id::<Human>::from_cbor(account).map_err(|_| REFUSE)?,
        serial: Serial(serial),
    })
}

fn operation(random: &mut ChaCha20Rng) -> Result<OperationId, Problem> {
    let mut bytes = [0; 32];
    random.fill_bytes(&mut bytes);
    Ok(OperationId::new(&bytes)?)
}

fn sign(issuer: &super::keys::Keys, message: &[u8], random: &mut ChaCha20Rng) -> Result<Vec<u8>, Problem> {
    issuer
        .custody
        .sign(&issuer.handle, issuer.handle.algorithm(), message, random)
        .map_err(|_| REFUSE)
}

impl<S: Store + Journal + Clone + Send + Sync + 'static> App<S> {
    /// The session of `request`. A request with no session asks for a sign-in.
    async fn cli_access(
        &self,
        request: &Request<Bytes>,
    ) -> Result<(rsauthnz::session::Access, super::Account), Problem> {
        self.access(request).await.map_err(|error| match error {
            Problem::SignedOut(_) | Problem::Recovery(Recovery::Refuse) => Problem::Recovery(Recovery::Verify),
            other => other,
        })
    }

    pub(super) async fn cli_request(&self, request: &Request<Bytes>) -> Reply {
        let [code] = fields(self.routes.site().json_change(request, BODY_BYTES_MAX)?, ["code"])?;
        let code = UserCode::parse(&code)?;
        let (access, account) = self.cli_access(request).await?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, _, random) = slot.parts();
        let (proposal, plan, checked) = self.cli.request(store, &access, &code, now, random).await?;
        let receipt = self.commit(&mut slot, (proposal, plan), now).await?;
        let shown = checked.release(&Outcome::Accepted(receipt)).ok_or(AGAIN)?;
        reply(|place| {
            place.object(|out| {
                out.member("name").str(&shown.name)?;
                out.member("account").str(account.name().as_str())?;
                out.member("accountId").str(&account.account().to_string())?;
                out.member("fingerprint").base64url(&shown.fingerprint)?;
                out.member("loopback").bool(shown.loopback.is_some())?;
                out.member("approved").bool(shown.approved)
            })
        })
    }

    pub(super) async fn cli_approve(&self, request: &Request<Bytes>) -> Reply {
        let [code, reviewed] = fields(
            self.routes.site().json_change(request, BODY_BYTES_MAX)?,
            ["code", "accountId"],
        )?;
        let code = UserCode::parse(&code)?;
        let (access, account) = self.cli_access(request).await?;
        (account.account().to_string() == reviewed).ok_or(Problem::Recovery(Recovery::Restart))?;
        let now = self.auth().now();
        let fresh = Fresh::check(&access, FRESH_MAX, now)?;
        let mut slot = self.slot().await?;
        let (store, driver, random) = slot.parts();
        let serial = Serial(driver.allocate()?);
        let (proposal, plan, checked) = self.cli.approve(store, &fresh, &code, serial, now, random).await?;
        let outcome = Outcome::Accepted(self.commit(&mut slot, (proposal, plan), now).await?);
        let loopback = checked.release(&outcome).ok_or(AGAIN)?;
        let (Some(loopback), Outcome::Accepted(receipt)) = (loopback, &outcome) else {
            return Ok(rsauthnz_http::json(b"{}".to_vec()));
        };
        // The receipt gives the redirect code, and the page sends the browser to the listener of the CLI with it.
        let code = receipt.artifact().and_then(|code| code.try_into().ok());
        let code = RedirectCode::from_bytes(code.ok_or(Problem::Recovery(Recovery::Lookup))?);
        reply(|place| place.object(|out| out.member("redirect").str(&loopback.redirect(&code))))
    }

    pub(super) async fn cli_enroll(&self, request: &Request<Bytes>) -> Reply {
        let [Value::Text(name), Value::Bytes(holder), loopback] = input(request)? else {
            return Err(REFUSE);
        };
        let loopback = match loopback {
            Value::Null => None,
            Value::Text(text) => Some(Loopback::parse(text)?),
            _ => return Err(REFUSE),
        };
        let holder = holder.try_into().map_err(|_| REFUSE)?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (_, _, random) = slot.parts();
        let (proposal, plan, code) = self.cli.enroll(holder, name, loopback.as_ref(), now, random)?;
        let device = self.artifact(&mut slot, (proposal, plan), now).await?;
        output(&Value::Array(vec![Value::Text(&code.text()), Value::Bytes(&device)]))
    }

    pub(super) async fn cli_poll(&self, request: &Request<Bytes>) -> Reply {
        let [Value::Text(code), Value::Bytes(secret), redirect_code] = input(request)? else {
            return Err(REFUSE);
        };
        let (code, secret, redirect_code) = (UserCode::parse(code)?, device(secret)?, redirect(&redirect_code)?);
        let auth = self.auth();
        let mut store = auth.store();
        let status = self
            .cli
            .poll(&mut store, &code, &secret, redirect_code.as_ref(), auth.now())
            .await?;
        match status {
            Status::Waiting => output(&Value::Null),
            Status::Approved(id) => {
                let account = auth
                    .relying_party()
                    .account(&mut store, &id.account)
                    .await?
                    .ok_or(REFUSE)?;
                output(&Value::Array(vec![
                    id.account.to_cbor(),
                    Value::Unsigned(id.serial.0),
                    Value::Text(account.name().as_str()),
                ]))
            }
        }
    }

    pub(super) async fn cli_finish(&self, request: &Request<Bytes>) -> Reply {
        let [Value::Text(code), Value::Bytes(secret), account, redirect_code] = input(request)? else {
            return Err(REFUSE);
        };
        let account = Id::from_cbor(&account).map_err(|_| REFUSE)?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, _, random) = slot.parts();
        let draft = self
            .cli
            .finish(
                store,
                &UserCode::parse(code)?,
                &device(secret)?,
                redirect(&redirect_code)?.as_ref(),
                &account,
                now,
            )
            .await?;
        let sig = sign(&self.issuer, &draft.to_be_signed(), random)?;
        let proposal = draft.finish(&sig, operation(random)?)?;
        let receipt = self.commit(&mut slot, proposal, now).await?;
        output(&Value::Bytes(
            receipt.artifact().ok_or(Problem::Recovery(Recovery::Lookup))?,
        ))
    }

    pub(super) async fn cli_credential(&self, request: &Request<Bytes>) -> Reply {
        let [account, Value::Unsigned(serial), Value::Bytes(holder)] = input(request)? else {
            return Err(REFUSE);
        };
        let id = identity(&account, serial)?;
        let auth = self.auth();
        let holder = holder.try_into().map_err(|_| REFUSE)?;
        let draft = self
            .cli
            .account_credential(&mut auth.store(), &id, holder, auth.now())
            .await?;
        let signature = sign(
            &self.issuer,
            &draft.to_be_signed(),
            &mut auth.random().map_err(problem)?,
        )?;
        output(&Value::Bytes(&draft.finish(&signature)?))
    }

    pub(super) async fn cli_challenge(&self, request: &Request<Bytes>) -> Reply {
        let [account, Value::Unsigned(serial), Value::Bytes(holder)] = input(request)? else {
            return Err(REFUSE);
        };
        let id = identity(&account, serial)?;
        let holder = holder.try_into().map_err(|_| REFUSE)?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, _, random) = slot.parts();
        let op = operation(random)?;
        let offer = self.cli.account_challenge(store, &id, holder, now, random, op).await?;
        match offer {
            Offer::Open(challenge) => output(&Value::Bytes(&challenge.to_bytes())),
            Offer::New(proposal, plan) => {
                output(&Value::Bytes(&self.artifact(&mut slot, (proposal, plan), now).await?))
            }
        }
    }

    pub(super) async fn cli_status(&self, request: &Request<Bytes>) -> Reply {
        let [
            Value::Bytes(credential),
            Value::Bytes(proof),
            Value::Bytes(challenge),
            Value::Bytes(op),
        ] = input(request)?
        else {
            return Err(REFUSE);
        };
        let challenge = Challenge::from_bytes(challenge.try_into().map_err(|_| REFUSE)?);
        let call = Call::new(
            challenge,
            OperationId::new(op)?,
            &Value::Text("status"),
            Limits::default(),
        )
        .map_err(|_| REFUSE)?;
        let now = self.auth().now();
        let mut slot = self.slot().await?;
        let (store, _, random) = slot.parts();
        let (proposal, admission) = self.cli.admit(store, credential, proof, &call, now, random).await?;
        let receipt = self.commit(&mut slot, (proposal, Plan::default()), now).await?;
        let admitted = admission.release(&Outcome::Accepted(receipt)).ok_or(REFUSE)?;
        if admitted.holder() != Holder::Account {
            return Err(REFUSE);
        }
        output(&admitted.subject().to_cbor())
    }
}
