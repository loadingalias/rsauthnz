//! The CLI routes of the route set. The browser routes take a JSON body and the session of the person. The machine
//! routes take a CBOR array from the CLI, with no session and no field that a browser sends ([`machine_cbor`]).

use http::Request;
use rsauthnz::account::Account;
use rsauthnz::agent::{DeviceCode, Loopback, RedirectCode, UserCode};
use rsauthnz::cbor::{self, Value};
use rsauthnz::cli::{Call, Challenge};
use rsauthnz::credential::Serial;
use rsauthnz::id::{Human, Id};
use rsauthnz::limits::Limits;
use rsauthnz::local::Admitted;
use rsauthnz::local::enroll::{CliId, Device};
use rsauthnz::session::Access;
use rsauthnz::store::driver::Stamp;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::{OperationId, Recovery};
use rscodec::json;

use super::{Answer, BODY_BYTES_MAX, Routes, base64url, done, fields, refuse, reply};
use crate::response::cbor as cbor_reply;
use crate::{Problem, machine_cbor};

impl<S: Store + Journal + Clone> Routes<S> {
    /// The admission of a call of a CLI, for a route of the application, with the input of the call. The body is the
    /// CBOR array `[credential, proof, challenge, operation, input]`, with an input of any form. The proof signs the
    /// request `[path, input]` ([`Call::new`]), with the path of this route, so it refuses at each other route. The
    /// commit of the admission consumes the challenge, so a call runs once.
    ///
    /// Give [`Admitted::next`] in the answer: it is the challenge of the next call of the CLI.
    ///
    /// Cost class: [`Mutate`](rsauthnz::limits::Class::Mutate). The call of [`Auth::admit_cli`].
    ///
    /// # Errors
    ///
    /// The [`Problem`] of the refusal.
    ///
    /// [`Auth::admit_cli`]: rsauthnz::auth::Auth::admit_cli
    pub async fn cli<'r, B: AsRef<[u8]>>(&self, request: &'r Request<B>) -> Result<(Admitted, Value<'r>), Problem> {
        let [
            Value::Bytes(credential),
            Value::Bytes(proof),
            Value::Bytes(challenge),
            Value::Bytes(operation),
            value,
        ] = input(request)?
        else {
            return Err(refuse());
        };
        let challenge = Challenge::from_bytes(challenge.try_into().map_err(|_| refuse())?);
        let signed = Value::Array(vec![Value::Text(request.uri().path()), value.clone()]);
        let call = Call::new(challenge, OperationId::new(operation)?, &signed, Limits::default())?;
        Ok((self.auth.admit_cli(credential, proof, &call).await?, value))
    }

    /// The CLI request of a user code, for the review of the account of the session.
    pub(super) async fn cli_request<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [code] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["code"])?;
        let code = UserCode::parse(&code)?;
        let (access, account) = self.cli_session(request).await?;
        let shown = self.auth.cli_request(&access, &code).await?;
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

    /// The approval of a CLI request by the account that the person reviewed (`accountId`), so a change of the session
    /// between the review and the approval refuses.
    pub(super) async fn cli_approve<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let body = self.site.json_change(request, BODY_BYTES_MAX)?;
        let [code, reviewed] = fields(body, ["code", "accountId"])?;
        let code = UserCode::parse(&code)?;
        let (access, account) = self.cli_session(request).await?;
        (account.account().to_string() == *reviewed).ok_or(Problem::Recovery(Recovery::Restart))?;
        match self.auth.cli_approve(&access, &code).await? {
            None => Ok(done()),
            Some(redirect) => reply(|place| place.object(|out| out.member("redirect").str(&redirect))),
        }
    }

    /// The end of a CLI request by a person who does not want it.
    pub(super) async fn cli_decline<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [code] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["code"])?;
        let code = UserCode::parse(&code)?;
        let (access, _) = self.cli_session(request).await?;
        self.auth.cli_decline(&access, &code).await?;
        Ok(done())
    }

    /// A new CLI request: `[name, holder, loopback or null]` gives `[user code, device code]`.
    pub(super) async fn cli_enroll<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [Value::Text(name), Value::Bytes(holder), loopback] = input(request)? else {
            return Err(refuse());
        };
        let loopback = match loopback {
            Value::Null => None,
            Value::Text(text) => Some(Loopback::parse(text)?),
            _ => return Err(refuse()),
        };
        let holder = holder.try_into().map_err(|_| refuse())?;
        let enrolled = self.auth.cli_enroll(holder, name, loopback.as_ref()).await;
        let (code, device) = enrolled?;
        output(&Value::Array(vec![Value::Text(&code.text()), Value::Bytes(&device)]))
    }

    /// The state of a CLI request: `[user code, device code, redirect code or null]` gives null while it waits, or
    /// `[account, serial, account name]` after the approval.
    pub(super) async fn cli_poll<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [Value::Text(code), Value::Bytes(secret), redirect_code] = input(request)? else {
            return Err(refuse());
        };
        let (code, secret, redirect_code) = (UserCode::parse(code)?, device(secret)?, redirect(&redirect_code)?);
        let polled = self.auth.cli_poll(&code, &secret, redirect_code.as_ref()).await;
        match polled? {
            None => output(&Value::Null),
            Some((id, account)) => output(&Value::Array(vec![
                id.account.to_cbor(),
                id.serial.0.to_cbor(),
                Value::Text(account.name().as_str()),
            ])),
        }
    }

    /// The finish of an approved CLI request: `[user code, device code, account, redirect code or null]` gives the
    /// credential of the CLI, after its commit.
    pub(super) async fn cli_finish<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [Value::Text(code), Value::Bytes(secret), account, redirect_code] = input(request)? else {
            return Err(refuse());
        };
        let account = Id::<Human>::from_cbor(&account)?;
        let (code, secret, redirect_code) = (UserCode::parse(code)?, device(secret)?, redirect(&redirect_code)?);
        let finished = self
            .auth
            .cli_finish(&code, &secret, redirect_code.as_ref(), &account)
            .await;
        output(&Value::Bytes(&finished?))
    }

    /// A new credential of a bound CLI: `[account, serial, holder]` gives the credential.
    pub(super) async fn cli_credential<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [account, serial, Value::Bytes(holder)] = input(request)? else {
            return Err(refuse());
        };
        let (id, holder) = (identity(&account, &serial)?, holder.try_into().map_err(|_| refuse())?);
        let credential = self.auth.cli_credential(&id, holder).await?;
        output(&Value::Bytes(&credential))
    }

    /// The challenge of the next call of a bound CLI: `[account, serial, holder]` gives the challenge.
    pub(super) async fn cli_challenge<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [account, serial, Value::Bytes(holder)] = input(request)? else {
            return Err(refuse());
        };
        let (id, holder) = (identity(&account, &serial)?, holder.try_into().map_err(|_| refuse())?);
        let challenge = self.auth.cli_challenge(&id, holder).await?;
        output(&Value::Bytes(&challenge))
    }

    /// The connected CLIs of the account of the session.
    pub(super) async fn clis<B>(&self, request: &Request<B>) -> Answer {
        let (access, _) = self.session(request).await?;
        let devices = self.auth.clis(&access).await?;
        reply(|place| place.object(|out| out.member("clis").array(|items| connected(items, &devices))))
    }

    /// The end of one CLI of the account of the session, after a fresh user verification.
    pub(super) async fn disconnect_cli<B: AsRef<[u8]>>(&self, request: &Request<B>) -> Answer {
        let [serial] = fields(self.site.json_change(request, BODY_BYTES_MAX)?, ["serial"])?;
        let serial = Serial(Stamp::from_bytes(&base64url(&serial)?).ok_or_else(refuse)?);
        let (access, _) = self.session(request).await?;
        self.auth.disconnect_cli(&access, serial).await?;
        Ok(done())
    }

    /// The session of a browser route of the CLI. A request with no session asks for a sign-in.
    async fn cli_session<B>(&self, request: &Request<B>) -> Result<(Access, Account), Problem> {
        self.session(request).await.map_err(|error| match error {
            Problem::SignedOut(_) | Problem::Recovery(Recovery::Refuse) => Problem::Recovery(Recovery::Verify),
            other => other,
        })
    }
}

/// The items of `devices`: `{"serial":…,"name":…,"fingerprint":…,"expires":…}`.
pub(super) fn connected(items: &mut json::Array<'_>, devices: &[Device]) -> Result<(), json::Error> {
    for device in devices {
        items.item().object(|item| {
            item.member("serial").base64url(&device.serial.0.to_bytes())?;
            item.member("name").str(&device.name)?;
            item.member("fingerprint").base64url(&device.fingerprint)?;
            item.member("expires").u64(device.expires.as_secs())
        })?;
    }
    Ok(())
}

/// The `N` values of the CBOR array of the body of `request` from a machine client, such as a CLI or a backend.
pub(super) fn input<const N: usize, B: AsRef<[u8]>>(request: &Request<B>) -> Result<[Value<'_>; N], Problem> {
    let body = machine_cbor(request, BODY_BYTES_MAX)?;
    let mut limits = Limits::default();
    limits.bytes = BODY_BYTES_MAX;
    let Value::Array(values) = cbor::decode(body, limits).map_err(|_| refuse())? else {
        return Err(refuse());
    };
    values.try_into().map_err(|_| refuse())
}

/// The CBOR answer `value`. A route writes it after its commit, so a refused encode gives [`Recovery::Lookup`].
pub(super) fn output(value: &Value<'_>) -> Answer {
    let body = cbor::encode(value, Limits::default()).map_err(|_| Problem::Recovery(Recovery::Lookup))?;
    Ok(cbor_reply(body))
}

fn device(bytes: &[u8]) -> Result<DeviceCode, Problem> {
    Ok(DeviceCode::from_bytes(bytes.try_into().map_err(|_| refuse())?))
}

/// The redirect code of a loopback request, or null.
fn redirect(value: &Value<'_>) -> Result<Option<RedirectCode>, Problem> {
    match value {
        Value::Null => Ok(None),
        Value::Bytes(bytes) => Ok(Some(RedirectCode::from_bytes(
            (*bytes).try_into().map_err(|_| refuse())?,
        ))),
        _ => Err(refuse()),
    }
}

fn identity(account: &Value<'_>, serial: &Value<'_>) -> Result<CliId, Problem> {
    Ok(CliId {
        account: Id::<Human>::from_cbor(account)?,
        serial: Serial(Stamp::from_cbor(serial).ok_or_else(refuse)?),
    })
}
