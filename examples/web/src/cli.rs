//! The status call of a CLI: a route of the application that only a bound CLI can call. The route set of the `Auth`
//! serves the approval and the credentials of a CLI. Each call carries the credential of the CLI and a proof over a
//! one-use challenge.

use axum::body::Bytes;
use http::{Request, Response, header};
use rsauthnz::cbor::{self, Value};
use rsauthnz::cli::{Call, Challenge};
use rsauthnz::limits::Limits;
use rsauthnz::local::Holder;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::{OperationId, Recovery};
use rsauthnz_http::routes::problem;
use rsauthnz_http::{Problem, machine_cbor};

use super::{App, BODY_BYTES_MAX};

const REFUSE: Problem = Problem::Recovery(Recovery::Refuse);

impl<S: Store + Journal + Clone + Send + Sync + 'static> App<S> {
    /// The status call: `[credential, proof, challenge, operation]` gives the account of the CLI, after the commit that
    /// consumes the challenge.
    pub(super) async fn cli_status(&self, request: &Request<Bytes>) -> Result<Response<Vec<u8>>, Problem> {
        let mut limits = Limits::default();
        limits.bytes = BODY_BYTES_MAX;
        let body = machine_cbor(request, BODY_BYTES_MAX)?;
        let Value::Array(values) = cbor::decode(body, limits).map_err(|_| REFUSE)? else {
            return Err(REFUSE);
        };
        let [
            Value::Bytes(credential),
            Value::Bytes(proof),
            Value::Bytes(challenge),
            Value::Bytes(operation),
        ] = values.as_slice()
        else {
            return Err(REFUSE);
        };
        let challenge = Challenge::from_bytes((*challenge).try_into().map_err(|_| REFUSE)?);
        let call = Call::new(
            challenge,
            OperationId::new(operation)?,
            &Value::Text("status"),
            Limits::default(),
        )
        .map_err(|_| REFUSE)?;
        let admitted = self.auth().admit_cli(credential, proof, &call).await.map_err(problem)?;
        (admitted.holder() == Holder::Account).ok_or(REFUSE)?;
        let body = cbor::encode(&admitted.subject().to_cbor(), Limits::default()).map_err(|_| REFUSE)?;
        Response::builder()
            .header(header::CONTENT_TYPE, "application/cbor")
            .header(header::CACHE_CONTROL, "no-store")
            .body(body)
            .map_err(|_| Problem::Recovery(Recovery::Lookup))
    }
}
