//! The clinical assistant: an OAuth client of the bearer bridge, as an MCP client is. It enrolls no key. The nurse
//! approves it on the consent page for one ward until a deadline, and it reads the chart with the access token.
//!
//! The assistant uses the authorization code flow with PKCE (`S256`) and a loopback redirect, as RFC 8252 gives for a
//! native application. It checks the `state` and the issuer (`iss`, RFC 9207) of the redirect before it exchanges
//! the code.

use core::fmt;

use http::{Method, Request, StatusCode, header};
use rsauthnz::agent::ENROLLMENT_LIFETIME;
use rsauthnz_http::client::Listener;
use rscodec::base64::Profile::Url;
use rscrypto::{ChaCha20Rng, Sha256};

use super::agent::{self, Connection};
use super::site::{ASSISTANT, CHART};
use super::{Error, ORIGIN, strings};

/// The scope that names [`CHART_READ`](super::CHART_READ) at the bridge.
const SCOPE: &str = "chart.read";

/// The percent-encoding of `text` for a query or a form: each byte other than a letter, a digit, `-`, `.`, `_`, and
/// `~` becomes `%XX`.
#[must_use]
pub fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

/// The base64url text of `bytes`.
fn base64url(bytes: &[u8]) -> Result<String, Error> {
    let mut out = vec![0; Url.encoded_len(bytes.len()).ok_or("a value that is too long")?];
    let len = Url.encode(bytes, &mut out)?.len();
    out.truncate(len);
    Ok(String::from_utf8(out)?)
}

/// 32 random bytes of `random` as base64url.
fn random_text(random: &mut ChaCha20Rng) -> Result<String, Error> {
    let mut bytes = [0; 32];
    random.fill_bytes(&mut bytes);
    base64url(&bytes)
}

/// An authorization request that waits for the consent of the nurse.
pub struct Authorization {
    url: String,
    verifier: String,
    state: String,
    listener: Listener,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl Authorization {
    /// A new request for [`CHART_READ`](super::CHART_READ), with a loopback listener for the redirect.
    ///
    /// # Errors
    ///
    /// The error of the listener.
    pub fn start(random: &mut ChaCha20Rng) -> Result<Self, Error> {
        let listener = Listener::bind()?;
        let (verifier, state) = (random_text(random)?, random_text(random)?);
        let challenge = base64url(&Sha256::digest(verifier.as_bytes()))?;
        let url = format!(
            "{ORIGIN}/oauth/authorize?response_type=code&client_id={ASSISTANT}&redirect_uri={}&state={state}\
             &code_challenge={challenge}&code_challenge_method=S256&resource={}&scope={SCOPE}",
            encode(listener.address()),
            encode(&format!("{ORIGIN}{CHART}")),
        );
        Ok(Self {
            url,
            verifier,
            state,
            listener,
        })
    }

    /// The address of the consent page. Open it in the browser of the nurse.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Waits for the redirect of the consent, and exchanges its code for an access token.
    ///
    /// # Errors
    ///
    /// A redirect with another `state` or issuer, a declined consent, and the errors of the token endpoint.
    pub async fn finish(self, connection: &Connection) -> Result<String, Error> {
        let (redirect, listener) = (encode(self.listener.address()), self.listener);
        let query = tokio::task::spawn_blocking(move || listener.receive(ENROLLMENT_LIFETIME)).await??;
        (parameter(&query, "state") == Some(&self.state)).ok_or("the redirect has another state")?;
        (parameter(&query, "iss") == Some(&encode(ORIGIN))).ok_or("the redirect comes from another issuer")?;
        let code = parameter(&query, "code").ok_or("the nurse declined the assistant")?;
        let form = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={ASSISTANT}&code_verifier={}\
             &resource={}",
            redirect,
            self.verifier,
            encode(&format!("{ORIGIN}{CHART}")),
        );
        let request = Request::post(format!("{ORIGIN}/oauth/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form.into_bytes())?;
        let answer = connection.send(request).await?;
        let (status, answer) = (answer.status(), answer.body());
        if status != StatusCode::OK {
            let answer = String::from_utf8_lossy(answer);
            return Err(format!("the token endpoint refused ({status}): {answer}").into());
        }
        let [token] = strings(answer, ["access_token"]).ok_or("the answer has no access token")?;
        Ok(token)
    }
}

/// The value of the parameter `name` of the query `query`, with no percent-decoding.
fn parameter<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

/// The chart of `ward` with the access token `token`: the status and the JSON of the answer.
///
/// # Errors
///
/// The errors of the connection.
pub async fn chart(connection: &Connection, token: &str, ward: &str) -> Result<(StatusCode, String), Error> {
    let mut request = agent::request(Method::GET, &format!("{CHART}?ward={ward}"), Vec::new())?;
    let bearer = format!("Bearer {token}").parse()?;
    request.headers_mut().insert(header::AUTHORIZATION, bearer);
    let answer = connection.send(request).await?;
    Ok((answer.status(), String::from_utf8(answer.into_body())?))
}
