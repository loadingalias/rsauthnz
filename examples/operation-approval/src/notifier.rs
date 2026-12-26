//! The notifier: a service outside the bank that tells the owner of an agent of each payment that waits for an approval.
//! It polls the security events of the bank with its own secret, checks each event, and gives the address of its
//! approval page. It has no session and no passkey, so it approves nothing.

use core::time::Duration;

use http::{HeaderValue, Request, StatusCode, header};
use rsauthnz::crypto::Algorithm;
use rsauthnz::jose::{Kind, Profile};
use rsauthnz::limits::Limits;
use rscodec::json::{self, Profile::Rfc8259, Slot, Token};

use super::agent::{Connection, json_request};
use super::{Error, JSON, NOTIFIER, ORIGIN};

/// The one type of event that the notifier asks for.
const APPROVAL: &str = "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#approval-requested-1";

/// The notifier: its connection to the bank, its secret, and the keys of the bank.
#[derive(Debug)]
pub struct Notifier {
    connection: Connection,
    secret: HeaderValue,
    bank: Profile,
    /// The identifier of each event of the last poll. The next poll answers them.
    answered: Vec<String>,
}

impl Notifier {
    /// The notifier with the secret `secret`. The first start makes its stream, which gives each later event. The bank
    /// keeps the stream, so another start gives each event since the last answer.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the bank, such as for another secret.
    pub async fn start(connection: Connection, secret: &str) -> Result<Self, Error> {
        let keys = Request::get(format!("{ORIGIN}/.well-known/jwks.json")).body(Vec::new())?;
        let keys = connection.send(keys).await?.into_body();
        let bank = Profile::new(Algorithm::default(), Kind::Jwt, ORIGIN, NOTIFIER, Limits::default())?;
        let mut secret = HeaderValue::try_from(format!("Bearer {secret}"))?;
        // The debug output of the notifier does not show the secret.
        secret.set_sensitive(true);
        let notifier = Self {
            connection,
            secret,
            bank: bank.with_key_set(&keys)?,
            answered: Vec::new(),
        };
        let stream = format!(r#"{{"events_requested":["{APPROVAL}"]}}"#);
        notifier.send("/ssf/stream", stream).await?;
        Ok(notifier)
    }

    /// The address of the approval page of each new payment that still waits at `now`, the time since the Unix epoch.
    /// One call reads at most 8 events.
    ///
    /// # Errors
    ///
    /// The errors of the connection and of the bank, and an event that is not of the bank for the notifier.
    pub async fn pages(&mut self, now: Duration) -> Result<Vec<String>, Error> {
        let poll = format!(r#"{{"ack":{:?},"maxEvents":8}}"#, self.answered);
        let answer = self.send("/ssf/poll", poll).await?;
        self.answered.clear();
        let mut pages = Vec::new();
        // Each text of the answer is the token of an event, with its identifier as the key.
        for (jti, token) in texts(&answer)? {
            let event = self.bank.verify(&token)?;
            let claims = texts(event.payload())?;
            let claim = |name: &str| claims.iter().find(|(key, _)| key == name).map(|(_, text)| &**text);
            let checked =
                event.typ() == Some("secevent+jwt") && claim("iss") == Some(ORIGIN) && claim("aud") == Some(NOTIFIER);
            checked.ok_or("a token that is not an event of the bank for the notifier")?;
            // After a stop of the notifier, the bank also gives the events of the payments that ended.
            let waits = claim("expires").is_some_and(|end| end.parse().is_ok_and(|end| now.as_secs() < end));
            pages.extend(claim("page").filter(|_| waits).map(ToOwned::to_owned));
            self.answered.push(jti);
        }
        Ok(pages)
    }

    /// The answer to a `POST` of the JSON `body` to `path` with the secret. The answer `409` says that the stream exists.
    async fn send(&self, path: &str, body: String) -> Result<Vec<u8>, Error> {
        let mut request = json_request(path, body.into_bytes())?;
        request.headers_mut().insert(header::AUTHORIZATION, self.secret.clone());
        let answer = self.connection.send(request).await?;
        match answer.status() {
            StatusCode::OK | StatusCode::CREATED | StatusCode::CONFLICT => Ok(answer.into_body()),
            status => Err(format!("the bank refused {path} ({status})").into()),
        }
    }
}

/// Each string and each number of the JSON `json`, at each depth, with the key of its member.
fn texts(json: &[u8]) -> Result<Vec<(String, String)>, json::Error> {
    let (mut texts, mut last) = (Vec::new(), String::new());
    let mut buffer = vec![0; 16 * 1024];
    json::visit(json, &JSON, Rfc8259, &mut [Slot::EMPTY; 64], |token| {
        match token {
            Token::Key(key) => key.decode(&mut buffer)?.clone_into(&mut last),
            Token::Str(text) => texts.push((last.clone(), text.decode(&mut buffer)?.to_owned())),
            Token::Number(number) => texts.push((last.clone(), number.as_str().to_owned())),
            _ => {}
        }
        Ok(())
    })?;
    Ok(texts)
}
