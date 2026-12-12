//! The bedside listener of the record: the native session of the ward agents. An agent opens one TLS connection,
//! proves its credential once on the exporter of that connection, and then streams the vital signs of its ward. The
//! record checks the grant before it keeps each reading, so a revocation or the end of the shift stops the stream at
//! its next reading.

use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::credential;
use rsauthnz::session_binding::{Challenge, Session};
use rsauthnz_rsnetwork::Tls;
use rsnetwork::diagnostic::Sinks;
use rsnetwork::tls::{
    CertificateDer, ChaCha20Rng as TlsRng, Entropy, Identity, KeyExchangeProfile, PrivateKeyDer, Resumption,
    ServerConfig, ServerOptions, Stream,
};
use tokio::net::{TcpListener, TcpStream};

use super::link::{self, Frame, Link, PROTOCOL};
use super::{Clock, Error, HealthRecord, PATIENTS, VITALS_RECORD, action, bedside_profile, strings, ward};

/// The most connections of agents at one time. The listener closes each connection over it at once.
pub const CONNECTIONS_MAX: usize = 64;

/// The wait after a failed accept of the listener.
const ACCEPT_RETRY: Duration = Duration::from_secs(1);

/// The time in which an agent proves its credential for a challenge instance.
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(30);

/// The TLS configuration of the bedside listener: the certificate chain `chain` and its key `key`, with the hybrid
/// key exchange X25519MLKEM768 only, and the clock `clock`.
///
/// # Errors
///
/// The errors of the TLS configuration, such as a key that does not fit the certificate.
pub fn config(chain: Vec<Vec<u8>>, key: Vec<u8>, clock: &Clock) -> Result<ServerConfig, Error> {
    let mut seed = [0; 32];
    rsauthnz::random::system().fill_bytes(&mut seed);
    let budget = link::budget();
    let options = ServerOptions {
        identity: Identity {
            chain: chain.into_iter().map(CertificateDer::from).collect(),
            key: PrivateKeyDer::try_from(key).map_err(|_| "the key file holds no private key in DER")?,
        },
        client_roots: None,
        protocols: &[PROTOCOL],
        resumption: Resumption::Off,
        budget: &budget,
        clock: link::time(clock),
        entropy: Entropy::Seeded(TlsRng::from_seed(seed)),
        diagnostics: Sinks::default(),
    };
    Ok(ServerConfig::with_key_exchange(options, KeyExchangeProfile::Strict)?)
}

/// Serves the native sessions of the agents of `record` on `listener` with `config`, until the process ends.
pub async fn serve(listener: TcpListener, record: HealthRecord, config: Arc<ServerConfig>) -> ! {
    let open = Arc::new(AtomicUsize::new(0));
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            // A failed accept, such as one at the limit of open files, ends no session: wait, and accept again.
            tokio::time::sleep(ACCEPT_RETRY).await;
            continue;
        };
        if open.fetch_add(1, Ordering::AcqRel) >= CONNECTIONS_MAX {
            open.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let (record, config, open) = (record.clone(), Arc::clone(&config), Arc::clone(&open));
        tokio::spawn(async move {
            // A failed connection ends only itself, and the agent reads why from its frames or from the transport.
            drop(connection(&record, &config, socket).await);
            open.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

/// One connection of an agent: the handshake, the proof of its credential, and its readings.
async fn connection(record: &HealthRecord, config: &ServerConfig, socket: TcpStream) -> Result<(), Error> {
    let budget = link::budget();
    let stream = Stream::accept(config, link::limits(), link::domain(), &budget)?;
    let mut link = Link::new(stream, socket, &budget)?;
    link.handshake().await?;
    let mut random = rsauthnz::random::system();
    let challenge = Challenge::new(bedside_profile(), until(record), &mut random);
    let mut session = match prove(record, &mut link, challenge).await {
        Ok(session) => session,
        Err(refused) => return refuse(link, &refused).await,
    };
    loop {
        let refused = match link.receive().await? {
            None => return Ok(()),
            Some((Frame::Vitals, reading)) => match vitals(record, &session, &reading).await {
                Ok(()) => {
                    link.send(Frame::Accepted, &[]).await?;
                    continue;
                }
                Err(refused) => refused,
            },
            Some((Frame::Renew, _)) => {
                // The renewal binds the same agent, owner, issuer, and audience on this connection.
                let challenge = session.renewal(until(record), &mut random);
                match prove(record, &mut link, challenge).await {
                    Ok(renewed) => {
                        session = renewed;
                        continue;
                    }
                    Err(refused) => refused,
                }
            }
            Some(_) => "the record expected a reading or a renewal".into(),
        };
        return refuse(link, &refused).await;
    }
}

/// The end of a challenge instance of `record` that starts now.
fn until(record: &HealthRecord) -> Duration {
    record
        .routes()
        .auth()
        .now()
        .estimate()
        .saturating_add(CHALLENGE_LIFETIME)
}

/// Sends `challenge` to the agent, and gives the session of its proof.
async fn prove(record: &HealthRecord, link: &mut Link, challenge: Challenge<'_>) -> Result<Session, String> {
    let text = |error: Error| error.to_string();
    link.send(Frame::Instance, challenge.instance()).await.map_err(text)?;
    let Some((Frame::Proof, proof)) = link.receive().await.map_err(text)? else {
        return Err("the record expected a proof".into());
    };
    let (len, rest) = proof.split_first_chunk::<4>().ok_or("a proof frame with no length")?;
    let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| "a credential that is too long")?;
    (len <= credential::MAX_BYTES)
        .then_some(())
        .ok_or("a credential that is too long")?;
    let (credential, signature) = rest.split_at_checked(len).ok_or("a proof frame that ends early")?;
    let auth = record.routes().auth();
    let connection = Tls(link.stream());
    let session = auth.native_session(challenge, &connection, credential, signature);
    let session = session.await.map_err(|error| error.to_string())?;
    link.send(Frame::Accepted, &[]).await.map_err(text)?;
    Ok(session)
}

/// Keeps the reading `reading` of the agent of `session`, after the check of its grant for the ward of the reading.
async fn vitals(record: &HealthRecord, session: &Session, reading: &[u8]) -> Result<(), String> {
    let refuse = || String::from("a reading is {\"ward\",\"patient\",\"pulse\",\"spo2\"}");
    let [name, patient, pulse, spo2] = strings(reading, ["ward", "patient", "pulse", "spo2"]).ok_or_else(refuse)?;
    let resource = ward(&name).ok_or_else(refuse)?;
    let known = PATIENTS
        .iter()
        .any(|(ward, patients)| *ward == name && patients.contains(&patient.as_str()));
    let measure = |text: &str| (1..=3).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit());
    (known && measure(&pulse) && measure(&spo2))
        .then_some(())
        .ok_or_else(refuse)?;
    let auth = record.routes().auth();
    let scope = auth.native_agent(session, &action(VITALS_RECORD), &resource).await;
    let scope = scope.map_err(|error| error.to_string())?;
    let at = auth.now().estimate().as_secs();
    let text = format!("pulse {pulse}, SpO2 {spo2}");
    record.chart().vitals(&name, &patient, text, &scope, at);
    Ok(())
}

/// Sends the refusal `refused`, and ends the stream.
async fn refuse(mut link: Link, refused: &str) -> Result<(), Error> {
    link.send(Frame::Refused, refused.as_bytes()).await?;
    link.finish().await
}
