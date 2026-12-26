//! The messages of a PostgreSQL server, as the tests, the fuzz target, and the benchmark write them.

use rscodec::base64::Profile::Standard;
use rscrypto::{ChaCha20Rng, HmacSha256, Pbkdf2Sha256, SecretString};
use rspostgres::{ChannelBinding, Engine, Entry, Limits, Options, Password};

const SALT: [u8; 16] = [9; 16];
const ITERATIONS: u32 = 4096;

pub(crate) fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&i32::try_from(body.len() + 4).expect("a small body").to_be_bytes());
    out.extend_from_slice(body);
    out
}

pub(crate) fn authentication(code: i32, data: &[u8]) -> Vec<u8> {
    message(b'R', &[&code.to_be_bytes()[..], data].concat())
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    let mut out = vec![0; Standard.encoded_len(bytes.len()).expect("a small input")];
    Standard.encode(bytes, &mut out).expect("room for the text");
    String::from_utf8(out).expect("base64 is ASCII")
}

/// An engine with `limits` that sent its StartupMessage.
pub(crate) fn started(password: &str, limits: Limits) -> Engine {
    let password = Password::new(SecretString::from_string(password.to_owned())).expect("an ASCII password");
    let options = Options {
        server: "server.test",
        entry: Entry::Request,
        user: "app",
        database: "app",
        password: &password,
        channel_binding: ChannelBinding::Offered,
        limits,
    };
    let mut engine = Engine::start(&options, None, &mut ChaCha20Rng::from_seed([7; 32])).expect("an engine");
    drop(engine.transmit());
    engine
}

/// The replies of a server that knows `password`, which open the connection of [`started`]. The seed fixes the nonce of
/// the client, so they open each such engine.
pub(crate) fn opening(password: &str) -> Vec<u8> {
    let mut engine = started(password, Limits::default());
    let mechanisms = authentication(10, b"SCRAM-SHA-256\0\0");
    engine.receive(&mechanisms).expect("the mechanisms");
    let initial = engine.transmit().expect("the first message");
    let at = initial.windows(2).position(|window| window == b"r=").expect("a nonce") + 2;
    let nonce = core::str::from_utf8(&initial[at..]).expect("an ASCII nonce");
    let server_first = format!("r={nonce}server,s={},i={ITERATIONS}", base64(&SALT));
    let without_proof = format!("c={},r={nonce}server", base64(b"y,,"));
    let auth = format!("n=,r={nonce},{server_first},{without_proof}");
    let mut salted = [0; 32];
    Pbkdf2Sha256::derive_key_primitive(password.as_bytes(), &SALT, ITERATIONS, &mut salted).expect("PBKDF2");
    let server_key = HmacSha256::mac(&salted, b"Server Key");
    let signature = HmacSha256::mac(server_key.as_bytes(), auth.as_bytes());
    let last = format!("v={}", base64(signature.as_bytes()));
    [
        mechanisms,
        authentication(11, server_first.as_bytes()),
        authentication(12, last.as_bytes()),
        authentication(0, &[]),
        message(b'Z', b"I"),
    ]
    .concat()
}
