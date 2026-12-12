//! The messages of a PostgreSQL server to `rspostgres::Engine`, in splits that the input draws: from the startup, or
//! as the replies to queries after a valid SCRAM exchange. Each result stays inside its limits.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rscodec::base64::Profile::Standard;
use rscrypto::{ChaCha20Rng, HmacSha256, Pbkdf2Sha256, SecretString};
use rspostgres::{ChannelBinding, Engine, Entry, Limits, Options, Param, Password};

const PASSWORD: &str = "the password of the fuzz target";
const SEED: [u8; 32] = [7; 32];
const SALT: [u8; 16] = [9; 16];
const ITERATIONS: u32 = 4096;
/// The most queries of one input.
const QUERIES_MAX: usize = 16;
const ROWS_MAX: u32 = 64;
const LIMITS: Limits = Limits {
    message_bytes_max: 64 * 1024,
    rows_max: ROWS_MAX,
    result_bytes_max: 256 * 1024,
    scram_iterations_max: ITERATIONS,
};

fn engine(password: &Password) -> Engine {
    let options = Options {
        server: "server.test",
        entry: Entry::Request,
        user: "fuzz",
        database: "fuzz",
        password,
        channel_binding: ChannelBinding::Offered,
        limits: LIMITS,
    };
    let mut engine = Engine::start(&options, None, &mut ChaCha20Rng::from_seed(SEED)).expect("an engine");
    drop(engine.transmit());
    engine
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&i32::try_from(body.len() + 4).expect("a small body").to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn authentication(code: i32, data: &[u8]) -> Vec<u8> {
    message(b'R', &[&code.to_be_bytes()[..], data].concat())
}

fn base64(bytes: &[u8]) -> String {
    let mut out = vec![0; Standard.encoded_len(bytes.len()).expect("a small input")];
    Standard.encode(bytes, &mut out).expect("room for the text");
    String::from_utf8(out).expect("base64 is ASCII")
}

/// The replies of a server that knows the password, which open the connection of [`engine`]. The seed fixes the nonce
/// of the client, so they are the same for each input.
fn opening() -> &'static [u8] {
    static OPENING: OnceLock<Vec<u8>> = OnceLock::new();
    OPENING.get_or_init(|| {
        let password = Password::new(SecretString::from_string(PASSWORD.to_owned())).expect("an ASCII password");
        let mut engine = engine(&password);
        let mechanisms = authentication(10, b"SCRAM-SHA-256\0\0");
        engine.receive(&mechanisms).expect("the mechanisms");
        let initial = engine.transmit().expect("the first message");
        let at = initial.windows(2).position(|window| window == b"r=").expect("a nonce") + 2;
        let nonce = core::str::from_utf8(&initial[at..]).expect("an ASCII nonce");
        let server_first = format!("r={nonce}server,s={},i={ITERATIONS}", base64(&SALT));
        let without_proof = format!("c={},r={nonce}server", base64(b"y,,"));
        let auth = format!("n=,r={nonce},{server_first},{without_proof}");
        let mut salted = [0; 32];
        Pbkdf2Sha256::derive_key_primitive(PASSWORD.as_bytes(), &SALT, ITERATIONS, &mut salted).expect("PBKDF2");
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
    })
}

fuzz_target!(|input: &[u8]| {
    let Some((&control, data)) = input.split_first() else {
        return;
    };
    let chunk = usize::from(control >> 1) + 1;
    let password = Password::new(SecretString::from_string(PASSWORD.to_owned())).expect("an ASCII password");
    let mut engine = engine(&password);
    let open = control & 1 == 1;
    if open {
        engine
            .receive(opening())
            .expect("the opening of a server that knows the password");
        assert!(matches!(engine.outcome(), Some(Ok(_))));
        engine.query("SELECT $1", &[Param::I64(1)]).expect("a query");
    }
    let mut queries = 1;
    for piece in data.chunks(chunk) {
        if engine.receive(piece).is_err() {
            return;
        }
        if let Some(outcome) = engine.outcome() {
            if let Ok(response) = outcome {
                assert!(u32::try_from(response.rows.len()).is_ok_and(|rows| rows <= ROWS_MAX));
            }
            if !open || queries == QUERIES_MAX || engine.query("SELECT 1", &[]).is_err() {
                return;
            }
            queries += 1;
        }
    }
});
