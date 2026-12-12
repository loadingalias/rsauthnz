//! The engine against a false server, with no runtime and no socket: each server message is bytes that the test
//! writes.

use core::assert_matches;

use rscodec::base64::Profile::Standard;
use rscrypto::{ChaCha20Rng, SecretString};
use rspostgres::{Bound, ChannelBinding, Engine, Entry, Error, Limits, Options, Password};

const PASSWORD: &str = "correct horse battery staple";

fn password() -> Password {
    Password::new(SecretString::from_string(PASSWORD.to_owned())).expect("an ASCII password")
}

fn options<'a>(password: &'a Password, channel_binding: ChannelBinding) -> Options<'a> {
    Options {
        server: "server.test",
        entry: Entry::Request,
        user: "app",
        database: "app",
        password,
        channel_binding,
        limits: Limits::default(),
    }
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&i32::try_from(body.len() + 4).expect("a small body").to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn authentication(code: i32, data: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(data);
    message(b'R', &body)
}

fn base64(bytes: &[u8]) -> String {
    let mut out = vec![0; Standard.encoded_len(bytes.len()).expect("a small input")];
    Standard.encode(bytes, &mut out).expect("room for the text");
    String::from_utf8(out).expect("base64 is ASCII")
}

/// The data of the last SASLInitialResponse or SASLResponse in `sent`.
fn sasl(sent: &[u8], initial: bool) -> Vec<u8> {
    let body = sent.get(5..).expect("a message");
    if !initial {
        return body.to_vec();
    }
    let (_, rest) = body.split_once(|&byte| byte == 0).expect("a mechanism");
    rest.get(4..).expect("a length").to_vec()
}

/// An engine after the false server offered `mechanisms`: its SASLInitialResponse is in `sent`.
fn offered(options: &Options<'_>, certificate: Option<&[u8]>, mechanisms: &[&str]) -> (Engine, Result<Vec<u8>, Error>) {
    let mut engine = Engine::start(options, certificate, &mut ChaCha20Rng::from_seed([7; 32])).expect("an engine");
    engine.transmit().expect("the StartupMessage");
    let mut list = Vec::new();
    for mechanism in mechanisms {
        list.extend_from_slice(mechanism.as_bytes());
        list.push(0);
    }
    list.push(0);
    let sent = engine
        .receive(&authentication(10, &list))
        .map(|()| engine.transmit().expect("a response"));
    (engine, sent)
}

/// The SCRAM exchange of a server that does not know the password: it takes each proof, and signs with a key of its
/// own. Gives the engine and the error of its last message.
fn false_server(final_messages: &[Vec<u8>]) -> (Engine, Error) {
    let password = password();
    let options = options(&password, ChannelBinding::Offered);
    let (mut engine, sent) = offered(&options, None, &["SCRAM-SHA-256"]);
    let first = sasl(&sent.expect("the first message"), true);
    let nonce = first.strip_prefix(b"y,,n=,r=").expect("the gs2 header y and the nonce");
    let server_first = format!(
        "r={}server,s={},i=4096",
        core::str::from_utf8(nonce).expect("an ASCII nonce"),
        base64(&[9; 16])
    );
    engine
        .receive(&authentication(11, server_first.as_bytes()))
        .expect("the first message of the server");
    engine.transmit().expect("the proof");
    let mut error = None;
    for message in final_messages {
        if let Err(refused) = engine.receive(message) {
            error = Some(refused);
            break;
        }
    }
    (engine, error.expect("the engine refused"))
}

#[test]
fn a_server_that_does_not_know_the_password_fails_its_proof() {
    let signature = format!("v={}", base64(&[3; 32]));
    let mut messages = vec![authentication(12, signature.as_bytes()), authentication(0, &[])];
    messages.push(message(b'Z', b"I"));
    let (mut engine, error) = false_server(&messages);
    assert_eq!(error, Error::ServerProof);
    assert_eq!(engine.outcome(), None, "no startup completed");
    assert_eq!(engine.query("SELECT 1", &[]), Err(Error::Closed));
}

#[test]
fn a_server_that_says_authentication_completed_before_its_proof_fails() {
    let (_, error) = false_server(&[authentication(0, &[]), message(b'Z', b"I")]);
    assert_eq!(error, Error::ServerProof);
}

#[test]
fn a_server_that_asks_for_another_method_gets_no_password() {
    // AuthenticationOk at once (trust), AuthenticationCleartextPassword, and AuthenticationMD5Password.
    for request in [
        authentication(0, &[]),
        authentication(3, &[]),
        authentication(5, &[1, 2, 3, 4]),
    ] {
        let password = password();
        let options = options(&password, ChannelBinding::Offered);
        let mut engine = Engine::start(&options, None, &mut ChaCha20Rng::from_seed([7; 32])).expect("an engine");
        let startup = engine.transmit().expect("the StartupMessage");
        assert_eq!(engine.receive(&request), Err(Error::Method));
        let sent = [startup, engine.transmit().unwrap_or_default()].concat();
        assert!(!sent.windows(PASSWORD.len()).any(|window| window == PASSWORD.as_bytes()));
    }
}

#[test]
fn a_server_with_no_channel_binding_refuses_by_default_and_authenticates_when_binding_is_offered() {
    let password = password();
    let (_, required) = offered(&options(&password, ChannelBinding::Required), None, &["SCRAM-SHA-256"]);
    assert_eq!(required, Err(Error::ChannelBinding));
    // The server offers no binding: the client says that it binds (`y`), so a server that does bind refuses it.
    let (_, offered) = offered(&options(&password, ChannelBinding::Offered), None, &["SCRAM-SHA-256"]);
    assert!(sasl(&offered.expect("a first message"), true).starts_with(b"y,,n=,r="));
}

#[test]
fn a_message_over_its_bound_refuses_before_its_body_arrives() {
    let password = password();
    let mut options = options(&password, ChannelBinding::Offered);
    options.limits.message_bytes_max = 1024;
    let mut engine = Engine::start(&options, None, &mut ChaCha20Rng::from_seed([7; 32])).expect("an engine");
    // Only the header of a ParameterStatus of 1025 bytes.
    let header = [b'S', 0, 0, 4, 5];
    assert_eq!(engine.receive(&header), Err(Error::Bound(Bound::Message)));
}

#[test]
fn the_password_enters_no_error_or_debug_output() {
    let password = password();
    let options = options(&password, ChannelBinding::Offered);
    let (mut engine, sent) = offered(&options, None, &["SCRAM-SHA-256"]);
    let first = sasl(&sent.expect("the first message"), true);
    let nonce = core::str::from_utf8(first.strip_prefix(b"y,,n=,r=").expect("a nonce")).expect("ASCII");
    let server_first = format!("r={nonce}server,s={},i=4096", base64(&[9; 16]));
    engine
        .receive(&authentication(11, server_first.as_bytes()))
        .expect("a proof");
    // The engine holds its SCRAM state and the proof it sent.
    let held = format!("{password:?} {options:?} {engine:?}");
    let error = message(
        b'E',
        b"SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user \"app\"\0\0",
    );
    let refused = engine.receive(&error).expect_err("a wrong password");
    assert_matches!(refused, Error::Authentication);
    let output = format!("{held} {refused:?} {refused} {engine:?}");
    assert!(!output.contains(PASSWORD), "{output}");
}
