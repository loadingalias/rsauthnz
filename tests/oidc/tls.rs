//! The provider requests a certificate on a fresh TLS 1.3 connection for each POST.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use rsauthnz::cbor::Value;
use rsauthnz::custody::Custody as _;
use rsauthnz::oidc::{Presented, TlsIdentity, TlsMethod};
use rsauthnz::transition::{Audit, OperationId};
use rsauthnz::x509::{AltName, Attribute, Draft, Fields, PublicKey, Purpose, Serial, Usage, Validity};
use rscrypto_rustls::verify::PreparedClientVerifier;
use rustls::crypto::{
    Credentials, Identity, SignatureScheme, Signer, SigningKey, SingleCredential, public_key_to_spki,
};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime, alg_id};
use rustls::{ClientConfig, Connection, RootCertStore, ServerConfig, SideData, Tcp, VecInput};

use super::{
    A, Algorithm, Callback, ChaCha20Rng, ClientAuth, Error, FetchError, Fetched, Handle, Id, KeyId, Limits, Outcome,
    Par, Plan, Principal, Proposal, Protection, REDIRECT_A, RelyingParty, Request, START, Security, SignatureBudget,
    Standard, TokenBinding, Workload, World, at, claims_with, custody, downgraded, fapi, fapi_discovery, field,
    id_token, key, ready, typed_response,
};

const PAR: &str = "https://mtls.example/par";
const TOKEN: &str = "https://mtls.example/token";
const PUSHED: &[u8] = br#"{"request_uri":"urn:example:push","expires_in":60}"#;
pub(super) const CLIENT: Usage<'_> = Usage::Identity {
    names: &[AltName::Dns("app.example")],
    purposes: &[Purpose::Client],
};

pub(super) fn enroll(world: &mut World, id: u8) -> Handle {
    ready(
        world
            .custody
            .key(KeyId::from_bytes([id; 16]), Algorithm::Ed25519, &mut world.random),
    )
    .expect("key")
}

pub(super) fn issue(world: &mut World, signer: &Handle, subject: &Handle, usage: Usage<'_>) -> Vec<u8> {
    let public = |key: &Handle| PublicKey::new(key.algorithm(), &key.public_key()).expect("public key");
    let issuer = signer.id().to_string();
    let name = subject.id().to_string();
    let fields = Fields {
        serial: Serial::random(&mut world.random),
        issuer: &[(Attribute::CommonName, &issuer)],
        subject: &[(Attribute::CommonName, &name)],
        // The fixed test time and a live conformance run both fall inside.
        validity: Validity {
            not_before: Duration::ZERO,
            not_after: Duration::from_secs(START * 2),
        },
        key: &public(subject),
        usage,
    };
    let draft = Draft::new(&fields, &public(signer), &Id::new("acme", "ca").expect("CA")).expect("draft");
    let signature = ready(
        world
            .custody
            .sign(signer, signer.algorithm(), draft.to_be_signed(), &mut world.random),
    )
    .expect("certificate signature");
    let audit = Audit {
        actor: Principal::Workload(Id::<Workload>::new("acme", "ca").expect("issuer")),
        action: Id::new("acme", "certificate.issue").expect("action"),
        time: at(1),
    };
    let operation = OperationId::new(fields.serial.as_bytes()).expect("issuance ID");
    let mut proposal = Proposal::new(operation, audit, &Value::Text(&name), Limits::default()).expect("issue proposal");
    draft.record(&mut proposal).expect("issuance record");
    proposal
        .prepare(
            draft
                .finish(&signature, &mut SignatureBudget::new(&Limits::default()))
                .expect("signature"),
        )
        .expect("prepare");
    let Outcome::Accepted(receipt) = world.commit(proposal, Plan::default()) else {
        panic!("the certificate must commit before use");
    };
    receipt.artifact().expect("certificate").to_vec()
}

#[derive(Debug, Clone)]
struct Key {
    handle: Handle,
    calls: Arc<AtomicUsize>,
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme())
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(&alg_id::ED25519, self.handle.public_key()))
    }
}

impl Signer for Key {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        ready(custody().sign(
            &self.handle,
            Algorithm::Ed25519,
            message,
            &mut ChaCha20Rng::from_seed([12; 32]),
        ))
        .map_err(|_| rustls::Error::General("custody refused the signature".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

pub(super) fn credentials(handle: &Handle, der: &[u8], calls: Arc<AtomicUsize>) -> Arc<SingleCredential> {
    let identity = Identity::from_cert_chain(vec![CertificateDer::from(der.to_vec())]).expect("identity");
    let signer = Key {
        handle: handle.clone(),
        calls,
    };
    Arc::new(
        Credentials::new(Arc::new(identity), Box::new(signer))
            .expect("matching key")
            .into(),
    )
}

#[derive(Debug)]
struct Clock;

impl rustls::time_provider::TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(START + 10)))
    }
}

pub(super) fn roots(der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der.to_vec())).expect("trust anchor");
    roots
}

// Each flight of these Ed25519 peers fits one read.
fn receive(peer: &mut Connection<impl SideData, Tcp>, mut flight: &[u8], reply: &mut Vec<u8>) -> Vec<u8> {
    let mut input = VecInput::default();
    let length = flight.len();
    assert_eq!(input.read(&mut flight).expect("TLS flight"), length);
    let mut data = Vec::new();
    peer.read_tls(&mut input, reply)
        .handle_all(&mut data)
        .expect("TLS records");
    data
}

struct Provider {
    root: Vec<u8>,
    server: Arc<ServerConfig>,
    registered: Option<Vec<u8>>,
}

impl Provider {
    fn new(world: &mut World, ca: &Handle, jwks: Option<&str>) -> Self {
        let root = issue(
            world,
            ca,
            ca,
            Usage::Issuer {
                path_length: None,
                purposes: &[],
            },
        );
        let server = enroll(world, 3);
        let leaf = issue(
            world,
            ca,
            &server,
            Usage::Identity {
                names: &[AltName::Dns("mtls.example")],
                purposes: &[Purpose::Server],
            },
        );
        let registered = jwks.map(|set| {
            let (_, tail) = set.split_once(r#""x5c":[""#).expect("a certificate in the JWK");
            let (leaf, _) = tail.split_once('"').expect("a complete certificate");
            let der = leaf.as_bytes();
            let mut decoded = vec![0; Standard.decoded_len(der).expect("base64")];
            Standard.decode(der, &mut decoded).expect("certificate");
            decoded
        });
        let anchor = registered.as_deref().unwrap_or(&root);
        let clients = PreparedClientVerifier::new(Arc::new(roots(anchor))).expect("client verifier");
        let server = ServerConfig::builder_with_details(Arc::new(rscrypto_rustls::default_provider()), Arc::new(Clock))
            .with_client_cert_verifier(Arc::new(clients))
            .with_server_credential_resolver(credentials(&server, &leaf, Arc::default()))
            .expect("TLS server");
        Self {
            root,
            server: Arc::new(server),
            registered,
        }
    }

    fn post(&self, request: &Request, response: &[u8]) -> (Presented, Vec<u8>) {
        let identity = request.tls_identity().expect("required client identity");
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = credentials(identity.key(), identity.certificate(), Arc::clone(&calls));
        let config = ClientConfig::builder_with_details(Arc::new(rscrypto_rustls::default_provider()), Arc::new(Clock))
            .with_root_certificates(roots(&self.root))
            .with_client_credential_resolver(resolver)
            .expect("TLS client");
        let mut outgoing = Vec::new();
        let mut incoming = Vec::new();
        let mut client = Arc::new(config)
            .connect(ServerName::try_from("mtls.example").expect("server name"))
            .build(&mut outgoing)
            .expect("client hello");
        let mut server = Connection::new(Arc::clone(&self.server)).expect("TLS server");
        receive(&mut server, &outgoing, &mut incoming);
        outgoing.clear();
        receive(&mut client, &incoming, &mut outgoing);
        incoming.clear();
        receive(&mut server, &outgoing, &mut incoming);
        outgoing.clear();
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let Identity::X509(chain) = &**server.peer_identity().expect("authenticated client") else {
            panic!("the provider requires an X.509 client");
        };
        let presented = Presented::new(chain.end_entity.as_ref()).expect("presented leaf");
        let registered = self
            .registered
            .as_deref()
            .is_none_or(|leaf| leaf == chain.end_entity.as_ref());
        let path = request.url().strip_prefix("https://mtls.example").expect("alias");
        let post = [
            format!(
                "POST {path} HTTP/1.1\r\nHost: mtls.example\r\nContent-Length: {}\r\n\r\n",
                request.body().len()
            )
            .as_bytes(),
            request.body(),
        ]
        .concat();
        client.write(post.as_slice().into(), &mut outgoing).expect("request");
        let received = receive(&mut server, &outgoing, &mut incoming);
        assert!(received == post);
        let body = if registered {
            response
        } else {
            br#"{"error":"invalid_client"}"#
        };
        server.write(body.into(), &mut incoming).expect("reply");
        (presented, receive(&mut client, &incoming, &mut outgoing))
    }
}

fn metadata(method: &str) -> String {
    let mut doc = fapi_discovery(&[("token_endpoint_auth_methods_supported", &format!(r#"["{method}"]"#))]);
    doc.pop();
    doc.push_str(
        r#","tls_client_certificate_bound_access_tokens":true,"mtls_endpoint_aliases":{
        "authorization_endpoint":"https://wrong.example/",
        "pushed_authorization_request_endpoint":"https://mtls.example/par",
        "token_endpoint":"https://mtls.example/token"}}"#,
    );
    doc
}

fn security(method: TlsMethod, identity: &TlsIdentity) -> Security<'_> {
    Security {
        par: Par::Pushed,
        token_binding: TokenBinding::Certificate(identity),
        ..downgraded(ClientAuth::TlsClient(method, identity))
    }
}

fn configure(world: &mut World, security: Security<'_>, document: &str) -> Result<(), Error> {
    world.rp = RelyingParty::new(
        Id::new("acme", "oidc").expect("site"),
        vec![fapi(security)],
        Limits::default(),
    )
    .expect("configuration");
    world.discover_fapi(document, 0)
}

#[test]
fn mutual_tls_requires_the_presented_certificate_before_redirect_or_sign_in() {
    let mut world = World::new();
    let ca = enroll(&mut world, 1);
    let key_handle = enroll(&mut world, 2);
    let provider = Provider::new(&mut world, &ca, None);
    let leaf = issue(&mut world, &ca, &key_handle, CLIENT);
    let renewed = issue(&mut world, &ca, &key_handle, CLIENT);
    let identity = TlsIdentity::new(&key_handle, &leaf).unwrap();
    let config = security(TlsMethod::Pki, &identity);
    configure(&mut world, config, &metadata("tls_client_auth")).unwrap();
    let error = Error::Fetch(FetchError::TlsIdentity);
    let (_, missing) = world.push(9);
    assert_eq!(
        missing.finish(Ok(Fetched {
            status: 201,
            body: PUSHED,
            presented: None
        })),
        Err(error)
    );

    let (binding, push) = world.push(10);
    assert_eq!(push.request().url(), PAR);
    let input = core::str::from_utf8(push.request().body()).unwrap();
    let nonce = field(input, "nonce").unwrap();
    let state = field(input, "state").unwrap();
    let (presented, body) = provider.post(push.request(), PUSHED);
    let url = push
        .finish(Ok(Fetched {
            status: 201,
            body: &body,
            presented: Some(presented),
        }))
        .unwrap();
    assert!(url.starts_with("https://a.example/authorize?"));
    let query = format!("code=code-a&state={state}&iss=https%3A%2F%2Fa.example");
    let mut exchange = world
        .callback(REDIRECT_A, Callback::Query(&query), &binding, 20)
        .unwrap();
    let request = world.request(&mut exchange, 20);
    assert_eq!(request.url(), TOKEN);
    assert!(request.authorization().is_none() && request.dpop().is_none());
    let form = core::str::from_utf8(request.body()).unwrap();
    assert_eq!(field(form, "client_id").as_deref(), Some("client-a"));
    assert!(!form.contains("client_assertion") && !form.contains("client_secret"));
    let token = id_token(&key(1), &claims_with(nonce, 19));
    let (presented, body) = provider.post(&request, typed_response(&token, "Bearer").as_bytes());
    let mut finish = |presented| {
        exchange
            .finish(
                &world.rp,
                Ok(Fetched {
                    status: 200,
                    body: &body,
                    presented,
                }),
                at(20),
            )
            .map(|sign_in| sign_in.evidence().protections.clone())
    };
    assert_eq!(finish(None), Err(error));
    assert_eq!(finish(Some(Presented::new(&renewed).unwrap())), Err(error));
    assert_eq!(
        finish(Some(presented)),
        Ok(vec![Protection::Par, Protection::MutualTls])
    );
}

#[test]
fn a_self_signed_client_must_register_the_exact_certificate_in_its_key_set() {
    let mut world = World::new();
    let ca = enroll(&mut world, 1);
    let client = enroll(&mut world, 2);
    let leaf = issue(&mut world, &client, &client, CLIENT);
    let registered = TlsIdentity::new(&client, &leaf).unwrap();
    let set = registered.key_set().unwrap();
    assert!(set.contains(&format!(r#""x":"{}""#, super::b64(&client.public_key()))));
    let provider = Provider::new(&mut world, &ca, Some(&set));
    let other = TlsIdentity::new(&client, &issue(&mut world, &client, &client, CLIENT)).unwrap();
    for (identity, allowed) in [(&other, false), (&registered, true)] {
        configure(
            &mut world,
            security(TlsMethod::SelfSigned, identity),
            &metadata("self_signed_tls_client_auth"),
        )
        .unwrap();
        let (_, push) = world.push(10);
        let (presented, body) = provider.post(push.request(), PUSHED);
        let status = if body == PUSHED { 201 } else { 401 };
        let result = push.finish(Ok(Fetched {
            status,
            body: &body,
            presented: Some(presented),
        }));
        if allowed {
            assert!(result.unwrap().contains("urn%3Aexample%3Apush"));
        } else {
            assert_eq!(result, Err(Error::Protection(Protection::Par)));
        }
    }
}

#[test]
fn mutual_tls_never_substitutes_an_authentication_method_key_or_endpoint() {
    let mut world = World::new();
    let ca = enroll(&mut world, 1);
    let client = enroll(&mut world, 2);
    let leaf = issue(&mut world, &ca, &client, CLIENT);
    assert!(matches!(TlsIdentity::new(&ca, &leaf), Err(Error::Config)));
    let identity = TlsIdentity::new(&client, &leaf).unwrap();
    let config = security(TlsMethod::Pki, &identity);
    let doc = metadata("tls_client_auth");
    let unbound = doc.replace("bound_access_tokens\":true", "bound_access_tokens\":false");
    for invalid in [metadata("self_signed_tls_client_auth"), unbound.clone()] {
        assert_eq!(
            configure(&mut world, config, &invalid),
            Err(Error::Unsupported(Protection::MutualTls))
        );
    }
    for invalid in [
        doc.replace(TOKEN, "http://mtls.example/token"),
        doc.replace("https://a.example/token", "http://a.example/token"),
        doc.replace(r#""token_endpoint":"https://a.example/token","#, ""),
    ] {
        assert_eq!(configure(&mut world, config, &invalid), Err(Error::Document));
    }
    let auth_only = Security {
        token_binding: TokenBinding::Off,
        ..config
    };
    configure(&mut world, auth_only, &unbound).unwrap();
    assert_eq!(world.push(10).1.request().url(), PAR);
    let bound_only = Security {
        client_auth: ClientAuth::PrivateKeyJwt(&client),
        ..config
    };
    configure(&mut world, bound_only, &metadata("private_key_jwt")).unwrap();
    // A pushed request needs the certificate only for certificate authentication (RFC 8705 section 2).
    let (_, push) = world.push(11);
    assert_eq!(push.request().url(), "https://a.example/par");
    assert!(push.request().tls_identity().is_none());
    assert!(
        core::str::from_utf8(push.request().body())
            .unwrap()
            .contains("client_assertion=")
    );
    let ordinary = Security {
        token_binding: TokenBinding::Off,
        ..bound_only
    };
    configure(&mut world, ordinary, &metadata("private_key_jwt")).unwrap();
    let (_, push) = world.push(12);
    assert_eq!(push.request().url(), "https://a.example/par");
    assert!(push.request().tls_identity().is_none());
}

#[test]
fn a_bound_api_token_requires_the_same_certificate_on_use_and_refresh() {
    use std::sync::Mutex;

    use rsauthnz::account::Name;
    use rsauthnz::auth::{Auth, Error as SiteError, ProviderAction, ProviderReply, ProviderRequest};
    use rsauthnz::client::Client;

    let mut world = World::new();
    let ca = enroll(&mut world, 1);
    let client = enroll(&mut world, 2);
    let provider = Provider::new(&mut world, &ca, None);
    let leaf = issue(&mut world, &ca, &client, CLIENT);
    let renewed = issue(&mut world, &ca, &client, CLIENT);
    let identity = TlsIdentity::new(&client, &leaf).unwrap();
    let config = super::Config::discovery(
        A,
        "client-a",
        REDIRECT_A,
        security(TlsMethod::Pki, &identity),
        &[Algorithm::Ed25519],
        super::FRESHNESS,
    );
    let state = Arc::new(Mutex::new(String::new()));
    let pushed = Arc::clone(&state);
    let nonce = Mutex::new(String::new());
    let refreshes = AtomicUsize::new(0);
    let builder = Auth::builder("https://app.example", "Example")
        .random(ChaCha20Rng::from_seed([7; 32]))
        .identity_providers(&[config], custody(), move |request| {
            let reply = match request {
                ProviderRequest::UserInfo(_) | ProviderRequest::Api(..) => panic!("unexpected request"),
                ProviderRequest::Get(super::JWKS_A) => ProviderReply::new(200, super::set(&[1]).into_bytes(), None),
                ProviderRequest::Get("https://a.example/.well-known/openid-configuration") => {
                    ProviderReply::new(200, metadata("tls_client_auth").into_bytes(), None)
                }
                ProviderRequest::Get(_) => panic!("unexpected fetch"),
                ProviderRequest::Post(request) if request.url() == PAR => {
                    let form = core::str::from_utf8(request.body()).unwrap();
                    *pushed.lock().unwrap() = field(form, "state").unwrap();
                    *nonce.lock().unwrap() = field(form, "nonce").unwrap();
                    let (presented, body) = provider.post(request, PUSHED);
                    ProviderReply::new(201, body, None).with_certificate(presented)
                }
                ProviderRequest::Post(request) => {
                    assert_eq!(request.url(), TOKEN);
                    let refresh = request.body().starts_with(b"grant_type=refresh_token&");
                    let mut claims = claims_with(nonce.lock().unwrap().clone(), 10);
                    claims.auth_time = Some(START + 10);
                    let response = if refresh {
                        r#"{"token_type":"Bearer","access_token":"rotated","expires_in":60}"#.to_owned()
                    } else {
                        typed_response(&id_token(&key(1), &claims), "Bearer").replace("3600", "60")
                    };
                    let (presented, body) = provider.post(request, response.as_bytes());
                    let reply = ProviderReply::new(200, body, None);
                    if refresh && refreshes.fetch_add(1, Ordering::Relaxed) == 1 {
                        reply
                    } else {
                        reply.with_certificate(presented)
                    }
                }
            };
            Box::pin(async move { Ok(reply) })
        })
        .unwrap()
        .provider_api(A, "https://api.example", &["invoices"])
        .unwrap();
    let seconds = Arc::new(AtomicU64::new(10));
    let time = Arc::clone(&seconds);
    let clock = move || at(time.load(Ordering::Relaxed));
    let memory = super::Memory::new(super::Schedule::None).with_clock(Arc::new(clock.clone()));
    let auth = ready(builder.build(memory, &world.custody, clock)).unwrap();
    let sign_in = |action| {
        let start = ready(auth.provider_start(A, action)).unwrap();
        let query = format!("code=one&state={}&iss=https%3A%2F%2Fa.example", state.lock().unwrap());
        ready(auth.provider_finish(
            REDIRECT_A,
            Callback::Query(&query),
            &start.binding,
            None,
            Client::UNKNOWN,
        ))
        .unwrap()
        .unwrap()
    };
    let name = Name::new("alice").unwrap();
    sign_in(ProviderAction::SignUp(&name));
    let opened = sign_in(ProviderAction::Api(&["invoices"]));
    let (access, account) = ready(auth.session(opened.session.identifier())).unwrap();
    let link = ready(auth.provider_links(&account)).unwrap().pop().unwrap();
    let request = || ready(auth.provider_request(&access, &link, "GET", "https://api.example/invoices", None));
    let check = |expected: &[u8]| {
        let headers = request().unwrap();
        assert_eq!(headers.tls_identity().unwrap().certificate(), leaf);
        assert!(matches!(headers.authorization(None), Err(FetchError::TlsIdentity)));
        assert!(matches!(
            headers.authorization(Some(Presented::new(&renewed).unwrap())),
            Err(FetchError::TlsIdentity)
        ));
        assert!(headers.authorization(Some(Presented::new(&leaf).unwrap())).unwrap() == expected);
    };
    check(b"Bearer provider-access-token");
    seconds.fetch_add(60, Ordering::Relaxed);
    check(b"Bearer rotated");
    seconds.fetch_add(60, Ordering::Relaxed);
    assert!(matches!(
        request(),
        Err(SiteError::Provider(Error::Fetch(FetchError::TlsIdentity)))
    ));
    // The refused reply changed nothing, so the next refresh serves again.
    seconds.fetch_add(60, Ordering::Relaxed);
    check(b"Bearer rotated");
}
