//! The OpenID Foundation server controls its own plans. Each module gets a new site.
//! Only the key rotation case, the federation peers and each FAPI 2.0 module use the same site twice.

use core::mem::DropGuard;
use core::slice;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, Error as Failure, ProviderAction, ProviderReply, ProviderRequest};
use rsauthnz::client::Client;
use rsauthnz::jose;
use rsauthnz::oidc::{
    CLOCK_SKEW_MAX, Entity, Federation, Metadata, Presented, TlsIdentity, TlsMethod, TrustAnchor, Verification,
};
use rsauthnz_conformance::memory;
use rustls::pki_types::ServerName;
use rustls::time_provider::DefaultTimeProvider;
use rustls::{ClientConfig, VecInput};

use super::{
    Algorithm, Callback, ClientAuth, Config, Duration, Error, FetchError, Fetched, Handle, Id, Issuer, Jar, Jarm,
    Limits, Memory, Par, Reading, ReadingSource, Refresh, RelyingParty, ResponseMode, Schedule, Security, TokenBinding,
    World, client_key, custody, downgraded, ready, tls, trust,
};

const LIMIT: usize = 128 * 1024;
const MODULES_MAX: usize = 200;
const SERVER: &str = "localhost.emobix.co.uk";

fn now() -> Reading {
    let time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap();
    Reading::new(time, Some(Duration::from_secs(1)), ReadingSource::Caller)
}

/// The client keys in custody. A FAPI 2.0 plan registers them, and the Entity Configuration publishes `client`.
struct Keys {
    client: Handle,
    entity: Handle,
    dpop: Handle,
    tls: TlsIdentity,
}

/// A status, a body and the `DPoP-Nonce` field.
type Answer = (u16, Vec<u8>, Option<String>);

/// One HTTP/1.0 request, so the response ends with the connection.
fn http(method: &str, url: &str, headers: &[(&str, &[u8])], body: &[u8]) -> Vec<u8> {
    let (host, path) = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split_once('/'))
        .expect("an HTTPS URL");
    let mut out = format!("{method} /{path} HTTP/1.0\r\nHost: {host}\r\nAccept: application/json\r\n").into_bytes();
    if !body.is_empty() {
        let length = body.len();
        out.extend(format!("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n").bytes());
    }
    for (name, value) in headers.iter().filter(|(_, value)| !value.is_empty()) {
        out.extend([name.as_bytes(), b": ", value, b"\r\n"].concat());
    }
    out.extend(b"\r\n");
    out.extend(body);
    out
}

fn parse(response: &[u8]) -> Answer {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("an HTTP response");
    let (head, body) = response.split_at(end);
    let mut lines = core::str::from_utf8(head).expect("ASCII fields").split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .expect("a status line");
    let nonce = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("DPoP-Nonce"))
        .map(|(_, value)| value.trim().to_owned());
    (status.parse().expect("a status"), body[4..].to_vec(), nonce)
}

// Only the private pipe carries provider data. The header gives the byte lengths of the four fields.
struct Host {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    /// The address and certificate of the suite's nginx, for each connection with a client certificate.
    site: (String, Vec<u8>),
}

impl Host {
    fn call(&mut self, op: &str, parts: [&[u8]; 4]) -> Answer {
        let [url, header, body, dpop] = parts.map(<[u8]>::len);
        writeln!(self.input, "{op} {url} {header} {body} {dpop}").unwrap();
        for part in parts {
            self.input.write_all(part).unwrap();
        }
        self.input.flush().unwrap();
        let mut line = String::new();
        self.output.by_ref().take(48).read_line(&mut line).unwrap();
        let mut fields = line
            .split_ascii_whitespace()
            .map(|field| field.parse::<usize>().expect("suite host reply"));
        let [status, size, nonce] = core::array::from_fn(|_| fields.next().expect("suite host reply"));
        assert!(size <= LIMIT && nonce <= LIMIT);
        let mut reply = vec![0; size + nonce];
        self.output.read_exact(&mut reply).unwrap();
        let nonce = reply.split_off(size);
        let nonce = (!nonce.is_empty()).then(|| String::from_utf8(nonce).expect("an ASCII nonce"));
        (u16::try_from(status).expect("an HTTP status"), reply, nonce)
    }

    /// Send `request` on a TLS connection to nginx that presents `identity`. Only a certificate request of the server
    /// makes the custody sign, so one signature confirms the presented leaf.
    fn mutual(
        &self,
        identity: &TlsIdentity,
        url: &str,
        request: impl FnOnce(Presented) -> Result<Vec<u8>, FetchError>,
    ) -> Result<(Answer, Presented), FetchError> {
        let failed = |_| FetchError::Transport;
        let port = url
            .split('/')
            .nth(2)
            .and_then(|host| host.rsplit_once(':'))
            .expect("a port")
            .1;
        let calls = Arc::new(AtomicUsize::new(0));
        let config = ClientConfig::builder_with_details(
            Arc::new(rscrypto_rustls::default_provider()),
            Arc::new(DefaultTimeProvider),
        )
        .with_root_certificates(tls::roots(&self.site.1))
        .with_client_credential_resolver(tls::credentials(
            identity.key(),
            identity.certificate(),
            Arc::clone(&calls),
        ))
        .expect("a TLS client");
        let mut socket = TcpStream::connect((self.site.0.as_str(), port.parse().expect("a port"))).map_err(failed)?;
        socket.set_read_timeout(Some(Duration::from_secs(20))).map_err(failed)?;
        let mut output = Vec::new();
        let mut client = Arc::new(config)
            .connect(ServerName::try_from(SERVER).expect("server name"))
            .build(&mut output)
            .expect("client hello");
        let (mut input, mut plain, mut presented, mut request) = (VecInput::default(), Vec::new(), None, Some(request));
        loop {
            socket.write_all(&output).map_err(failed)?;
            output.clear();
            if presented.is_none() && !client.is_handshaking() {
                (calls.load(Ordering::Relaxed) == 1).ok_or(FetchError::TlsIdentity)?;
                let leaf = Presented::new(identity.certificate()).expect("presented leaf");
                let bytes = request.take().expect("one request")(leaf)?;
                client.write(bytes.as_slice().into(), &mut output).expect("request");
                presented = Some(leaf);
            } else if input.read(&mut socket).map_err(failed)? == 0 {
                break;
            } else {
                client
                    .read_tls(&mut input, &mut output)
                    .handle_all(&mut plain)
                    .map_err(|_| FetchError::Transport)?;
            }
        }
        Ok((parse(&plain), presented.ok_or(FetchError::Transport)?))
    }

    fn send(&mut self, request: ProviderRequest<'_>) -> Result<ProviderReply, FetchError> {
        let (status, body, nonce) = match request {
            ProviderRequest::Get(url) => self.call("GET", [url.as_bytes(), &[], &[], &[]]),
            ProviderRequest::UserInfo(get) => self.call("GET", [get.url().as_bytes(), get.authorization(), &[], &[]]),
            ProviderRequest::Api(..) => return Err(FetchError::Transport),
            ProviderRequest::Post(post) => {
                let auth = post.authorization().unwrap_or_default();
                let dpop = post.dpop().unwrap_or_default().as_bytes();
                if let Some(identity) = post.tls_identity() {
                    let headers = [("Authorization", auth), ("DPoP", dpop)];
                    let ((status, body, nonce), leaf) = self.mutual(identity, post.url(), |_| {
                        Ok(http("POST", post.url(), &headers, post.body()))
                    })?;
                    return Ok(ProviderReply::new(status, body, nonce).with_certificate(leaf));
                }
                self.call("POST", [post.url().as_bytes(), auth, post.body(), dpop])
            }
        };
        (status != 0)
            .then(|| ProviderReply::new(status, body, nonce))
            .ok_or(FetchError::Transport)
    }
}

type SiteError = Failure<memory::Error>;

fn discover(host: &mut Host, config: &Config<'_>, count: usize) -> Result<(), SiteError> {
    let issuer = Issuer::new(config, Limits::default())?;
    let rp = RelyingParty::new(Id::new("example", "client").unwrap(), vec![issuer], Limits::default())?;
    for _ in 0..count {
        let Refresh::Fetch(fetch) = rp.refresh(config.issuer, now())? else {
            return Err(Error::Document.into());
        };
        let (status, body, _) = host.call("GET", [fetch.url().as_bytes(), &[], &[], &[]]);
        rp.install(
            fetch,
            Ok(Fetched {
                status,
                body: &body,
                presented: None,
            }),
            now(),
        )?;
    }
    Ok(())
}

fn run(peer: &Arc<Mutex<Host>>, keys: &Keys, registration: &str) -> Result<String, SiteError> {
    let mut fields = registration.split('\n');
    let [module, issuer, origin, mode, secret] = core::array::from_fn(|_| fields.next().expect("client field"));
    // A FAPI 2.0 plan gives its client authentication, token binding, request, response and resource.
    // A federation gives the place of the signed request, its trust anchor with the key set, and the superior.
    let profile: Vec<&str> = fields.collect();
    let redirect = format!("{origin}/provider/callback/oidf");
    let (security, algorithms) = match profile.as_slice() {
        [] => (downgraded(ClientAuth::Basic(secret)), &[Algorithm::Rs256]),
        [request, _, _, _] => (
            Security {
                par: if *request == "pushed" { Par::Pushed } else { Par::Off },
                jar: Jar::Signed,
                ..downgraded(ClientAuth::PrivateKeyJwt(&keys.client))
            },
            &[Algorithm::Es256],
        ),
        [auth, binding, request, response, _] => (
            Security {
                client_auth: match *auth {
                    "mtls" => ClientAuth::TlsClient(TlsMethod::Pki, &keys.tls),
                    _ => ClientAuth::PrivateKeyJwt(&keys.client),
                },
                token_binding: match *binding {
                    "mtls" => TokenBinding::Certificate(&keys.tls),
                    _ => TokenBinding::Dpop(&keys.dpop),
                },
                par: Par::Pushed,
                jar: if *request == "unsigned" { Jar::Off } else { Jar::Signed },
                jarm: if *response == "jarm" { Jarm::Signed } else { Jarm::Off },
            },
            &[Algorithm::Ps256],
        ),
        _ => panic!("unknown client profile"),
    };
    let freshness = trust::Freshness {
        max_age: Duration::from_secs(300),
        uncertainty: Duration::from_secs(1),
        propagation: Duration::from_secs(301),
        retry: Duration::from_millis(1),
    };
    let mut config = Config::discovery(issuer, "rsauthnz", &redirect, security, algorithms, freshness);
    let federation = match profile.as_slice() {
        &[_, id, key_set, superior] => {
            let key_set = key_set.as_bytes();
            Some((TrustAnchor { id, key_set }, superior))
        }
        _ => None,
    };
    if let Some((anchor, superior)) = &federation {
        config.client_id = origin;
        config.metadata = Metadata::Federation(Federation {
            freshness,
            anchors: slice::from_ref(anchor),
            intermediates: if *superior == anchor.id {
                &[]
            } else {
                slice::from_ref(superior)
            },
            algorithms,
        });
    }
    config.verification = Verification::SignIn;
    config.response_mode = match mode {
        "query" => ResponseMode::Query,
        "form_post" => ResponseMode::FormPost,
        _ => panic!("unknown response mode"),
    };
    if module.starts_with("discovery-") && profile.is_empty() {
        let count = if module == "discovery-jwks-uri-keys" { 2 } else { 1 };
        discover(&mut peer.lock().unwrap(), &config, count)?;
        return Ok("discovered".into());
    }

    let io = Arc::clone(peer);
    let builder = Auth::builder(origin, "Example").identity_providers(&[config], custody(), move |request| {
        let reply = io.lock().unwrap().send(request);
        Box::pin(async move { reply })
    })?;
    let builder = match profile.as_slice() {
        [] => builder.provider_user_info(issuer, &format!("{issuer}userinfo"), &["profile"])?,
        [_, _, _, superior] => builder.federation_entity(Entity {
            keys: vec![keys.entity.clone()],
            superiors: vec![(*superior).into()],
            client_keys: Vec::new(),
        })?,
        [.., resource] => {
            let api = resource.split('/').take(3).collect::<Vec<_>>().join("/");
            builder.provider_api(issuer, &api, &[])?
        }
    };
    // A fresh memory store rejects logout tokens inside its startup replay window.
    // Model an established site. All provider traffic uses the live clock.
    let time = now();
    let start = time
        .estimate()
        .checked_sub(CLOCK_SKEW_MAX.checked_mul(2).unwrap())
        .unwrap();
    let setup = Arc::new(Mutex::new(Some(Reading::new(
        start,
        time.bound(),
        ReadingSource::Caller,
    ))));
    let clock = {
        let setup = Arc::clone(&setup);
        move || setup.lock().unwrap().unwrap_or_else(now)
    };
    let store = Memory::new(Schedule::None).with_clock(Arc::new(clock.clone()));
    let site = ready(builder.build(store, &custody(), clock))?;
    *setup.lock().unwrap() = None;
    if let Some(entity) = ready(site.entity_configuration())? {
        let mut host = peer.lock().unwrap();
        host.call("entity", [&[], &[], entity.as_bytes(), &[]]);
    }
    let name = Name::new("alice").unwrap();
    let login = |action| {
        let start = ready(site.provider_start(issuer, action))?;
        let (status, bytes, _) = peer
            .lock()
            .unwrap()
            .call("authorize", [start.address.as_bytes(), &[], &[], &[]]);
        if status != 200 {
            return Err(SiteError::Provider(Error::Provider));
        }
        let callback = match config.response_mode {
            ResponseMode::Query => Callback::Query(core::str::from_utf8(&bytes).map_err(|_| Error::ResponseMode)?),
            ResponseMode::FormPost => Callback::Form(&bytes),
        };
        let opened = ready(site.provider_finish(&redirect, callback, &start.binding, None, Client::UNKNOWN))?
            .expect("a sign-up or sign-in opens a session");
        ready(site.session(opened.session.identifier()))
    };
    let (access, account) = login(ProviderAction::SignUp(&name))?;
    if let [_, _, _, _, resource] = profile.as_slice() {
        // Only an API sign-in of a linked identity keeps a grant. The suite ends at the resource.
        // Each request of a plan has its one configured scope, so the grant names no scope beside `openid`.
        let (access, account) = login(ProviderAction::Api(&[]))?;
        let link = ready(site.provider_links(&account))?.pop().expect("the link");
        let fetch = |reason| SiteError::Provider(Error::Fetch(reason));
        let mut nonce = None;
        for _ in 0..2 {
            let request = ready(site.provider_request(&access, &link, "GET", resource, nonce.as_deref()))?;
            let dpop = request.dpop().unwrap_or_default().as_bytes();
            let mut host = peer.lock().unwrap();
            let (status, _, challenge) = match request.tls_identity() {
                Some(identity) => {
                    let send = |leaf| {
                        let headers = [("Authorization", request.authorization(Some(leaf))?), ("DPoP", dpop)];
                        Ok(http("GET", resource, &headers, &[]))
                    };
                    host.mutual(identity, resource, send).map_err(fetch)?.0
                }
                None => host.call(
                    "GET",
                    [
                        resource.as_bytes(),
                        request.authorization(None).map_err(fetch)?,
                        &[],
                        dpop,
                    ],
                ),
            };
            // RFC 9449 section 9: a resource server asks for its nonce once, with 401 and a `DPoP-Nonce` field.
            if status == 401 && nonce.is_none() && challenge.is_some() {
                nonce = challenge;
                continue;
            }
            return Ok(format!("api-{status}"));
        }
        return Ok("api-nonce".into());
    }
    if matches!(module, "signing-key-rotation" | "peers") {
        let (_, again) = login(ProviderAction::SignIn)?;
        assert_eq!(account.account(), again.account());
    }
    if !module.starts_with("rp-") {
        return Ok("signed-in".into());
    }

    let logout = ready(site.provider_sign_out(&access))?;
    let form = format!(
        "{}\n{}\n{}\n{}",
        logout.client_id,
        logout.post_logout_redirect_uri,
        logout.state,
        logout.id_token_hint()
    );
    let (status, token, _) = peer
        .lock()
        .unwrap()
        .call("logout", [logout.endpoint.as_bytes(), &[], form.as_bytes(), &[]]);
    if status != 200 {
        return Ok("missing-delivery".into());
    }
    let code = match ready(site.backchannel_logout(&token)) {
        Ok(()) => "200",
        Err(Failure::Provider(Error::Logout)) => "400",
        Err(_) => "500",
    };
    let (status, _, _) = peer.lock().unwrap().call("deliver", [code.as_bytes(), &[], &[], &[]]);
    Ok(format!("logout-{code}-{status}"))
}

#[test]
#[ignore = "OpenID Foundation RP plans on an isolated Docker host"]
fn foundation_relying_party_plans() {
    run_plans("foundation.py", "openid");
}

#[test]
#[ignore = "OpenID Federation RP plans on an isolated Docker host"]
fn foundation_federation_plans() {
    run_plans("foundation.py", "federation");
}

#[test]
#[ignore = "containers of simplesamlphp-module-oidc and lighthouse on an isolated Docker host"]
fn a_person_signs_in_at_a_provider_of_another_federation_software() {
    run_plans("peers.py", "peers");
}

fn run_plans(script: &str, group: &str) {
    // The world keeps the custody directory of the client keys until the end.
    let mut world = World::new();
    let ca = tls::enroll(&mut world, 30);
    let key = tls::enroll(&mut world, 31);
    let leaf = tls::issue(&mut world, &ca, &key, tls::CLIENT);
    let keys = Keys {
        client: client_key(&[32; 16], Algorithm::Es256),
        entity: client_key(&[34; 16], Algorithm::Es256),
        dpop: client_key(&[33; 16], Algorithm::Es256),
        tls: TlsIdentity::new(&key, &leaf).unwrap(),
    };
    let child = Command::new("python3")
        .arg("-I")
        .arg(format!("{}/tests/oidc/{script}", env!("CARGO_MANIFEST_DIR")))
        .arg(group)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = DropGuard::new(child, |mut child| {
        let status = child.wait();
        if !std::thread::panicking() {
            assert!(status.unwrap().success(), "see the plan records");
        }
    });
    let mut host = Host {
        input: child.stdin.take().unwrap(),
        output: BufReader::new(child.stdout.take().unwrap()),
        site: (String::new(), Vec::new()),
    };
    let jwks = jose::key_set(&[&keys.client]).unwrap();
    let (status, site, _) = host.call("client", [&[], &[], &[jwks.as_bytes(), b"\n", &leaf].concat(), &[]]);
    assert_eq!(status, 200);
    let (address, der) = site.split_at(site.iter().position(|&b| b == b'\n').expect("the suite address"));
    host.site = (String::from_utf8(address.to_vec()).unwrap(), der[1..].to_vec());
    let host = Arc::new(Mutex::new(host));
    let mut result = String::new();
    for _ in 0..=MODULES_MAX {
        let (status, data, _) = host.lock().unwrap().call("next", [&[], &[], result.as_bytes(), &[]]);
        if status == 204 {
            return;
        }
        assert_eq!(status, 200);
        result = match run(&host, &keys, core::str::from_utf8(&data).unwrap()) {
            Ok(action) => action,
            Err(Failure::Provider(error)) => format!("{error:?}"),
            Err(_) => "site-error".into(),
        };
    }
    panic!("too many suite modules")
}
