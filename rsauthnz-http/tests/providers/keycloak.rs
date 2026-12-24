//! The Python host runs a disposable HTTPS provider and submits its forms without a browser.
//! The production client handles discovery, the grants, token checks and account commits.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::SystemTime;

use rsauthnz::account::Name;
use rsauthnz::auth::ProviderAction;
use rsauthnz::client::Client;
use rsauthnz::oidc::{Callback, ClientAuth, Jar, Jarm, Par, ResponseMode, TokenBinding};

use super::{
    Algorithm, Arc, AtomicU64, Auth, Browser, Config, Duration, FORM, FetchError, FileCustody, Freshness, Isolation,
    Memory, Mutex, ORIGIN, ProviderReply, ProviderRequest, QUERY, Reading, ReadingSource, Request, Routes, Schedule,
    Security, Site, StatusCode, ready,
};

const ISSUER: &str = "https://127.0.0.1:8443/realms/example";
const CLAIMED: &str = "https://app.example/native";
const FRESHNESS: Freshness = Freshness {
    max_age: Duration::from_secs(300),
    uncertainty: Duration::from_secs(1),
    propagation: Duration::from_secs(301),
    retry: Duration::from_secs(5),
};

// A private pipe keeps the form bodies, credentials and replies out of arguments and logs.
struct Host {
    child: Child,
    replies: BufReader<ChildStdout>,
}

impl Drop for Host {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let status = self.child.wait().expect("provider teardown");
        if !std::thread::panicking() {
            assert!(status.success(), "provider teardown failed");
        }
    }
}

impl Host {
    fn start() -> Self {
        let mut child = Command::new("python3")
            .args([
                "-I",
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/providers/keycloak.py"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("Python host");
        let replies = BufReader::new(child.stdout.take().expect("host replies"));
        Self { child, replies }
    }

    fn call(&mut self, operation: &str, url: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let input = self.child.stdin.as_mut().expect("host request");
        writeln!(input, "{operation} {} {}", url.len(), body.len()).expect("host operation");
        input.write_all(url.as_bytes()).expect("provider address");
        input.write_all(body).expect("provider body");
        input.flush().expect("host flush");
        let mut line = String::new();
        self.replies.read_line(&mut line).expect("host header");
        let (status, size) = line.trim_end().split_once(' ').expect("host response");
        let size = size.parse::<usize>().expect("reply size");
        assert!(size <= 128 * 1024);
        let mut bytes = vec![0; size];
        self.replies.read_exact(&mut bytes).expect("reply body");
        (status.parse().expect("reply status"), bytes)
    }

    fn act(&mut self, operation: &str, address: &str, body: &[u8]) -> String {
        let (status, output) = self.call(operation, address, body);
        assert_eq!(status, 200, "host action {operation}");
        String::from_utf8(output).expect("host text")
    }

    fn send(&mut self, request: ProviderRequest<'_>) -> Result<ProviderReply, FetchError> {
        let (status, body) = match request {
            ProviderRequest::UserInfo(_) | ProviderRequest::Api(..) => return Err(FetchError::Transport),
            ProviderRequest::Get(url) => self.call("GET", url, &[]),
            ProviderRequest::Post(request) => {
                if request.tls_identity().is_some() {
                    return Err(FetchError::TlsIdentity);
                }
                assert!(request.authorization().is_none() && request.dpop().is_none());
                self.call("POST", request.url(), request.body())
            }
        };
        Ok(ProviderReply::new(status, body, None))
    }
}

fn now() -> Reading {
    let time = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("system time");
    Reading::new(time, Some(Duration::from_secs(1)), ReadingSource::Caller)
}

fn build(host: &Arc<Mutex<Host>>, config: Config<'_>, path: &str) -> Auth<Memory> {
    let host = Arc::clone(host);
    let custody = || FileCustody::open(std::path::Path::new(path), Isolation::User).expect("file custody");
    let store = Memory::new(Schedule::None).with_clock(Arc::new(now));
    let builder = Auth::builder(ORIGIN, "Example")
        .identity_providers(&[config], custody(), move |request| {
            let reply = host.lock().expect("provider host").send(request);
            Box::pin(async move { reply })
        })
        .expect("client configuration");
    ready(builder.build(store, &custody(), now)).expect("site")
}

fn browser(host: &Arc<Mutex<Host>>, path: &str, secret: &str, mode: ResponseMode) {
    let route = if mode == ResponseMode::Query { QUERY } else { FORM };
    let security = Security {
        client_auth: ClientAuth::Post(secret),
        token_binding: TokenBinding::Off,
        par: Par::Off,
        jar: Jar::Off,
        jarm: Jarm::Off,
    };
    let redirect = format!("{ORIGIN}{route}");
    let mut config = Config::discovery(ISSUER, "web", &redirect, security, &[Algorithm::Rs256], FRESHNESS);
    config.response_mode = mode;
    let site = Site {
        routes: Routes::new(build(host, config, path)).expect("provider routes"),
        seconds: Arc::new(AtomicU64::new(0)),
    };
    let mut browser = Browser::default();
    let body = format!(r#"{{"issuer":"{ISSUER}","name":"alice"}}"#);
    let address = site.post(&mut browser, "/provider/sign-up", body.as_bytes());
    let data = host
        .lock()
        .expect("provider host")
        .act("web", &redirect, address.as_bytes());
    let request = match mode {
        ResponseMode::Query => Request::get(format!("{route}?{data}")).body(String::new()),
        ResponseMode::FormPost => Request::post(route)
            .header("origin", "https://127.0.0.1:8443")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(data.clone()),
    };
    let page = ready(site.routes.serve(request.expect("callback request")));
    assert_eq!(page.status(), StatusCode::OK);
    assert!(
        core::str::from_utf8(page.body())
            .expect("callback page")
            .contains(&super::b64(data.as_bytes()))
    );
    site.post(&mut browser, route, data.as_bytes());
    assert!(browser.0.is_some() && browser.3.is_none());
}

#[test]
#[ignore = "provider interop on a temporary host with Docker and Keycloak"]
fn keycloak_accepts_native_device_query_and_form_post_sign_in() {
    let mut peer = Host::start();
    let path = peer.act("custody", "", &[]);
    let loopback = peer.act("loopback", "", &[]);
    let secret = peer.act("registration", "", &[]);
    let host = Arc::new(Mutex::new(peer));
    let name = Name::new("alice").expect("name");
    for redirect in [loopback.as_str(), CLAIMED] {
        let config = Config::native(ISSUER, "native", redirect, &[Algorithm::Rs256], FRESHNESS);
        let auth = build(&host, config, &path);
        let start = ready(auth.provider_start(ISSUER, ProviderAction::SignUp(&name))).expect("native start");
        let query = host
            .lock()
            .expect("provider host")
            .act("native", redirect, start.address.as_bytes());
        let opened =
            ready(auth.provider_finish(redirect, Callback::Query(&query), &start.binding, None, Client::UNKNOWN))
                .expect("native exchange")
                .expect("native session");
        let (first, _) = ready(auth.session(opened.session.identifier())).expect("native account");
        if redirect == CLAIMED {
            continue;
        }
        let mut device = ready(auth.device_start(ISSUER, ProviderAction::SignIn)).expect("device start");
        host.lock()
            .expect("provider host")
            .act("verify", device.verification_uri(), device.user_code().as_bytes());
        let wait = device
            .next_poll()
            .expect("first poll")
            .saturating_sub(now().earliest().expect("clock bound"));
        std::thread::sleep(wait);
        let second = ready(auth.device_poll(&mut device, Client::UNKNOWN))
            .expect("device exchange")
            .expect("approved device");
        let (next, _) = ready(auth.session(second.session.identifier())).expect("device account");
        assert_eq!(first.session().account(), next.session().account());
    }
    browser(&host, &path, &secret, ResponseMode::Query);
    browser(&host, &path, &secret, ResponseMode::FormPost);
}
