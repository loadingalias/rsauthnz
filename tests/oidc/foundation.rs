//! The OpenID Foundation server controls its own plans. Each module gets a new site.
//! Only the key rotation case uses the same site twice.

use core::mem::DropGuard;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, Error as Failure, ProviderAction, ProviderReply, ProviderRequest};
use rsauthnz::client::Client;
use rsauthnz::oidc::{CLOCK_SKEW_MAX, Verification};
use rsauthnz_conformance::memory;

use super::{
    Algorithm, Callback, ClientAuth, Config, Duration, Error, FetchError, Fetched, Id, Issuer, Limits, Memory, Reading,
    ReadingSource, Refresh, RelyingParty, ResponseMode, Schedule, custody, downgraded, ready, trust,
};

const LIMIT: usize = 128 * 1024;
const MODULES_MAX: usize = 100;

fn now() -> Reading {
    let time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap();
    Reading::new(time, Some(Duration::from_secs(1)), ReadingSource::Caller)
}

// Only the private pipe carries provider data. The header gives the byte lengths of the three fields.
struct Host {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Host {
    fn call(&mut self, op: &str, url: &str, header: &[u8], body: &[u8]) -> (u16, Vec<u8>) {
        writeln!(self.input, "{op} {} {} {}", url.len(), header.len(), body.len()).unwrap();
        for part in [url.as_bytes(), header, body] {
            self.input.write_all(part).unwrap();
        }
        self.input.flush().unwrap();
        let mut line = String::new();
        self.output.by_ref().take(32).read_line(&mut line).unwrap();
        let (status, size) = line.trim_end().split_once(' ').expect("suite host reply");
        let size = size.parse::<usize>().unwrap();
        assert!(size <= LIMIT);
        let mut reply = vec![0; size];
        self.output.read_exact(&mut reply).unwrap();
        (status.parse().unwrap(), reply)
    }

    fn send(&mut self, request: ProviderRequest<'_>) -> Result<ProviderReply, FetchError> {
        let (status, body) = match request {
            ProviderRequest::Get(url) => self.call("GET", url, &[], &[]),
            ProviderRequest::UserInfo(get) => self.call("GET", get.url(), get.authorization(), &[]),
            ProviderRequest::Post(post) => {
                assert!(post.dpop().is_none() && post.tls_identity().is_none());
                self.call("POST", post.url(), post.authorization().unwrap(), post.body())
            }
        };
        (status != 0)
            .then(|| ProviderReply::new(status, body, None))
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
        let (status, body) = host.call("GET", fetch.url(), &[], &[]);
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

fn run(peer: &Arc<Mutex<Host>>, registration: &str) -> Result<String, SiteError> {
    let mut fields = registration.lines();
    let [module, issuer, origin, mode, secret] = core::array::from_fn(|_| fields.next().expect("client field"));
    let redirect = format!("{origin}/provider/callback/oidf");
    let mut config = Config::discovery(
        issuer,
        "rsauthnz",
        &redirect,
        downgraded(ClientAuth::Basic(secret)),
        &[Algorithm::Rs256],
        trust::Freshness {
            max_age: Duration::from_secs(300),
            uncertainty: Duration::from_secs(1),
            propagation: Duration::from_secs(301),
            retry: Duration::from_millis(1),
        },
    );
    config.verification = Verification::SignIn;
    config.response_mode = match mode {
        "query" => ResponseMode::Query,
        "form_post" => ResponseMode::FormPost,
        _ => panic!("unknown response mode"),
    };
    if module.starts_with("discovery-") {
        let count = if module == "discovery-jwks-uri-keys" { 2 } else { 1 };
        discover(&mut peer.lock().unwrap(), &config, count)?;
        return Ok("discovered".into());
    }

    let io = Arc::clone(peer);
    let builder = Auth::builder(origin, "Example").identity_providers(&[config], custody(), move |request| {
        let reply = io.lock().unwrap().send(request);
        Box::pin(async move { reply })
    })?;
    let builder = builder.provider_user_info(issuer, &format!("{issuer}userinfo"), &["profile"])?;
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
    let name = Name::new("alice").unwrap();
    let login = |action| {
        let start = ready(site.provider_start(issuer, action))?;
        let (status, bytes) = peer.lock().unwrap().call("authorize", &start.address, &[], &[]);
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
    if module == "signing-key-rotation" {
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
    let (status, token) = peer
        .lock()
        .unwrap()
        .call("logout", &logout.endpoint, &[], form.as_bytes());
    if status != 200 {
        return Ok("missing-delivery".into());
    }
    let code = match ready(site.backchannel_logout(issuer, &token)) {
        Ok(()) => "200",
        Err(Failure::Provider(Error::Logout)) => "400",
        Err(_) => "500",
    };
    let (status, _) = peer.lock().unwrap().call("deliver", code, &[], &[]);
    Ok(format!("logout-{code}-{status}"))
}

#[test]
#[ignore = "OpenID Foundation RP plans on an isolated Docker host"]
fn foundation_relying_party_plans() {
    let child = Command::new("python3")
        .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/oidc/foundation.py")])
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
    let host = Arc::new(Mutex::new(Host {
        input: child.stdin.take().unwrap(),
        output: BufReader::new(child.stdout.take().unwrap()),
    }));
    let mut result = String::new();
    for _ in 0..=MODULES_MAX {
        let (status, data) = host.lock().unwrap().call("next", "", &[], result.as_bytes());
        if status == 204 {
            return;
        }
        assert_eq!(status, 200);
        result = match run(&host, core::str::from_utf8(&data).unwrap()) {
            Ok(action) => action,
            Err(Failure::Provider(error)) => format!("{error:?}"),
            Err(_) => "site-error".into(),
        };
    }
    panic!("too many suite modules")
}
