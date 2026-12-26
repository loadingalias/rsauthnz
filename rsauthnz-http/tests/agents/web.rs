//! The signatures of an agent for other sites (Web Bot Auth), and the interop run with the verifier of Cloudflare. Install
//! the verifier in a directory outside the repository, then run the test:
//!
//! ```text
//! npm install --prefix <dir> --ignore-scripts --save-exact web-bot-auth@0.3.0
//! RSAUTHNZ_WEB_BOT_AUTH=<dir> cargo xtask test -p rsauthnz-http --run-ignored only -E 'test(web_bot_auth)'
//! ```

use std::process::Command;

use rsauthnz::custody::Handle;
use rsauthnz::id::Agent;
use rsauthnz_http::client::Client;
use rscodec::base64::Profile::Standard;

use super::client::with_web_key;
use super::*;

/// The permission of each agent of these tests.
const READ: &str = r#"{"resource":"test:doc-1","action":"test:doc.read"}"#;

/// A site with an agent of `alice` that has its key for other sites.
struct World {
    site: Site,
    browser: Browser,
    client: Client,
    web: Handle,
    agent: Id<Agent>,
}

/// The key set of the agent with the identifier value `agent`, which a verifier gets with no cookie.
fn keys(site: &Site, agent: &str) -> String {
    let path = format!("/agents/keys/{agent}");
    let (status, keys) = site.send(&mut Browser::default(), "GET", &path, b"");
    assert_eq!(status, StatusCode::OK, "{keys}");
    keys
}

impl World {
    fn new(name: &str) -> Self {
        let site = Site::new(name);
        let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
        let (client, web) = with_web_key(&site, &[]);
        let grant = format!(r#"{{"deadline":{},"permissions":[{READ}]}}"#, START + 3_600);
        let offered = site.post(&mut browser, "/agents/offer", grant.as_bytes());
        let agent = ready(client.pair(member(&offered, "code"), "shopper")).expect("the agent");
        // The memory binding refuses each signature from before its start plus the skew of an agent and twice the bound.
        site.advance(60);
        ready(client.add_web_key(&agent, &web)).expect("the key for other sites");
        Self {
            site,
            browser,
            client,
            web,
            agent,
        }
    }

    /// A signed request to another site.
    fn request(&self) -> Request<()> {
        let mut request = Request::get("https://Shop.example:443/cart?item=1")
            .body(())
            .expect("a request");
        ready(self.client.sign_web(&self.agent, &self.web, &mut request)).expect("a signed request");
        request
    }

    fn end(&mut self) {
        let body = format!(r#"{{"agent":"{}"}}"#, self.agent);
        self.site.revoke(&mut self.browser, "/agents/revoke", body.as_bytes());
    }
}

/// Contract: the address in a signed request gives the key that verifies it, over the components that Web Bot Auth
/// names, until the owner ends the agent. The same key again changes nothing. No other agent has the key.
#[test]
fn another_site_recognizes_an_agent_until_its_owner_ends_it() {
    let mut world = World::new("web-key");
    let request = world.request();
    let field = |name| request.headers()[name].to_str().expect("a text field");
    let agent = world.agent.clone();
    let value = agent.value();
    let address = format!("{ORIGIN}/agents/keys/{value}");
    assert_eq!(field("signature-agent"), format!(r#"agent="{address}""#));
    let input = field("signature-input").trim_prefix("agent=");
    let base = format!(
        "\"@method\": GET\n\"@authority\": shop.example\n\"@path\": /cart\n\"signature-agent\";key=\"agent\": \
         \"{address}\"\n\"@signature-params\": {input}"
    );
    let text = field("signature").trim_prefix("agent=:").trim_suffix(":");
    let mut signature = [0; 64];
    Standard.decode(text.as_bytes(), &mut signature).expect("base64");
    let mut budget = SignatureBudget::new(&Limits::default());
    assert_eq!(world.web.verify(base.as_bytes(), &signature, &mut budget), Ok(true));

    let served = keys(&world.site, value);
    assert_eq!(decoded(member(&served, "x")), world.web.public_key());
    assert!(
        input.contains(&format!(r#"keyid="{}""#, member(&served, "kid"))),
        "{input}"
    );
    ready(world.client.add_web_key(&world.agent, &world.web)).expect("the same key again");
    assert_eq!(keys(&world.site, value), served);
    let other = AgentKey::new(9);
    let (other, _) = world.site.granted(&mut world.browser, &other, READ);
    let (_, other) = other.rsplit_once(':').expect("an identifier");
    assert_eq!(keys(&world.site, other), r#"{"keys":[]}"#);

    world.end();
    assert_eq!(keys(&world.site, value), r#"{"keys":[]}"#);
}

/// Contract: only the current key of an agent adds its key for other sites. The signature of another key refuses, and so
/// does the signature of a replaced key, whose credential has not ended.
#[test]
fn only_the_current_key_of_an_agent_adds_its_key_for_other_sites() {
    let site = Site::new("web-key-proof");
    let (mut browser, _) = site.signed_in("alice", &Passkey::new(Algorithm::Ed25519, -8, 1));
    let [key, next, other] = [9, 10, 11].map(AgentKey::new);
    let (agent, credential) = site.granted(&mut browser, &key, READ);
    site.advance(60);
    let add = |signer: &AgentKey, web: u8| {
        let body = format!(r#"{{"key":"{}"}}"#, base64url(&[web; 32]));
        let request = Request::post("/agents/web-key").header("content-type", "application/json");
        let request = request.body(body.into_bytes()).expect("a request");
        ready(site.routes.serve(site.signed(signer, &credential, request, web))).status()
    };
    assert_eq!(add(&other, 1), StatusCode::FORBIDDEN, "another key");
    assert_eq!(add(&key, 2), StatusCode::OK);
    site.rotated(&agent, [&key, &next], 2);
    assert_eq!(add(&key, 3), StatusCode::FORBIDDEN, "a replaced key");
    let (_, value) = agent.rsplit_once(':').expect("an identifier");
    assert_eq!(decoded(member(&keys(&site, value), "x")), [2; 32]);
}

/// Contract: the verifier of Cloudflare accepts the request of a live agent with the key set of its address, and
/// refuses it after the owner ends the agent.
#[test]
#[ignore = "an interop run: needs Node and the verifier in RSAUTHNZ_WEB_BOT_AUTH"]
fn the_web_bot_auth_verifier_accepts_a_live_agent_and_refuses_an_ended_one() {
    let dir = std::path::PathBuf::from(std::env::var("RSAUTHNZ_WEB_BOT_AUTH").expect("the directory of the verifier"));
    let script = dir.join("verify.mjs");
    std::fs::write(&script, include_str!("web_verifier.mjs")).expect("the script");
    let mut world = World::new("web-bot-auth");
    let request = world.request();
    let fields = request.headers().iter();
    let fields = fields.map(|(name, value)| format!("\"{name}\":{:?}", value.to_str().expect("a text field")));
    let fields = format!("{{{}}}", fields.collect::<Vec<_>>().join(","));
    let verify = |world: &World| {
        let now = world.site.now().estimate().as_secs().to_string();
        let keys = keys(&world.site, world.agent.value());
        let mut node = Command::new("node");
        node.arg(&script)
            .args([&request.uri().to_string(), &fields, &keys, &now]);
        let output = node.output().expect("node");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("text")
    };
    let accepted = verify(&world);
    println!("{accepted}");
    assert!(accepted.starts_with("accepted "), "{accepted}");
    world.end();
    let refused = verify(&world);
    println!("{refused}");
    assert!(refused.starts_with("refused "), "{refused}");
}
