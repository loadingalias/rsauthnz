//! A complete OAuth exchange consumes an untrusted authenticated user response.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{Assertion, Callback, Config, Error, Fetched, Issuer, USER_INFO_BYTES_MAX};
use rsauthnz_fuzz::{Keys, Site, now, parameter, ready};

const REDIRECT: &str = "https://app.example/callback";

fn reply(body: &[u8]) -> Fetched<'_> {
    Fetched {
        status: 200,
        body,
        presented: None,
    }
}

fuzz_target!(|body: &[u8]| {
    let config = Config::github("client", REDIRECT, "secret");
    let mut site = Site::new(vec![
        Issuer::new(&config, Limits::default()).expect("the fixed profile"),
    ]);
    let (binding, url) = site.login(config.issuer);
    let query = format!("code=ok&state={}", parameter(&url, "state"));
    let callback = site
        .rp
        .callback(&mut site.memory, REDIRECT, Callback::Query(&query), &binding, now());
    let mut exchange = ready(callback).expect("a callback");
    ready(exchange.request(&site.rp, None, &Keys, now(), &mut site.random)).expect("a token request");
    let token = reply(br#"{"token_type":"bearer","access_token":"opaque"}"#);
    let request = exchange
        .user_info(&site.rp, Ok(token), now())
        .expect("an authenticated GET");
    let result = request.finish(Ok(reply(body)), now());
    if body.len() > USER_INFO_BYTES_MAX {
        assert!(matches!(result, Err(Error::Claims)), "oversize user response");
    } else if let Ok(login) = result {
        assert_eq!(login.evidence().assertion, Assertion::UserInfo);
        assert!(login.evidence().auth_time.is_none());
    }
});
