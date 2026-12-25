//! Device sign-up and sign-in with the public client of a temporary Keycloak realm.

#[path = "../../shared/keycloak.rs"]
mod keycloak;

use keycloak::{FRESHNESS, Host, ISSUER};
use rsauthnz::account::Name;
use rsauthnz::auth::{Auth, ProviderAction};
use rsauthnz::client::Client;
use rsauthnz::id::Human;
use rsauthnz::oidc::{Config, LOGIN_LIFETIME};

use super::{Algorithm, Arc, ChaCha20Rng, Failure, Id, Memory, Schedule, clock, ready};

#[expect(clippy::print_stdout, reason = "the command reports only the completed steps")]
pub(super) fn run(random: ChaCha20Rng) -> Result<(), Failure> {
    let host = Host::start(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../rsauthnz-http/tests/providers/keycloak.py"
    ))?;
    let redirect = host.act("loopback", "", &[])?;
    let config = Config::native(ISSUER, "native", &redirect, &[Algorithm::Rs256], FRESHNESS);
    let builder = Auth::builder("https://localhost", "Local CLI").random(random);
    let builder = host.configure(builder, config, host.custody()?)?;
    let store = Memory::new(Schedule::None).with_clock(Arc::new(clock));
    let auth = ready(builder.build(store, &host.custody()?, clock))?;

    let account = approve(&auth, &host, ProviderAction::SignUp(&Name::new("alice")?))?;
    println!("Device sign-up completed. The CLI closed the first session.");
    let signed_in = approve(&auth, &host, ProviderAction::SignIn)?;
    if signed_in != account {
        return Err("Device sign-in opened a different account.".into());
    }
    drop(auth);
    host.stop()?;
    println!("Device sign-in opened the same account. The CLI closed the session and removed the realm.");
    Ok(())
}

fn approve(auth: &Auth<Memory>, host: &Host, action: ProviderAction<'_>) -> Result<Id<Human>, Failure> {
    let mut device = ready(auth.device_start(ISSUER, action))?;
    // The form client acts as the person at the verification page. Never put the code in the address.
    host.act("verify", device.verification_uri(), device.user_code().as_bytes())?;
    // The provider interval is at least one second. Only a known pending result permits another poll.
    for _ in 0..LOGIN_LIFETIME.as_secs() {
        let next = device.next_poll().ok_or("Device approval ended.")?;
        std::thread::sleep(next.saturating_sub(clock().earliest()?));
        if let Some(opened) = ready(auth.device_poll(&mut device, Client::UNKNOWN))? {
            let (access, _) = ready(auth.session(opened.session.identifier()))?;
            ready(auth.sign_out(&access))?;
            return Ok(access.session().account().clone());
        }
    }
    Err("Device approval timed out.".into())
}
