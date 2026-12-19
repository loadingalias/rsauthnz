# Extend provider sign-in

Use a [web profile](provider-sign-in.md#choose-a-web-profile) when the provider uses an existing source of identity.
A profile supplies registration data. An identity source verifies the response that identifies the subject.
Only a new verification method needs a library change.

## Add an OpenID Connect registration

1. Register a unique HTTPS callback. Pin the issuer and client ID in the application configuration.
2. Select the [client protections](provider-sign-in.md#choose-the-client-protections) and ID token algorithms for that registration.
   Use discovery to confirm the configuration. A response cannot add an algorithm or remove a protection.
3. Pass the configuration to [`identity_providers`](quickstart.md#sign-in-with-a-provider).
   This example uses existing client and DPoP keys in custody and the [discovery freshness limits](provider-sign-in.md#configure-the-issuers).

```rust
use rsauthnz::crypto::Algorithm;
use rsauthnz::oidc::{Config, Security};

let work = Config::discovery(
    "https://accounts.example",
    "app",
    "https://app.example/provider/callback/work",
    Security::fapi2(&client_key, &dpop_key),
    &[Algorithm::Es256],
    freshness,
);
```

The registration uses a query callback and requires recent verification.
For a form callback, set `work.response_mode` to `ResponseMode::FormPost` on a mutable configuration.
For shared tenant keys or a signed client secret, see the [profile settings](provider-sign-in.md#choose-a-web-profile).
To compare the UserInfo subject with the verified ID token, [configure the subject check](provider-sign-in.md#check-the-openid-connect-userinfo-subject).

Check a valid sign-in and a refusal for another callback, audience, nonce and issuer.
The [profile tests](../../tests/oidc/profiles.rs) add a provider through `Config::discovery` alone.

## Reuse the OAuth user request

Use `Metadata::UserInfo` only if the provider accepts S256 and identifies the bearer token owner by a stable positive integer `id`.
Set `authorization_endpoint`, `token_endpoint` and `user_endpoint` to trusted HTTPS addresses.
Use an empty algorithm list, `Verification::SignIn`, and `ClientAuth::Post` or `ClientAuth::Basic`.
Set token binding, PAR, JAR and JARM to `Off`. The [GitHub constructor](../../src/oidc/profiles.rs) shows these settings.

The [host](provider-sign-in.md#get-the-oauth-user) sends the token only to the configured user endpoint.
Check that changing the login name leaves the subject unchanged. Refuse a missing, duplicate or invalid ID.
The result must give `Assertion::UserInfo` and no ID token.

## Add an identity source inside the library

The private [`IdentitySource` trait](../../src/oidc/mod.rs) prevents applications from creating a verified sign-in from unchecked claims.
Use the [OAuth user response](../../src/oidc/user_info.rs) as an example.

1. Define the trusted configuration, the proof of identity and the stable subject for this method.
   Keep each provider name in configuration. Never select a method or address from response data.
2. Bind the method to the login transaction. Refuse an exchange that started with another method.
   Give the host a bounded request for any additional network operation. Consume its response once.
3. Implement `IdentitySource::verify` for the response. Check the issuer, transaction and time bounds that the proof needs.
   Reject ambiguous input before you return an `Identity`. Include an ID token only after verification.
4. Record the method in `Assertion`. Use `Transaction::verify` for expiry, evidence and the one-use commit data.
   Keep [account linking](account-linking.md) and session creation on the common commit path.
5. Test a valid proof, a proof for another login, a replay, each input limit and a lost response.
   Check the evidence and scan freed memory for credentials. Add a [fuzz target](fuzzing.md) for each new parser.

Controlled responses check the verification method. Record a live run separately for each provider that you support.
