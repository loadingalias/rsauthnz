# Fuzz the parsers

The fuzz targets of rsauthnz give hostile bytes to each parser that reads untrusted input, and check that each one
refuses before expensive work. They live in `fuzz/`, a separate Cargo workspace with its own
lock file. libFuzzer holds C++, so it stays out of each library closure.

## The targets

| Target | Entry points | What the target checks |
| --- | --- | --- |
| `cbor` | `cbor::decode`, `cbor::decode_prefix` | With the default limits and with [drawn limits](#drawn-limits): an input over `Limits::bytes` refuses, and each item that decodes encodes to the same bytes again, because the decoder takes only the deterministic encoding. An item that decodes within the drawn limits decodes within the defaults, and a refusal that names no limit is the same within the defaults |
| `cose` | `cose::Key::decode`, `cose::Sign1::decode` and `Sign1::verify`, `cose::Profile::verify` | With drawn limits: an input over `Limits::bytes` refuses, and a decode or a limit that refuses does no signature work. A signature check runs only for a `Sign1` that decodes |
| `credential` | `credential::Profile::verify` | With drawn limits: an artifact over `credential::MAX_BYTES` refuses with `Error::Size`, an artifact over `Limits::bytes` refuses, and a decode or a limit that refuses does no signature work |
| `passkey` | `passkey::Response::parse`, `RelyingParty::verify`, `passkey::Assertion::parse` | A response over 64 KiB refuses |
| `jose` | `jose::Profile::verify_jwt`, `jose::Profile::with_key_set` | A token over `jose::TOKEN_BYTES_MAX` refuses with `Error::Limit`. A key set over 128 KiB refuses |
| `document` | `bridge::Document::parse` | A client metadata document over `bridge::DOCUMENT_BYTES_MAX` refuses with `DocumentError::Size`. Each input is also a client identifier |
| `cache_control` | The `max_age` reader of the [HTTPS fetch](bearer-bridge.md#use-the-https-fetch) | A quoted extension cannot change the lifetime of a document. The reader also gets each input as a field value |
| `federation` | `oidc::RelyingParty::install` | A statement over `jose::TOKEN_BYTES_MAX` refuses. The target signs JSON inputs at each position in a direct chain. |
| `user_info` | `oidc::UserInfo::finish` | A body over `oidc::USER_INFO_BYTES_MAX` gives `Error::Claims`. A successful response gives only `Assertion::UserInfo` and no authentication time. |
| `device` | `oidc::DeviceRequest::finish` | A device authorization reply over `oidc::DEVICE_RESPONSE_BYTES_MAX` refuses with `Error::Malformed`. Each input gets a committed device start. |
| `logout` | `oidc::Issuer::verify_logout` | A form over `LOGOUT_BYTES_MAX` refuses. The target also signs JSON inputs to exercise the verified claims reader. |
| `discovery` | `oidc::RelyingParty::install` | The first byte selects the document. A discovery document over `oidc::DISCOVERY_BYTES_MAX` refuses with `Error::Document`. A key set installs after a fixed discovery document, and a key set over 128 KiB refuses |
| `callback` | `oidc::RelyingParty::callback` | A form over `oidc::CALLBACK_BYTES_MAX` refuses with `Error::Malformed`, for an issuer of plain responses and for an issuer of signed responses (JARM). The target also gives each input after the state of its login, and signs a JSON input as the claims of a signed response |
| `token` | `oidc::Exchange::finish` | A body over `oidc::TOKEN_RESPONSE_BYTES_MAX` refuses with `Error::Token`, as the answer `200` and as the refusal `400` of a token request with a DPoP proof. The target also signs a JSON input as the claims of an ID token, after the nonce of its login |
| `x509` | `x509::Certificate::parse`, `Certificate::verify`, `Certificate::timestamps` | An input over `CERTIFICATE_BYTES_MAX` refuses with `Error::Bytes`. A signature check runs only for a certificate that parses. A timestamp list with no trusted log gives no timestamp and does no signature work |
| `session` | `session::Identifier::parse` | A cookie value of another length than `IDENTIFIER_CHARS` refuses |
| `bootstrap` | `local::Bootstrap::parse` | No input panics |
| `agent` | `agent::Enrollment::parse`, `agent::Finish::parse`, `agent::Rotation::parse`, `agent::Loopback::parse` | A body over `agent::BODY_BYTES_MAX` and an address over `agent::LOOPBACK_BYTES_MAX` refuse |
| `recovery` | `recovery::Code::parse` | A text of more than 64 bytes, or with another number of digits than 32 outside the hyphens and spaces, refuses |
| `text` | `text::check` | No text panics: each run of the NFD form of a text that the check admits fits its fixed buffer |
| `export` | `export::Importer::read`, `Importer::finish` | With drawn limits: no item past `Limits::bytes` and 16 KiB more reads. Each write that the import waits for lands. The import pins the key of the seed, so the seed reaches the check of its manifest |
| `httpsig` | `httpsig::Profile::verify` | With drawn limits: a `Signature-Input` over `Limits::bytes` refuses with `Error::Field`, and no request verifies. The input gives the values of `Signature-Input`, `Signature`, `Content-Digest`, and `Agent-Credential`, and then the body, with a zero byte after each value |
| `receipt` | `receipt::Verifier::receipt`, `Verifier::checkpoint` | No input gives another record, place, or checkpoint than the stored ones of `tests/receipt/` |
| `postgres` | `rspostgres::Engine::receive` | The first byte selects the start and the split of the rest: the messages of the startup, or the replies to queries after a valid SCRAM exchange. No input panics, and a result holds at most `Limits::rows_max` rows |

A signature check charges its `SignatureBudget` before its work ([Bound the signature
checks](verification.md#bound-the-signature-checks)). Thus a budget that still has each check shows that no signature
work ran, and the targets read it from outside the crate.

Each target also fails on a panic, on a report of AddressSanitizer, and on one allocation of more than 16 MB. The
JSON reader and base64url are rscodec's, and rscodec fuzzes them. The `passkey`, `jose`, and `session` targets give
their input to the core entry points that call them.

The `callback` and `token` targets start one login on the memory binding of `rsauthnz-conformance`, and each input
uses that login. Each target stops at its start if a seed with valid claims does not pass. The `token` target reads no
access token and no refresh token: only an API sign-in of `Auth` keeps them.

## Drawn limits

A fuzzer reaches a limit only with an input that passes it, and in a short run libFuzzer makes no input of 64 KiB. So
`cbor`, `cose`, `credential`, `export`, and `httpsig` take their limits from the last 8 bytes of each input, as the `FuzzedDataProvider` of
libFuzzer takes its parameters from the end, and give the bytes before them to the parser:

| Bytes | Limit | Range |
| --- | --- | --- |
| 1–2 | `bytes`, little-endian | 0 to 65,535 |
| 3 | `depth` | 0 to 16 |
| 4–5 | `items`, little-endian | 0 to 1,024 |
| 6 | `map_keys` | 0 to 64 |
| 7–8 | `string_bytes`, little-endian | 0 to 16,384 |

Each limit is at most its default, so a short input passes each one. A run of 3 minutes reached the refusal of each
limit of the decoder ([Campaign record](#campaign-record)).
The production limit checks read these values as they read the defaults. `rsauthnz_fuzz::drawn` in `fuzz/src/lib.rs`
reads them. Eight `0xff` bytes give the default limits, with 65,535 for `bytes`. The other targets use the default
limits.

The `passkey` and `jose` targets read JSON with fixed bounds: 64 KiB for a passkey response, 16 KiB
(`jose::TOKEN_BYTES_MAX`) for a token, and 128 KiB for a key set. A drawn limit cannot change a fixed bound, so the
tests of the crate check these bounds in each run. `a_response_over_64_kib_refuses` and
`a_key_set_over_128_kib_refuses` read a text at the bound and one byte past it.
`a_signing_input_gives_only_tokens_that_verify` and `a_header_that_does_not_match_its_profile_refuses` verify a token
one byte under the bound and refuse one a byte over it.

## Seed a byte limit

The provider targets also read with fixed bounds. A campaign of these targets starts from each seed of this table
with spaces after it, up to its bound and to one byte past it:

| Seed | Bound | Bytes at the bound |
| --- | --- | --- |
| `discovery/discovery` | `oidc::DISCOVERY_BYTES_MAX`, after the byte that selects the document | 65,537 |
| `discovery/key-set` | 128 KiB for a key set, after the byte that selects the document | 131,073 |
| `jose/jwt` | `jose::TOKEN_BYTES_MAX` | 16,384 |
| `jose/key-set` | 128 KiB for a key set | 131,072 |
| `callback/code` | `oidc::CALLBACK_BYTES_MAX` | 17,408 |
| `token/response` | `oidc::TOKEN_RESPONSE_BYTES_MAX` | 32,768 |
| `user_info/response` | `oidc::USER_INFO_BYTES_MAX` | 16,384 |
| `device/response` | `oidc::DEVICE_RESPONSE_BYTES_MAX` | 8,192 |
| `logout/event` | `oidc::LOGOUT_BYTES_MAX` | 16,397 |
| `federation/leaf` | `jose::TOKEN_BYTES_MAX` | 16,384 |

JSON allows spaces after its value, so the discovery document, key sets, user response, device response and token response still parse at
their bound. Each other seed refuses for its form at its bound. Each seed refuses for its length one byte past its
bound, and its target fails if it does not.

Make the seeds in the corpus directories, which Git ignores:

```sh
pad() { cat "fuzz/seeds/$1"; head -c "$(($2 - $(wc -c <"fuzz/seeds/$1")))" /dev/zero | tr '\0' ' '; }
for seed in discovery/discovery:65537 discovery/key-set:131073 jose/jwt:16384 jose/key-set:131072 \
  callback/code:17408 token/response:32768 user_info/response:16384 device/response:8192 logout/event:16397 federation/leaf:16384; do
  name="${seed%:*}" bytes="${seed#*:}"
  mkdir -p "fuzz/corpus/${name%/*}"
  pad "$name" "$bytes" >"fuzz/corpus/${name%/*}/at-bound-${name#*/}"
  pad "$name" "$((bytes + 1))" >"fuzz/corpus/${name%/*}/past-bound-${name#*/}"
done
```

Then [run each target](#run-a-target) with `-max_len=131074`: one byte past the longest bound, with its first byte.

## Before you start

- The toolchain of `rust-toolchain.toml`, a nightly. cargo-fuzz needs one.
- cargo-fuzz 0.13.2. `machine update all` installs it.
- The host target. cargo-fuzz builds for the target of its own build, which can be another one, such as
  `x86_64-apple-darwin` on an aarch64 Mac. Give the host target to each command: `rustc -vV` names it as `host`.

## Run a target

1. Build the targets:

   ```sh
   cargo fuzz build --target aarch64-apple-darwin
   ```

2. Make the corpus directory of the target, and run the target for 3 minutes, from its seeds. libFuzzer refuses a
   corpus directory that does not exist:

   ```sh
   mkdir -p fuzz/corpus/x509
   cargo fuzz run --target aarch64-apple-darwin x509 fuzz/corpus/x509 fuzz/seeds/x509 -- \
     -max_total_time=180 -max_len=70000 -malloc_limit_mb=16 -timeout=10
   ```

   libFuzzer writes the new inputs to the first directory, `fuzz/corpus/<target>`, which Git ignores. The seeds in
   `fuzz/seeds/<target>` stay as they are. `-max_len=70000` lets an input pass each byte limit of 64 KiB. libFuzzer
   grows each input from the seeds, so a run of 3 minutes passes such a limit only with [drawn limits](#drawn-limits).

3. A run that ends at its time with no finding prints `Done` and its statistics. A finding stops the run, and
   libFuzzer writes its input to `fuzz/artifacts/<target>/`, which Git ignores. Run the target again with that file
   to reproduce it:

   ```sh
   cargo fuzz run --target aarch64-apple-darwin x509 fuzz/artifacts/x509/crash-<digest>
   ```

A finding is a defect of the parser that it names. Fix it in the parser, and add a regression test with the input in
the main workspace, next to the tests of that parser.

The build keeps the overflow checks and the debug assertions on, as each profile of the main workspace does.
`cargo xtask check` formats and lints the targets without the libFuzzer link, so it builds no C++, and an API change
cannot break a target with no notice. A campaign is a heavy check: run one only for a named risk, and with the
approval of the owner.

## The seeds

| Directory | Seeds |
| --- | --- |
| `cbor` | Small items: integers, an array, a map, a tag, floats, strings, and nested arrays. Also the credential and the COSE key of `cose`. Each seed of `cbor`, `cose`, `credential`, `export`, and `httpsig` ends with eight `0xff` bytes: the default [drawn limits](#drawn-limits) |
| `cose`, `credential` | A credential of the credential format, from `credential::Draft` and its commit, and a `COSE_Key`. The Ed25519 key of the secret `[1; 32]` signed the credential; `fuzz/src/lib.rs` holds its public key |
| `jose` | A JWT from `jose::signing_input` and `jose::compact`, signed by the same key, and a JWK set of the key |
| `document` | A client metadata document with no client authentication, and one of `private_key_jwt` with an Ed25519 key in `jwks` |
| `cache_control` | A quoted extension with an escaped quote, commas and a second `max-age` inside the quotes |
| `federation` | A provider configuration, anchor configuration and delegation with [federation policy](provider-sign-in.md#use-federation-trust) |
| `user_info` | An [OAuth user response](provider-sign-in.md#get-the-oauth-user) with a numeric ID, a login name and an email address |
| `device` | A [device authorization reply](provider-sign-in.md#sign-in-without-a-browser-on-the-device) with a verification address, two codes, lifetime and polling interval |
| `logout` | A [back-channel logout](provider-sign-in.md#accept-a-signed-logout) event for a provider session ID |
| `discovery` | A discovery document of one issuer that names EdDSA, and the JWK set of `jose` after it |
| `callback` | A form with a code and its issuer, a form with an error of the provider, and the claims of a signed response. The target adds the state of its login to each one |
| `token` | The claims of an ID token, to which the target adds the nonce of its login. Also a token response with the JWT of `jose`, and a `use_dpop_nonce` refusal |
| `passkey` | The registration of the ES256 case of WebAuthn Level 3, section 16.2, and an assertion of the same credential |
| `x509` | The five OpenSSL certificates and the three Sigstore certificates of `tests/x509/`, and the two composite certificates of the LAMPS draft |
| `session`, `bootstrap` | One identifier and one bootstrap value in their forms |
| `recovery` | One recovery code in its text form |
| `agent` | One enrollment body with a loopback address, and one finish body with a redirect code |
| `text` | Text in NFC of several scripts, and "ᾂ" with 27 combining acute accents: a run of 30 non-starters in the NFKD form, which fills the fixed buffer |
| `export` | One export stream of a site with one passkey and one session, two sealed custody keys, and a key that stays behind, and the default drawn limits. `rsauthnz_fuzz::EXPORT` is the fingerprint of the key that signed its manifest |
| `httpsig` | One signed request of the profile with the credential of `credential` and the body `{}`, and the default drawn limits. Its signature is 64 zero bytes, so it does not verify |
| `receipt` | The receipt and the checkpoint of `tests/receipt/` |
| `postgres` | The replies to a query with one row and a conflict after a valid SCRAM exchange, the SCRAM messages of a server, and a FATAL error of the startup |

## Campaign record

The named risk is a hostile input that allocates or runs signature work before it refuses. The budget is 3 minutes for
each target, and a campaign stops at the end of the budget or at the first finding.

The campaign of 2026-11-21 ran each target for its budget on this Mac (macOS aarch64), with AddressSanitizer, on
rsauthnz `4680393` and the targets of this page. It ran the command of [Run a target](#run-a-target) with no
`-len_control=0`. No target found a crash, a leak, an assertion failure, or an allocation of more than 16 MB:

| Target | Runs | Coverage | Longest input |
| --- | --- | --- | --- |
| `cbor` | 2,500,156 | 383 | 15,423 bytes |
| `cose` | 1,851,739 | 899 | 12,407 bytes |
| `credential` | 1,354,316 | 991 | 7,379 bytes |
| `passkey` | 2,740,443 | 3,603 | 3,831 bytes |
| `jose` | 2,894,527 | 2,961 | 5,818 bytes |
| `x509` | 2,282,633 | 2,224 | 30,637 bytes |
| `session` | 3,747,303 | 65 | 37,405 bytes |
| `bootstrap` | 4,079,416 | 59 | 40,611 bytes |

The longest input is the length limit that libFuzzer reached. The `recovery`, `agent`, `httpsig`, and `export` targets came
after this campaign, and no campaign has run them yet. Only `x509`, `session`, and `bootstrap` passed their
byte limits. Thus the over-limit refusals of `cbor`, `cose`, `credential`, `passkey`, and `jose` did not run in this
campaign, and the next campaign adds `-len_control=0`.

The second campaign of 2026-11-21 ran `cbor`, `cose`, and `credential` for their budget on this Mac, on rsauthnz
`638be6f`, with the command of [Run a target](#run-a-target), so with `-len_control=0`. No target found a crash, a
leak, an assertion failure, or an allocation of more than 16 MB:

| Target | Runs | Coverage | Longest input of the corpus |
| --- | --- | --- | --- |
| `cbor` | 2,403,006 | 382 | 4,935 bytes |
| `cose` | 2,456,590 | 910 | 1,861 bytes |
| `credential` | 2,642,960 | 1,033 | 8,220 bytes |

The corpus of `credential` holds an input over `credential::MAX_BYTES` (8,192 bytes), so its over-limit assertion
ran. The over-limit refusals of `cbor` and `cose` did not run: `cbor::decode` refuses an input over
`Limits::bytes` (65,536 bytes by default) in a branch of its own, so libFuzzer keeps the first input that reaches
it, and no input of either corpus is that long.

The third campaign of 2026-11-21 ran the same three targets with [drawn limits](#drawn-limits), for their budget, on
this Mac, on rsauthnz `dbbb331` and the targets of this page, with the command of [Run a target](#run-a-target), from
an empty corpus. No target found a crash, a leak, an assertion failure, or an allocation of more than 16 MB:

| Target | Runs | Coverage | Inputs of the corpus that refuse at `Bytes`, `Depth`, `Items`, `MapKeys`, `StringBytes` |
| --- | --- | --- | --- |
| `cbor` | 2,635,000 | 409 | 78, 35, 66, 18, 10 |
| `cose` | 2,523,676 | 934 | 1, 4, 8, 4, 2 |
| `credential` | 2,324,478 | 1,042 | 1, 4, 6, 2, 2 |

A replay of each corpus through `rsauthnz_fuzz::drawn` and `cbor::decode`, or `cose::Sign1::decode` for `cose` and
`credential`, gave these counts. Thus the refusal of each limit of the decoder ran in each target. A copy of the
crate whose decoder has no byte bound failed `cbor` after about 30 inputs, with an input of 14 bytes. With the default
limits, the same defect needs an input of more than 64 KiB.

The campaign of 2026-12-10 ran `discovery`, `document`, and `jose` for their budget on this Mac (macOS 27.2.1,
aarch64), with AddressSanitizer, on rsauthnz `0c95bd6` and the `discovery` target of this page. Its named risk is a
discovery document, a key set, or a client metadata document that allocates, or panics, before it refuses. It ran
the command of [Run a target](#run-a-target) with `-len_control=0`, from the seeds. No target found a crash, a leak, an
assertion failure, or an allocation of more than 16 MB:

| Target | Runs | Coverage | Longest input of the corpus |
| --- | --- | --- | --- |
| `discovery` | 1,531,326 | 3,272 | 9,663 bytes |
| `document` | 1,677,541 | 3,180 | 5,127 bytes |
| `jose` | 1,742,168 | 2,843 | 16,390 bytes |

The longest inputs of `document` and `jose` pass `bridge::DOCUMENT_BYTES_MAX` (5,120 bytes) and
`jose::TOKEN_BYTES_MAX` (16,384 bytes), so their refusals at the bound ran. No input of `discovery` reached
`oidc::DISCOVERY_BYTES_MAX` (65,536 bytes). A test of the main workspace checks that bound:
`a_discovery_document_at_its_bound_installs_and_one_byte_more_refuses`.

The campaign of 2026-12-12 ran `postgres` for its budget on this Mac (macOS 27.2, aarch64), with AddressSanitizer, on
the tree that adds `rspostgres` (rsnetwork `a52e49a`). Its named risk is a message of a server that panics the client,
or that a result holds past its limits. It ran the command of [Run a target](#run-a-target) with `-len_control=0`,
from the seeds. It found no crash, leak, assertion failure, or allocation of more than 16 MB:

| Target | Runs | Coverage | Longest input of the corpus |
| --- | --- | --- | --- |
| `postgres` | 333,738 | 1,520 | 196 bytes |

A message declares its length in its first 5 bytes, so the refusal of a message over its bound needs no long input.
No input held 65 rows, so the row bound did not run here. The tests of `rspostgres` check both bounds against
PostgreSQL 15 and 19.

The campaign of 2026-12-16 ran `discovery`, `jose`, `callback`, `token`, `logout`, and `federation` for their budget,
with AddressSanitizer, on rsauthnz `200f735` and the targets of this page. Its named risk is untrusted bytes of a
provider that reach expensive work past a size limit, or that cause a panic. Two disposable EC2 hosts with Ubuntu
26.04.1 (kernel 7.0.0-1021-aws) ran it: a c8i.xlarge (x86_64, image `ami-0d5994d8bd96ddfb9`) and a c8g.xlarge
(aarch64, image `ami-0f0c6d8ce396b711c`). Each target started from its seeds and from the seeds of [Seed a byte
limit](#seed-a-byte-limit), with `-max_len=131074` and `-len_control=0`. No target found a crash, a leak, an assertion
failure, an allocation of more than 16 MB, or an input that ran for 10 seconds:

| Target | Runs on x86_64 | Coverage on x86_64 | Runs on aarch64 | Coverage on aarch64 |
| --- | --- | --- | --- | --- |
| `discovery` | 1,500,306 | 4,325 | 2,950,656 | 3,551 |
| `jose` | 2,701,441 | 3,960 | 4,274,407 | 3,301 |
| `callback` | 274,372 | 4,008 | 654,193 | 2,831 |
| `token` | 418,937 | 5,486 | 887,085 | 4,239 |
| `logout` | 423,145 | 4,419 | 724,663 | 2,870 |
| `federation` | 191,582 | 7,872 | 229,259 | 6,361 |

Each corpus holds the seed one byte past each bound of its target, so each refusal past a bound ran on both hosts.
One replay of that seed on this Mac failed its target in a copy of the crate with a wrong bound. A form reader with
no byte bound failed `callback`. A longer bound of the token response failed `token`. A longer bound of a key set
failed `jose` and `discovery`. No wrong copy ran for the bounds of a token, a discovery document, a logout form, or
an entity statement.

The campaign of 2026-12-20 ran each of the 22 targets for its budget, with AddressSanitizer, on rsauthnz `1cbc175`.
Its named risk is the same, also in the targets that no campaign had run: `agent`, `device`, `export`, `httpsig`,
`recovery`, `text`, and `user_info`. One disposable EC2 c8g.4xlarge (aarch64, Ubuntu 26.04.1, image
`ami-003f5aed116f315d7`) ran eight targets at a time. Each started from its seeds and from the seeds of [Seed a byte
limit](#seed-a-byte-limit), with `-max_len=131074` and `-len_control=0`. No target found a crash, a leak, an assertion
failure, an allocation of more than 16 MB, or an input that ran for 10 seconds:

| Target | Runs | Coverage |
| --- | --- | --- |
| `agent` | 7,936,693 | 27 |
| `bootstrap` | 7,993,707 | 74 |
| `callback` | 656,455 | 2,882 |
| `cbor` | 3,979,708 | 410 |
| `cose` | 3,696,305 | 964 |
| `credential` | 3,923,452 | 1,082 |
| `device` | 218,613 | 4,986 |
| `discovery` | 2,967,687 | 3,867 |
| `document` | 4,571,290 | 4,370 |
| `export` | 1,677,272 | 2,301 |
| `federation` | 246,355 | 6,473 |
| `httpsig` | 3,623,945 | 1,876 |
| `jose` | 4,141,853 | 3,104 |
| `logout` | 795,765 | 2,873 |
| `passkey` | 4,225,612 | 3,997 |
| `postgres` | 417,294 | 1,423 |
| `recovery` | 7,477,372 | 66 |
| `session` | 7,714,551 | 91 |
| `text` | 3,313,428 | 216 |
| `token` | 834,441 | 4,496 |
| `user_info` | 226,671 | 4,372 |
| `x509` | 5,042,595 | 2,725 |

No campaign has run `receipt`.
