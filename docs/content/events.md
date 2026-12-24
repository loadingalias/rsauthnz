# Send security events to other services

A service outside the site, such as a resource server or an API gateway, keeps its own sessions and decisions. It must
end them when a person signs out or revokes an agent. A notifier must tell a person that an agent waits for an
approval. The site tells each of them with signed security events over the [Shared Signals Framework
1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) (SSF). The service is a **receiver**, and
the site is its **transmitter**.

- A receiver gets the events of each committed change of access, and of each request of an agent that waits for its
  owner, in the order of the commits. A change that did not commit gives no event.
- It gets each event at least one time. A repeat has the `jti` of the first delivery.
- An event holds no secret, no credential, and no name that a person chose.
- When events are lost, the receiver gets [`events-lost-1`](#events-lost-1). A stream never skips an event silently.

The [audit log](storage.md#read-the-audit-log) is the queue of the events. Thus a commit writes no other record for
them, and the site needs no message broker.

## Before you start

- Build the site as an [`Auth`](quickstart.md) with an issuer (`.issuer(custody)`). The custody of the issuer holds the
  keys that sign the events.
- Mount the [route set](http-binding.md). It serves the endpoints of the framework.
- Set the audit retention of the store (`Retention::audit`) to more than the longest outage of a receiver.

## Add a receiver

1. Make one secret for each receiver.
2. Give the text of the secret to the receiver, and its digest to the site.
3. Name the receiver in `Builder::events`.

This example is also the example of the `rsauthnz::event` documentation, and `cargo xtask test` runs it:

```rust
use core::time::Duration;

use rsauthnz::auth::Auth;
use rsauthnz::bridge::introspection_secret;
use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::event::{Change, Config, EVENTS_MAX, Receiver};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz_conformance::memory::{Memory, Schedule};

// Give `secret` to the receiver. The site keeps only its digest.
let (secret, digest) = introspection_secret(&mut rsauthnz::random::system())?;
let receiver = Receiver {
    audience: "https://receiver.example".into(),
    secret: digest,
    algorithm: Algorithm::Es256,
    push: None,
};
// The clock of the host. A real host reads its system clock.
let clock = || Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
let custody = FileCustody::open(&dir, Isolation::User)?;
let site = Auth::builder("https://app.example", "Example").issuer(FileCustody::open(&dir, Isolation::User)?);
let auth = ready(site.events(vec![receiver]).build(Memory::new(Schedule::None), &custody, clock))?;

// `rsauthnz-http` makes these calls for the requests of the receiver: a new stream, a test event, and a poll.
let receiver = auth.event_receiver(secret.as_bytes())?;
let stream = ready(auth.change_stream(receiver, "", Change::Create(Config::default())))?.expect("a new stream");
ready(auth.change_stream(receiver, stream.id(), Change::Verify(Some("a test"))))?;
let polled = ready(auth.poll_events(receiver, &[], EVENTS_MAX))?;
assert_eq!(polled.sets.len(), 1);
```

`ready` gives the output of a future of the memory binding, and `dir` is a new directory for the key files. A real
host awaits each future.

| Field of `Receiver` | Value |
| --- | --- |
| `audience` | The `aud` of each event for the receiver. Each receiver has its own |
| `secret` | The SHA-256 digest of its bearer secret |
| `algorithm` | The algorithm that signs its events ([Choose the algorithm](#choose-the-algorithm)) |
| `push` | The `https://` address for [pushed events](#push-the-events), or `None` for a receiver that polls |

## Get the events with a poll

A receiver uses a library of the framework, or these requests. The file `receiver.txt` holds the line
`Authorization: Bearer <secret>`.

1. Read the metadata, which names each endpoint and the key set (`jwks_uri`):

   ```sh
   curl https://app.example/.well-known/ssf-configuration
   ```

2. Make the stream one time. Its events start after this request. `{}` asks for each type, also a type of a later
   version of the site:

   ```sh
   curl https://app.example/ssf/stream --header @receiver.txt --json '{}'
   ```

   The answer is `201` with the `stream_id`. To get only some types, give their URIs in `events_requested`. An empty
   array asks for each type.

3. Poll. Each member of `sets` is the `jti` of an event and its token:

   ```sh
   curl https://app.example/ssf/poll --header @receiver.txt --json '{}'
   ```

   ```json
   {"sets":{"<jti>":"<token>"},"moreAvailable":false}
   ```

4. Check each token before you use it. Its signature verifies with the key set, its `typ` is `secevent+jwt`, its `iss`
   is the origin of the site, and its `aud` is your audience.
5. Act on the event ([Types of event](#types-of-event)), and store its `jti` to find a repeat.
6. Give each `jti` in the next poll: `{"ack":["<jti>"]}`. For an event that you cannot use, give
   `{"setErrs":{"<jti>":{"err":"invalid_request","description":"…"}}}`.

A poll gives at most 16 events, or `maxEvents` of the request. It answers at once, also with no event. Poll again at
once after `"moreAvailable":true`. The stream stays at the first event with no answer: that event and the events after
it come again.

## Read an event

An event is a Security Event Token ([RFC 8417](https://www.rfc-editor.org/rfc/rfc8417)). This is the payload of a
sign-out:

```json
{
  "iss": "https://app.example",
  "aud": "https://receiver.example",
  "iat": 1800000060,
  "jti": "<commit>-000",
  "txn": "<commit>",
  "sub_id": {
    "format": "complex",
    "user": { "format": "iss_sub", "iss": "https://app.example", "sub": "rsauthnz:account-…" },
    "session": { "format": "opaque", "id": "…" }
  },
  "events": {
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
      "event_timestamp": 1800000000,
      "reason_admin": { "en": "rsauthnz:session.revoke" }
    }
  }
}
```

- `sub_id` names whom the event is about. A user alone has the format `iss_sub`. A session, an agent, or a workload is a
  member of a `complex` subject: `session`, or `application`. The site itself has the format `uri`.
- The `sub` of a user and of an agent is the identifier in the access tokens of the [bridge](bearer-bridge.md): `sub`
  and `act.sub`. The `id` of a session is its `key` in `GET /sessions`.
- `event_timestamp` is the time of the change, and `reason_admin.en` is the action of its audit record.
- `txn` is the same for each event of one commit. The order of the `jti` values is the order of the events.

## Types of event

The site gives the types of [CAEP 1.0](https://openid.net/specs/openid-caep-1_0-final.html) and [RISC
1.0](https://openid.net/specs/openid-risc-1_0-final.html) for sessions, credentials, recovery, and erasure:

| Type | Change |
| --- | --- |
| CAEP `session-established` | A session started: a sign-in or a recovery |
| CAEP `session-revoked` | The session of the subject ended. With no `session` member, each session of the user ended |
| CAEP `credential-change` | A credential of the subject changed. `credential_type` and `change_type` name the change |
| RISC `recovery-information-changed` | The user made a new recovery code |
| RISC `recovery-activated` | The user recovered the account. Each other passkey, provider link, session, and CLI of the user ended. The grants of their agents stay |
| RISC `account-purged` | The user [erased the account](accounts.md#erase-an-account). Each passkey, provider link, session, CLI, agent, and grant of the user ended |

| `credential_type` | Credential | `change_type` |
| --- | --- | --- |
| `fido2-platform`, `fido2-roaming` | A passkey in the device of the user, or in another authenticator | `create`, `revoke` |
| `provider-link` | A [link](account-linking.md) to an identity provider | `create`, `revoke` |
| `cli` | The credential of a [CLI](cli.md) | `create`, `revoke` |
| `agent-key` | The key of an [agent](agent-enrollment.md) | `update` |
| `workload` | The credential of a [workload](workload.md) | `create`, `update`, `revoke` |

The next types are of this library, because no standard has a type for them. The URI of each one is the address of its
section on this page. A type with other members gets another number.

### events-lost-1

Events before this one are lost. The subject is the site. Each stream gives this type, also when its receiver did not
ask for it. It has one of these causes:

- The receiver answered no event for longer than the audit retention.
- A [restore](restore.md) of the store lost the commits after its snapshot.
- The server cannot read an audit record, such as a record of a server with a later version.

End each session and each decision that you keep for the site. Then ask the site again, and go on with the stream.

### agent-enrolled-1

A user has a new agent. The subject has the `user` and the agent as `application`. For a [child
agent](grants.md#let-an-agent-enroll-child-agents), the claim `parent` is the `sub` of its parent. Keep it: the end or
a change of the grant of an agent also ends each of its children, and each child of a child.

### agent-revoked-1

The agent of the subject ended, and its grant ended with it. End its sessions and decisions, and those of each of its
children.

### agents-stopped-1

The user stopped each of their agents with one commit, or erased the account. The subject is the user. End the sessions
and decisions of each agent of that user.

### grant-issued-1

The agent of the subject has a new [grant](grants.md).

### grant-changed-1

The grant of the agent of the subject changed, and the grant of each of its children ended. Drop each decision that you
keep for these agents.

### grant-revoked-1

The grant of the agent of the subject ended, and the grant of each of its children ended with it. The agent stays
enrolled.

### policy-changed-1

The rules of a [stored policy](policy.md) changed. The subject is the site. Drop each decision that you keep.

### relation-changed-1

A relation or a link of a [stored policy](policy.md#change-a-relation) changed. The subject is the site, and the event
names no person. Drop each decision that you keep.

### algorithm-retired-1

The operator [retired a signature algorithm](algorithm-retirement.md). The subject is the site, `authority` is the
authority of the change, and `algorithm` is the algorithm, such as `ecdsa-p256`. Each session and each credential that
depends only on this algorithm refuses, and has no event of its own. Ask the site again for each session that you keep.

### issuer-rotated-1

An issuer key [rotated](custody.md#rotate-the-issuer-key). The subject is the site, and `authority` is the issuer: the
site or a [workload issuer](workload.md). `rotation` is `routine` or `emergency`. After a routine rotation, the earlier
key verifies each token and credential that it signed until that artifact ends. After an emergency rotation, they refuse
at once: drop them, and read the new keys.

### approval-requested-1

An operation of an agent waits for the [approval of its owner](operation-approval.md). The subject has the owner as
`user` and the agent as `application`.

| Claim | Value |
| --- | --- |
| `instance` | The identity of the pending instance |
| `page` | The address of the approval page of the site for it |
| `expires` | The end of the request in Unix seconds, at most 5 minutes after the request |

Send the owner a notice with the link `page`, and send none after `expires`. The `sub` of `user` is the account of the
owner: find their phone or their chat with it. The notice approves nothing. The page needs the session of the owner, and
the approval needs their passkey. Use the link only after the check of the token.

A notifier asks for only this type and `grant-requested-1` in `events_requested`. Poll each second, or let the host
[push](#push-the-events). An agent holds at most 8 requests at a time, and a denial stops its new requests for 5
minutes. The [operation approval example](operation-approval-example.md) has a notifier.

### grant-requested-1

An agent asks its owner for a [grant](grants.md#let-an-agent-ask-for-a-grant). The event is as `approval-requested-1`,
with the identity of the request as `request` in place of `instance`. The request waits for at most 24 hours.

### Changes with no event

- The end of a session, a grant, or a credential at its own time.
- A renewal of a session or a credential.
- A new name of an account, a passkey, or an agent.
- An invitation, and an agent or a CLI that waits for its enrollment.
- The answer of an owner to a request. The approval of a grant request gives the event of its grant.

## Choose the algorithm

| `algorithm` | `alg` | Use |
| --- | --- | --- |
| `MlDsa65EcdsaP256`, the default | `ML-DSA-65-ES256` | A receiver that verifies the composite. The issuer key signs, so the custody holds no other key |
| `MlDsa65` | `ML-DSA-65` | A receiver with the post-quantum algorithm of RFC 9964 |
| `Es256`, `Ed25519` | `ES256`, `Ed25519` | A receiver that verifies only classical signatures |

The library never selects a classical algorithm: only the entry of a receiver names one. `RS256` is not available. The
custody of the issuer makes the key of each other algorithm at the build ([The keys of a
site](custody.md#the-keys-of-a-site)).

Each event key rotates with the issuer key. `GET /ssf/keys` gives the key that signs, the key before it, and the next
key of a routine rotation. A receiver that finds an unknown `kid` reads the key set again.

## Push the events

The host can send each event to a receiver that does not poll ([RFC 8935](https://www.rfc-editor.org/rfc/rfc8935)).

1. Name the address in `Receiver::push`.
2. Give the HTTPS POST of your client to the builder: `.push_events(|push| async move { … })`. It sends `push.token`
   to `push.address` with `Content-Type: application/secevent+jwt`, `Accept: application/json`, and
   `push.authorization` as the `Authorization` field. It follows no redirect, retries nothing, and ends at a deadline.
   It gives the status and the body of the answer, or `None` for a failure.
3. The receiver makes its stream with the same address:
   `{"delivery":{"method":"urn:ietf:rfc:8935","endpoint_url":"<address>","authorization_header":"<value>"}}`.
4. Run one loop for each such receiver:

   ```rust
   loop {
       match auth.push_events("https://receiver.example").await {
           Ok(true) => {}
           Ok(false) | Err(_) => sleep(Duration::from_secs(1)).await,
       }
   }
   ```

| Answer of the receiver | Effect |
| --- | --- |
| `202` | The receiver has the event |
| `400` with the `err` `invalid_request` or `invalid_state` | The receiver refuses the event, and the stream goes on |
| Another answer, or none | The pass stops, and the next pass sends the event again |

Only the application names an address. A receiver that asks for another one gets `400`, so no receiver selects network
work of the site.

## Manage a stream

A receiver has at most one stream. It manages the stream with its secret, and each body names the `stream_id`:

| Request | Effect |
| --- | --- |
| `GET /ssf/stream` | The stream in an array, or an empty array. With `?stream_id=…`, the stream |
| `PATCH /ssf/stream` | Changes the `events_requested`, the `delivery`, or the `description` that the body holds |
| `PUT /ssf/stream` | Replaces these three values. A missing one gets its default: each type, a poll, and no description |
| `DELETE /ssf/stream?stream_id=…` | Ends the stream |
| `POST /ssf/status` | Sets the `status`. `paused` keeps each event for later. `disabled` drops each event until the stream is `enabled` again |
| `POST /ssf/verify` | Gives a verification event with the `state` of the body through the stream, at most one in 60 seconds |

The stream is a record of the store, so each server of the site serves it. One commit moves its place after an answer.
Another poll writes only to move that place past records with no event for the receiver. It does this at most one time
for 256 records or for half of the audit retention. The `authorization_header` is sealed under the site secret, and no
answer gives it.

A [move](export.md) keeps the place of each stream. The new custody makes new keys for the algorithms other than the
default, so a receiver reads the key set again. If the site secret stays behind, the receiver of a push gives its
`authorization_header` again.

## Errors

| Status | `event::Error` | Cause |
| --- | --- | --- |
| `400` | `Config` | The body or a value is not valid, or it changes a value that the site supplies |
| `401` | `Secret` | No secret of a receiver |
| `404` | `Off`, `Unknown` | The site has no receiver, the receiver has no such stream, or it polls a stream that the host pushes |
| `409` | `Exists` | The receiver has a stream |
| `429` | `Early` | The last verification event was less than 60 seconds ago |
| `500` | `Record` | The stream record has another form |
| None | `Push(status)` | The receiver did not take a pushed event. Call `push_events` again |
| None | `Receiver` | The build refuses a receiver: a value is not valid, two receivers have one audience, or the site has no `push_events` for an address |

A `409` or `503` with a JSON body means that another request changed the stream, or that the site is busy. Poll again.

## Support

- The event tests run on macOS arm64 with the memory binding: `cargo xtask test -p rsauthnz-http -E 'test(/events::/)'`.
- SSFgo v0.5.0, an independent receiver, got each event of a journey on macOS arm64, with polls and with pushes. The
  header of `rsauthnz-http/tests/agents/events.rs` gives the commands of that run.
- [Okta](https://developer.okta.com/docs/guides/configure-ssf-receiver/main/) documents only `RS256` for its receiver, so
  do not expect it to take these events.
- The site has no subject endpoints: each stream gives the events of each subject (`"default_subjects":"ALL"`).
- The CAEP interoperability profile needs OAuth 2.0, and its draft 01 needs `RS256`. The site has neither one, so it does
  not claim the profile.
