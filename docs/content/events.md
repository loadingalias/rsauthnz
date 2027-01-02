# Send security events to other services

An API gateway or a resource server keeps its own sessions and decisions. The site tells it when a person signs out, when an
agent loses its access, and when an agent waits for its owner. The events are those of the
[Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) (SSF), so the other
service, the **receiver**, can use a library of that framework.

- A receiver gets the events of each committed change, in the order of the commits.
- It gets each event at least one time. A repeat has the same `jti`.
- An event holds no secret, and no name that a person chose.
- No event disappears silently. After a gap, the receiver gets [`events-lost-1`](#events-lost-1).

The [audit log](storage.md#read-the-audit-log) is the queue. Thus the events add no write to a commit, and the site needs no
message broker.

## Add a receiver

Make one secret for each receiver, and name the receiver in the builder:

```rust
let (secret, digest) = introspection_secret(&mut random)?;
let receiver = Receiver {
    audience: "https://receiver.example".into(),
    secret: digest,
    algorithm: Algorithm::Es256,
    push: None,
};
let builder = builder.issuer(custody).events(vec![receiver]);
```

- Give the text of `secret` to the receiver. The site keeps only the digest.
- `audience` is the `aud` of each event. Each receiver has its own.
- `algorithm` signs the events. Select the strongest one that the receiver verifies: `MlDsa65EcdsaP256`, `MlDsa65`, `Ed25519`, or
  `Es256`. The first two resist a quantum computer. `RS256` is not available.
- Set `Retention::audit` of the [store](storage.md#what-a-store-guarantees) to more than the longest outage of a receiver.

The [route set](http-binding.md) serves the endpoints. [`rsauthnz::event`](../../src/event/mod.rs) has an example that runs with no
server.

## Get the events with a poll

A receiver uses a library of the framework, or these requests. The file `receiver.txt` holds the line
`Authorization: Bearer <secret>`.

1. Make the stream one time. Its events start after this request:

   ```sh
   curl https://app.example/ssf/stream --header @receiver.txt --json '{}'
   ```

   The answer is `201` with the `stream_id`. `{}` asks for each type of event, also for a type of a later version. To get only
   some types, give their URIs: `{"events_requested":["…"]}`.

2. Poll. Each member of `sets` is the `jti` of an event and its token:

   ```sh
   curl https://app.example/ssf/poll --header @receiver.txt --json '{}'
   ```

   ```json
   {"sets":{"<jti>":"<token>"},"moreAvailable":false}
   ```

3. Check each token before you use it. Its signature verifies with the key set at `/.well-known/jwks.json`, and its `typ` is
   `secevent+jwt`.
   Its `iss` is the origin of the site, and its `aud` is your audience. Read the key set again for an unknown `kid`.
4. Act on the [event](#types-of-event), and store its `jti` to find a repeat.
5. Name each `jti` in the next poll: `{"ack":["<jti>"]}`. For an event that you cannot use, give
   `{"setErrs":{"<jti>":{"err":"invalid_request","description":"…"}}}`.

A poll gives at most 16 events, and answers at once. After `"moreAvailable":true`, poll again at once. Else wait a second. The
stream stays at the first event that you did not name, and gives it again with the events after it.

`/.well-known/ssf-configuration` names each endpoint and the key set.

## Read an event

An event is a Security Event Token ([RFC 8417](https://www.rfc-editor.org/rfc/rfc8417)). This is the payload of a sign-out:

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

- `sub_id` names whom the event is about. A person alone has the format `iss_sub`, and the site itself has the format `uri`. A
  session is the member `session`, and an agent or a workload is the member `application`.
- The `sub` of a person and of an agent is the same as in an access token of the [bridge](bearer-bridge.md): `sub` and
  `act.sub`. The `id` of a session is its `key` in `GET /sessions`.
- `txn` is the same for each event of one commit. The order of the `jti` values is the order of the events.

## Types of event

For sessions, credentials, recovery, and erasure, the types are those of
[CAEP 1.0](https://openid.net/specs/openid-caep-1_0-final.html) and
[RISC 1.0](https://openid.net/specs/openid-risc-1_0-final.html):

| Type | Change |
| --- | --- |
| CAEP `session-established` | A session started: a sign-in or a recovery |
| CAEP `session-revoked` | The session of the subject ended. With no `session` member, each session of the person ended |
| CAEP `credential-change` | A credential of the subject changed, as `credential_type` and `change_type` say |
| RISC `recovery-information-changed` | The person made a new recovery code |
| RISC `recovery-activated` | The person recovered the account. Each other passkey, provider link, session, and CLI ended. Their agents keep their grants |
| RISC `account-purged` | The person [erased the account](accounts.md#erase-an-account). Each credential, session, agent, and grant ended |

| `credential_type` | Credential |
| --- | --- |
| `fido2-platform`, `fido2-roaming` | A passkey in the device of the person, or in another authenticator |
| `provider-link` | A [link](provider-sign-in.md#link-identities-to-accounts) to an identity provider |
| `cli` | The credential of a [CLI](cli.md) |
| `agent-key` | The key of an [agent](agent-enrollment.md) |
| `agent-web-key` | The key of an agent [for other sites](agent-enrollment.md#sign-requests-to-other-sites) |
| `workload` | The credential of a [workload](workload.md) |

The other types are of this library, because no standard has them. The URI of each one is the address of its section here.

### events-lost-1

Events before this one are lost. The subject is the site. Each stream gives this type, also when its receiver did not ask for it.
The receiver was away for longer than the audit retention, or a [restore](restore.md) lost commits. A server that cannot read an
audit record of a later version also gives it.

End each session and each decision that you keep for the site. Then ask the site again, and go on with the stream.

### agent-enrolled-1

A person has a new agent. The subject has the `user`, and the agent as `application`. For a
[child agent](grants.md#let-an-agent-enroll-child-agents), `parent` is the `sub` of its parent. Keep it, because the end or a
change of the grant of an agent also ends its children, and each child of a child.

### agent-revoked-1

The agent of the subject ended, with its grant. End its sessions and decisions, and those of its children.

### agents-stopped-1

The person of the subject stopped all their agents with one commit, or erased the account. End the sessions and decisions of each
agent of that person.

### grant-issued-1

The agent of the subject has a new [grant](grants.md).

### grant-changed-1

The grant of the agent of the subject changed, and the grant of each of its children ended. Drop each decision that you keep for
these agents.

### grant-revoked-1

The grant of the agent of the subject ended, with the grant of each of its children. The agent stays enrolled.

### policy-changed-1

The rules of a [stored policy](policy.md) changed. The subject is the site. Drop each decision that you keep.

### relation-changed-1

A relation or a link of a [stored policy](policy.md#change-a-relation) changed. The subject is the site, and the event names no
person. Drop each decision that you keep.

### algorithm-retired-1

The operator [retired a signature algorithm](algorithm-retirement.md). The subject is the site, and `algorithm` is the algorithm,
such as `ecdsa-p256`. Each session and credential that depends only on this algorithm refuses, and has no event of its own. Ask
the site again for each session that you keep.

### issuer-rotated-1

An issuer key [rotated](custody.md#rotate-the-issuer-key). The subject is the site, and `authority` is the issuer: the site or a
[workload issuer](workload.md). After a `routine` `rotation`, each earlier token stays valid until its end. After an `emergency`
one, drop each token and credential of each earlier key, and read the new keys.

### approval-requested-1

An operation of an agent waits for the [approval of its owner](operation-approval.md). The subject has the owner as `user` and the
agent as `application`.

| Claim | Value |
| --- | --- |
| `instance` | The identity of the request |
| `page` | The address of the approval page |
| `title` | The title of the type of the operation, such as `Payment`. It has no text of the agent |
| `expires` | The end of the request in Unix seconds |

Send the owner a notice with the link `page`, and send none after `expires`. The `sub` of `user` is the account of the owner: find
their phone or their chat with it. The notice approves nothing, because the page needs the session and the passkey of the owner.

A notifier asks for only this type, `grant-requested-1`, and `approval-ended-1`. The
[operation approval example](operation-approval-example.md) has one.

### grant-requested-1

An agent asks its owner for a [grant](grants.md#let-an-agent-ask-for-a-grant). The claims are those of `approval-requested-1`,
with `request` in place of `instance`, and with no `title`.

### approval-ended-1

A request of an agent waits no more, so take its notice away. The subject is that of the request, and `instance` or `request`
names it. `outcome` is `approved`, `denied`, or `ended`. A request ends when its agent or its grant ends or changes. A request
that waits until its `expires` gives no event.

### Changes with no event

- The end of a session, a grant, or a credential at its own time, and a renewal.
- A new name of an account, a passkey, or an agent.
- An invitation, and an agent or a CLI that waits for its enrollment.

## Push the events

The site can send each event to a receiver that does not poll ([RFC 8935](https://www.rfc-editor.org/rfc/rfc8935)):

1. Name the address in `Receiver::push`. A receiver that asks for another address gets `400`.
2. Give the request to the builder. With [`Fetch`](https-client.md), it is `.push_events(move |push| fetch.push(push))`. Another
   HTTP client posts `push.token` to `push.address`, with `push.authorization` in the `Authorization` field and
   `Content-Type: application/secevent+jwt`. It follows no redirect, retries nothing, and ends at a deadline.
3. The receiver makes its stream with that address:

   ```json
   {"delivery":{"method":"urn:ietf:rfc:8935","endpoint_url":"<address>","authorization_header":"<value>"}}
   ```

4. Run this loop for the receiver:

   ```rust
   loop {
       match auth.push_events("https://receiver.example").await {
           Ok(true) => {}
           Ok(false) | Err(_) => sleep(Duration::from_secs(1)).await,
       }
   }
   ```

The receiver answers `202` when it has the event. After `400` with the `err` `invalid_request` or `invalid_state`, the stream goes
on without it. After each other answer, the next pass sends the event again.

## Manage a stream

A receiver has at most one stream, and manages it with its secret. Each body names the `stream_id`:

| Request | Effect |
| --- | --- |
| `GET /ssf/stream` | Gives the stream |
| `PATCH /ssf/stream` | Changes `events_requested`, `delivery`, or `description` |
| `DELETE /ssf/stream?stream_id=…` | Ends the stream |
| `POST /ssf/status` | Sets the `status`. `paused` keeps each event for later. `disabled` drops each event until `enabled` |
| `POST /ssf/verify` | Sends a verification event with the `state` of the body, at most one in 60 seconds |

`409` for a new stream means that the receiver has one. After another `409` or a `503`, send the request again. The
[module of the endpoints](../../rsauthnz-http/src/routes/events.rs) gives each status.

After a [move](export.md) of the site, a stream continues at its place. The receiver reads the key set again. After a
[new site secret](export.md#keys-that-stay-behind), a receiver of a push gives its `authorization_header` again.

## Tested with

SSFgo v0.5.0, an independent receiver, got each event of a journey one time, with polls and with pushes.
[Okta](https://developer.okta.com/docs/guides/configure-ssf-receiver/main/) documents only `RS256` for its receiver, so do not
expect it to take these events. The site serves no subject endpoints, and does not claim the CAEP interoperability profile, which
needs OAuth 2.0 and `RS256`.
