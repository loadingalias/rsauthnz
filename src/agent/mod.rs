//! Agent identities: an agent enrolls its own key, and its human owner approves the enrollment in a browser, in the
//! shape of OAuth device authorization ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)).
//!
//! An agent keeps its key in custody, and it never receives the session or a credential of its owner. Each step is a
//! call of [`Agents`]:
//!
//! 1. The agent stores its key in custody, then asks for an enrollment with its public key and a name
//!    ([`Agents::enroll`]). The commit writes the request. The agent gets its agent identifier and a [`UserCode`] at
//!    once, and its [`DeviceCode`] from the artifact of the accepted commit. A local agent also gives a
//!    [`Loopback`] address, and it opens the approval page in a browser.
//! 2. The human signs in with a passkey and gives the user code. The approval page shows the name and the key
//!    fingerprint of the agent ([`Agents::request`]). The human approves with a fresh user verification
//!    ([`Agents::approve`]). The commit writes the request as approved by the account of the human. For a loopback
//!    request, the browser then goes to the loopback address with a one-use [`RedirectCode`]. Each of the two steps is
//!    a check of the user code: commit its proposal, then take its answer from the outcome ([`Checked::release`]).
//! 3. The agent asks for its finish with its device code, and for a loopback request also with the redirect code
//!    ([`Agents::finish`]). Until the approval, the answer is [`Status::Waiting`]. Then one commit consumes the request
//!    and writes the agent identity, bound to the account of the approval.
//!
//! The owner comes only from the approval: no field of a request names it. A user code finds its request by its first
//! 4 letters and checks the last 4. Each check is a commit at the version of the request, and a wrong check counts.
//! Thus of the checks that read one version, only one gives an answer, and [`ATTEMPTS_MAX`] wrong checks lock the
//! request. A loopback request finishes only with the redirect code, which goes only to the browser of the
//! human that approved. So a human who approves the request of a remote agent by mistake binds no key: the remote
//! agent never gets the redirect code.
//!
//! A hosted agent can ask with the identity of its workload in place of a pasted secret: a JWT workload identity token
//! of a configured [`Platform`], such as a JWT-SVID, or a workload credential of this library ([`Workload`]). The
//! request keeps the verified workload, and the approval page shows it. The workload names no owner: the human still
//! approves, and the owner comes only from the approval.
//!
//! A CI job makes a new key in each run. So its owner approves the workload one time, with a grant
//! ([`Agents::workload`]), and each run gets a credential for its own key with no other prompt ([`Standing`]).
//!
//! An agent rotates its key with signatures by its current key and by its new key ([`Agents::rotate`]). The owner
//! revokes the agent from a session ([`Agents::revoke`]), and the commit ends the identity. No operation changes the
//! owner of an identity: the owner revokes it, and a new enrollment gives a new agent identifier. The audit of each
//! earlier commit keeps the earlier owner.
//!
//! An agent identity is not an authority anchor. A restore ends each pending request, and a restore from a snapshot
//! before an enrollment loses the identity: the agent enrolls again. The restore journal keeps each rotation and each
//! revocation, so no restore gives a revoked identity or an earlier key again. [`Agents::identity`] gives the current
//! identity of an agent, with its owner and its key.
//!
//! # Routes
//!
//! A user code that an agent shows is a cross-device flow ([RFC 10027](https://www.rfc-editor.org/info/rfc10027)): an
//! attacker can start a request and send its code to a victim, who then approves the key of the attacker. The name of
//! the agent and the fingerprint of its key do not let a person see this. So each agent enrolls on one of four
//! [`Route`]s, the strongest first:
//!
//! 1. A local agent gives a [`Loopback`] address. Only the browser of the approving human brings the redirect code to
//!    it.
//! 2. A hosted agent gives the verified identity of its workload, which the approval page shows first.
//! 3. Each other remote agent pairs with a code that its owner makes ([`Agents::offer`]). An attacker cannot start a
//!    pairing.
//! 4. An agent that cannot take input shows a user code, only when the application turns it on ([`Remote::ShownCode`]).
//!
//! On each route, the new identity has no access until its owner grants it ([`crate::grant`]). The commit that binds an
//! identity also writes its entry under its owner, so the active-access page of the owner lists it
//! ([`Grants::list`](crate::grant::Grants::list)).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use core::{fmt, mem};

use rscodec::base64::Profile::Url;
use rscodec::json::{self, Profile::Rfc8259, Slot, Str};
use rscrypto::{ChaCha20Rng, SecretBytes};

use crate::account::{Fresh, generation::Epoch};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::cose;
use crate::credential::Subject;
use crate::crypto::{self, Algorithm};
use crate::event::Type;
use crate::evidence::{Evidence, Method};
use crate::grant::{Decided, Draft, Grant, Grants, Permission, parse_permissions, permissions_form};
use crate::id::{Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal};
use crate::limits::{Limits, SignatureBudget};
use crate::session::Access;
use crate::store::driver::{self, Driver, Plan, Stamp};
use crate::store::{Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Dependency, Key, OperationId, Outcome, Prepared, Proposal, Recover, Recovery};
use crate::{credential, grant, jose, text, trust};

mod child;
mod hosted;
mod pairing;

pub use child::{Child, ChildEnd, child_statement, end_statement};
pub use hosted::{Binding, Bootstrap, CLAIMS_MAX, Platform, Run, Standing, WORKLOAD_BYTES_MAX, Workload};
pub use pairing::{PAIRING_CODE_BYTES, PAIRING_CODE_CHARS, PAIRING_LIFETIME, Pairing, PairingCode};

/// The lifetime of an enrollment request: 10 minutes. An approval gives the agent the same time again to finish.
pub const ENROLLMENT_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// The time from one finish of a waiting request to the next one.
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// The most bytes of the name of an agent, which the approval page shows.
pub const NAME_BYTES_MAX: usize = 64;

/// The most bytes of a loopback address.
pub const LOOPBACK_BYTES_MAX: usize = 128;

/// The number of wrong checks of a user code that locks its request.
pub const ATTEMPTS_MAX: u64 = 5;

/// The bytes of the public key of an agent: a key of the default composite, ML-DSA-65 + ECDSA P-256.
pub const KEY_BYTES: usize = 2017;

/// The most bytes of a JSON body of an agent. The base64url of its key is 2,690 bytes, of a workload credential and of
/// its proof at most 10,923 bytes each, and a token has at most [`jose::TOKEN_BYTES_MAX`] bytes.
pub const BODY_BYTES_MAX: usize = BODY.input_bytes_max as usize;

/// The limits of a JSON body of an agent.
pub(crate) const BODY: json::Limits = json::Limits {
    input_bytes_max: 32 * 1024,
    depth_max: 1,
    // A token has at most `jose::TOKEN_BYTES_MAX` bytes.
    string_bytes_max: 16 * 1024,
    members_max: 8,
    elements_max: 0,
    number_digits_max: 0,
};

/// The slots of the reader: one object, and each of its keys.
pub(crate) const SLOTS: usize = 1 + 8;

/// The limits of the JSON body of an enrollment request: the limits of [`BODY`], with room for the members of a first
/// grant, which the route reads ([`FirstGrant`]). The reader of [`Enrollment`] skips them.
const ENROLLMENT_BODY: json::Limits = json::Limits {
    depth_max: 4,
    elements_max: 64,
    number_digits_max: 20,
    ..BODY
};

/// The first item of each CBOR form of this module. The number changes with the form.
const REQUEST_FORM: &str = "rsauthnz.agent.enrollment.6";
const AGENT_FORM: &str = "rsauthnz.agent.7";
const CLIENT_FORM: &str = "rsauthnz.agent.client.2";
const ANCHOR_FORM: &str = "rsauthnz.agent.anchor.1";
/// The domain of the identifier of the client agent of an owner and a client.
const CLIENT_AGENT_FORM: &str = "rsauthnz.agent.client-agent.1";
const ROTATION_FORM: &str = "rsauthnz.agent.rotation.3";

/// The actions of the audit records.
const REQUEST: &str = "agent.request";
const CHECK: &str = "agent.code";
const APPROVE: &str = "agent.approve";
const ENROLL: &str = "agent.enroll";
const CHILD: &str = "agent.child";
const DECLINE: &str = "agent.decline";
const ROTATE: &str = "agent.rotate";
const WEB_KEY: &str = "agent.web-key";
const REVOKE: &str = "agent.revoke";
const STOP: &str = "agent.stop";

/// The letters of a user code: the base20 alphabet of RFC 8628, section 6.1, with no vowel, so no code spells a word.
const LETTERS: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// The user code of an enrollment request of an agent or of a CLI ([`crate::local::enroll`]): 8 letters of the base20
/// alphabet of RFC 8628. The agent shows it as `WDJB-MJHT`, and the human gives it to the approval page. The first 4
/// letters find the request, and the last 4 check it: a wrong check counts against [`ATTEMPTS_MAX`]. `Debug` does not
/// show it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserCode([u8; 8]);

impl UserCode {
    /// Reads a user code: 8 letters of the alphabet in either case, with each `-` and space ignored.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Request`] for another text: no request has it.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut code = [0; 8];
        let mut letters = text.bytes().filter(|byte| !matches!(byte, b'-' | b' '));
        for slot in &mut code {
            let letter = letters.next().ok_or(Error::Request)?.to_ascii_uppercase();
            LETTERS.contains(&letter).ok_or(Error::Request)?;
            *slot = letter;
        }
        letters.next().is_none().ok_or(Error::Request)?;
        Ok(Self(code))
    }

    /// The text of the code: two groups of 4 letters, such as `WDJB-MJHT`.
    #[must_use]
    pub fn text(&self) -> String {
        let (head, tail) = self.0.split_at(4);
        [head, b"-", tail].concat().into_iter().map(char::from).collect()
    }

    /// A new code from `random`. A byte at or past 240 is drawn again, so each letter has the same chance.
    pub(crate) fn random(random: &mut ChaCha20Rng) -> Self {
        let mut code = [0; 8];
        for slot in &mut code {
            *slot = loop {
                let mut byte = [0];
                random.fill_bytes(&mut byte);
                if byte[0] < 240 {
                    break LETTERS[usize::from(byte[0] % 20)];
                }
            };
        }
        Self(code)
    }

    /// The letters that find the request.
    pub(crate) fn locator(&self) -> &[u8; 4] {
        self.0.first_chunk().expect("a code has 8 letters")
    }

    /// The letters that check the request.
    pub(crate) fn check(&self) -> &[u8; 4] {
        self.0.last_chunk().expect("a code has 8 letters")
    }
}

impl fmt::Debug for UserCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserCode(..)")
    }
}

/// A one-use secret of 32 random bytes. `Debug` does not show it, and its memory is cleared when it drops. The store
/// keeps only its SHA-256 digest.
macro_rules! secret {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(SecretBytes<32>);

        impl $name {
            /// The code of `bytes`, such as the artifact of an accepted commit.
            ///
            /// Cost class: [`Parse`](crate::limits::Class::Parse).
            #[must_use]
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                let Ok(secret) = SecretBytes::try_fill_with(|secret| {
                    secret.copy_from_slice(&bytes);
                    Ok::<_, !>(())
                });
                Self(secret)
            }

            /// The bytes of the code.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }

            /// The SHA-256 digest of the code, which the request record keeps.
            pub(crate) fn digest(&self) -> [u8; 32] {
                crypto::sha256(self.0.as_bytes())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

secret! {
    /// The device code of an enrollment request of an agent or of a CLI: only the agent or the CLI holds it, and it
    /// gives it with each poll and finish.
    DeviceCode
}

secret! {
    /// The redirect code of an approved loopback request. The browser of the human that approved takes it to the
    /// loopback address, and the agent gives it with its finish. Alone it admits nothing: the finish also needs the
    /// device code.
    RedirectCode
}

/// The loopback address of a local agent ([RFC 8252, section 7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)):
/// `http://127.0.0.1:<port>/<path>` or `http://[::1]:<port>/<path>`, with at most [`LOOPBACK_BYTES_MAX`] bytes. The
/// path has only letters, digits, `-`, `.`, `_`, `~`, and `/`, so it has no query and no fragment. The name
/// `localhost` is not valid: a resolver can give another address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loopback(Box<str>);

impl Loopback {
    /// Reads a loopback address.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Loopback`] for another text.
    pub fn parse(text: &str) -> Result<Self, Error> {
        (text.len() <= LOOPBACK_BYTES_MAX).ok_or(Error::Loopback)?;
        let rest = text
            .strip_prefix("http://127.0.0.1:")
            .or_else(|| text.strip_prefix("http://[::1]:"))
            .ok_or(Error::Loopback)?;
        let (port, path) = rest.split_once('/').ok_or(Error::Loopback)?;
        let port_valid = (1..=5).contains(&port.len())
            && !port.starts_with('0')
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok();
        let path_valid = path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte));
        (port_valid && path_valid).ok_or(Error::Loopback)?;
        Ok(Self(text.into()))
    }

    /// The text of the address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The address that the browser goes to after the approval: the loopback address with the query `code=` and the
    /// base64url of `code`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn redirect(&self, code: &RedirectCode) -> String {
        let mut out = [0; 43];
        let encoded = Url
            .encode(code.as_bytes(), &mut out)
            .expect("32 bytes have 43 base64url characters");
        let encoded = core::str::from_utf8(encoded).expect("base64url is ASCII");
        [&*self.0, "?code=", encoded].concat()
    }
}

/// The enrollment of agents under one authority: its requests, approvals, pairing offers, and agent identities. The
/// authority separates the records of two sites in one store, and its namespace is the namespace of each agent
/// identifier.
#[derive(Clone, Debug)]
pub struct Agents {
    authority: Id<Authority>,
    limits: Limits,
    remote: Remote,
    /// The key of the keyed digests of pairing codes ([`Self::with_pairing`]). Each clone shares it.
    pairing: Option<Arc<SecretBytes<32>>>,
}

/// What a remote agent with no workload identity can use to enroll ([`Agents::with_remote`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Remote {
    /// Only a pairing code that its owner makes ([`Agents::offer`]). An enrollment request with no loopback address and
    /// no workload refuses with [`Error::ShownCode`]. The default.
    #[default]
    Pairing,
    /// Also a user code that the agent shows, for an agent that cannot take input (RFC 10027, section 6.2.1). The
    /// approval page gives the time and the route of the request, asks whether the human started it on another
    /// device, and gives decline ([`Agents::decline`]) the same weight as approve.
    ShownCode,
}

/// The route on which an agent enrolled ([`crate::agent`] module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    /// A local agent with a [`Loopback`] address.
    Loopback,
    /// A hosted agent with the verified identity of its workload.
    Workload,
    /// A remote agent with a pairing code of its owner.
    Pairing,
    /// An agent that showed a user code ([`Remote::ShownCode`]).
    ShownCode,
    /// An OAuth client of the bearer bridge ([`crate::bridge`]).
    Client,
    /// A child of an enrolled agent, which its parent enrolled ([`Agents::child`]).
    Child,
}

impl Route {
    /// The route of a request with `loopback` and `workload`: the workload first, because the approval page shows it
    /// first.
    const fn of(loopback: bool, workload: bool) -> Self {
        match (loopback, workload) {
            (_, true) => Self::Workload,
            (true, false) => Self::Loopback,
            (false, false) => Self::ShownCode,
        }
    }

    /// The number of the route in a record.
    pub(crate) const fn number(self) -> u64 {
        match self {
            Self::Loopback => 0,
            Self::Workload => 1,
            Self::Pairing => 2,
            Self::ShownCode => 3,
            Self::Client => 4,
            Self::Child => 5,
        }
    }

    /// The route of the number `number` of a record, or `None` for another number.
    pub(crate) const fn from_number(number: u64) -> Option<Self> {
        match number {
            0 => Some(Self::Loopback),
            1 => Some(Self::Workload),
            2 => Some(Self::Pairing),
            3 => Some(Self::ShownCode),
            4 => Some(Self::Client),
            5 => Some(Self::Child),
            _ => None,
        }
    }
}

/// A new enrollment request, as the agent gets it at once ([`Agents::enroll`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Started {
    /// The user code. The agent shows it, and for a loopback request it also puts it into the address of the approval
    /// page that it opens.
    pub code: UserCode,
    /// The identifier of the agent after its finish. Keep it: [`Agents::identity`] reads the agent by it.
    pub agent: Id<Agent>,
}

impl Started {
    /// The JSON body of the answer to the agent, in the shape of a device authorization response (RFC 8628, section
    /// 3.2): `{"agent","user_code","device_code","verification_uri","verification_uri_complete","expires_in",
    /// "interval"}`. `verification` is the address of the approval page, with no query: the complete address adds the
    /// query `code=` and the user code. The device code is base64url.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn json(&self, device: &DeviceCode, verification: &str) -> Vec<u8> {
        let code = self.code.text();
        let complete = [verification, "?code=", &code].concat();
        // Each string can grow six times by its escapes. The rest is less than 512 bytes.
        let mut out = vec![0; 512 + 6 * (verification.len() + complete.len())];
        let len = json::write(&mut out, |place| {
            place.object(|body| {
                body.member("agent").str(&self.agent.to_string())?;
                body.member("user_code").str(&code)?;
                body.member("device_code").base64url(device.as_bytes())?;
                body.member("verification_uri").str(verification)?;
                body.member("verification_uri_complete").str(&complete)?;
                body.member("expires_in").u64(ENROLLMENT_LIFETIME.as_secs())?;
                body.member("interval").u64(POLL_INTERVAL.as_secs())
            })
        })
        .expect("the body fits its buffer");
        out.truncate(len);
        out
    }
}

/// The JSON body of an enrollment request of an agent: `{"name","key","loopback","token","credential","proof"}`, with
/// the base64url of the key, an optional loopback address, and for a hosted agent either a token, or the base64url of a
/// workload credential and of its proof. The reader ignores each other member, so a member that names an owner names
/// none.
#[derive(Debug)]
pub struct Enrollment {
    /// The public key of the agent.
    pub key: Box<[u8; KEY_BYTES]>,
    /// The name of the agent. [`Agents::enroll`] checks it.
    pub name: String,
    /// The loopback address of a local agent.
    pub loopback: Option<Loopback>,
    /// The workload identity of a hosted agent, which the host checks before [`Agents::enroll`].
    pub bootstrap: Option<Bootstrap>,
}

impl Enrollment {
    /// Reads the body `json`, of at most [`BODY_BYTES_MAX`] bytes.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `json` is not a JSON object with a name and a key of [`KEY_BYTES`] bytes, or is longer
    /// than its bound, or has a token with a credential or a proof, or a credential with no proof or a proof with no
    /// credential. [`Error::Loopback`] if the loopback address is not valid.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        let names = ["name", "key", "loopback", "token", "credential", "proof"];
        let [name, key, loopback, token, credential, proof] = members_within::<_, 32>(json, &ENROLLMENT_BODY, names)?;
        let bootstrap = match (token, credential, proof) {
            (None, None, None) => None,
            (Some(token), None, None) => Some(Bootstrap::Token(token)),
            (None, Some(credential), Some(proof)) => Some(Bootstrap::Credential {
                credential: base64url(&credential)?,
                proof: base64url(&proof)?,
            }),
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            key: public_key(key)?,
            name: name.ok_or(Error::Malformed)?,
            loopback: loopback.as_deref().map(Loopback::parse).transpose()?,
            bootstrap,
        })
    }
}

/// The JSON body of a finish of an agent: `{"user_code","device_code","redirect_code"}`, with the base64url of each
/// code, and the redirect code only for a loopback request. `Debug` shows no code.
#[derive(Debug)]
pub struct Finish {
    /// The user code of the request.
    pub code: UserCode,
    /// The device code of the request.
    pub device: DeviceCode,
    /// The redirect code that the browser brought to the loopback address.
    pub redirect: Option<RedirectCode>,
}

impl Finish {
    /// Reads the body `json`, of at most [`BODY_BYTES_MAX`] bytes.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `json` is not a JSON object with a user code and a device code, or a code is not 32
    /// bytes. [`Error::Request`] if the user code is not one of the alphabet.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        let [code, device, redirect] = members(json, ["user_code", "device_code", "redirect_code"])?;
        let secret = |text: &str| -> Result<[u8; 32], Error> {
            base64url(text)?.as_slice().try_into().map_err(|_| Error::Malformed)
        };
        Ok(Self {
            code: UserCode::parse(&code.ok_or(Error::Malformed)?)?,
            device: DeviceCode::from_bytes(secret(&device.ok_or(Error::Malformed)?)?),
            redirect: redirect
                .as_deref()
                .map(secret)
                .transpose()?
                .map(RedirectCode::from_bytes),
        })
    }
}

/// The JSON body of a rotation of the key of an agent: `{"agent","old_key","new_key","old_signature",
/// "new_signature"}`, with the text form of the agent identifier, the base64url of the current and of the new public
/// key, and the base64url of the signature of the rotation statement ([`Rotation::statement`]) by each of them. The
/// reader ignores each other member, so a member that names an owner names none.
#[derive(Debug)]
pub struct Rotation {
    /// The agent.
    pub agent: Id<Agent>,
    /// The current public key of the agent.
    pub old_key: Box<[u8; KEY_BYTES]>,
    /// The new public key of the agent.
    pub new_key: Box<[u8; KEY_BYTES]>,
    /// The signature of the statement by the current key.
    pub old_signature: Vec<u8>,
    /// The signature of the statement by the new key.
    pub new_signature: Vec<u8>,
}

impl Rotation {
    /// Reads the body `json`, of at most [`BODY_BYTES_MAX`] bytes.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `json` is not a JSON object with an agent identifier, two keys of [`KEY_BYTES`] bytes,
    /// and two signatures, or is longer than its bound.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        let names = ["agent", "old_key", "new_key", "old_signature", "new_signature"];
        let [agent, old_key, new_key, old_signature, new_signature] = members(json, names)?;
        let agent = agent.ok_or(Error::Malformed)?;
        Ok(Self {
            agent: agent.parse().map_err(|_| Error::Malformed)?,
            old_key: public_key(old_key)?,
            new_key: public_key(new_key)?,
            old_signature: base64url(&old_signature.ok_or(Error::Malformed)?)?,
            new_signature: base64url(&new_signature.ok_or(Error::Malformed)?)?,
        })
    }

    /// The statement that the current key `old` and the new key `new` of `agent` each sign for the rotation from the
    /// key generation `generation` ([`Identity::generation`]): the canonical CBOR form `["rsauthnz.agent.rotation.3",
    /// agent, old, new, generation]`, with the COSE Key Thumbprint of each key. Each rotation raises the generation, so
    /// a statement of an earlier generation never matches again, also after a rotation back to an earlier key.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn statement(agent: &Id<Agent>, old: &[u8; KEY_BYTES], new: &[u8; KEY_BYTES], generation: u64) -> Vec<u8> {
        cbor::form([
            Value::Text(ROTATION_FORM),
            agent.to_cbor(),
            Value::Bytes(&cose::fingerprint(old)),
            Value::Bytes(&cose::fingerprint(new)),
            Value::Unsigned(generation),
        ])
        .into_vec()
    }
}

/// The string members `names` of the JSON object `json`, in order. The reader ignores each other member.
fn members<const N: usize>(json: &[u8], names: [&str; N]) -> Result<[Option<String>; N], Error> {
    members_within::<N, SLOTS>(json, &BODY, names)
}

/// The string members `names` of the JSON object `json` within `limits`, with `SLOTS` slots for the reader. The reader
/// skips each other member.
fn members_within<const N: usize, const SLOTS: usize>(
    json: &[u8],
    limits: &json::Limits,
    names: [&str; N],
) -> Result<[Option<String>; N], Error> {
    let mut scratch = [Slot::EMPTY; SLOTS];
    json::read(json, limits, Rfc8259, &mut scratch, |reader| {
        let mut found = [const { None }; N];
        let mut members = reader.value().members()?;
        while let Some((name, value)) = members.next()? {
            if let Some(at) = names.iter().position(|known| name == *known) {
                found[at] = Some(text(value.str()?)?);
            }
        }
        Ok(found)
    })
    .map_err(|_| Error::Malformed)
}

/// The text of a JSON string, with its escapes read.
pub(crate) fn text(value: Str<'_>) -> Result<String, json::Error> {
    let mut out = vec![0; value.len()];
    Ok(value.decode(&mut out)?.into())
}

/// The bytes of the base64url text `text`, with no padding.
pub(crate) fn base64url(text: &str) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; Url.decoded_len(text.as_bytes()).map_err(|_| Error::Malformed)?];
    Url.decode(text.as_bytes(), &mut out).map_err(|_| Error::Malformed)?;
    Ok(out)
}

/// The public key of the member `text` of a body: the base64url of [`KEY_BYTES`] bytes.
pub(crate) fn public_key(text: Option<String>) -> Result<Box<[u8; KEY_BYTES]>, Error> {
    let key = base64url(&text.ok_or(Error::Malformed)?)?;
    key.into_boxed_slice().try_into().map_err(|_| Error::Malformed)
}

/// An enrollment request, as the approval page shows it to a signed-in human ([`Agents::request`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The identifier of the agent after its finish: its owner grants it under this identifier.
    pub agent: Id<Agent>,
    /// The name that the agent gave, such as `build-agent`. Show it as text, never as markup.
    pub name: String,
    /// The COSE Key Thumbprint of the key of the agent. The agent shows the same fingerprint
    /// ([`Handle::fingerprint`](crate::custody::Handle::fingerprint)), so the human can compare them.
    pub fingerprint: [u8; 32],
    /// The loopback address of a local agent, or `None` for an agent that finishes with its device code alone.
    pub loopback: Option<Loopback>,
    /// The verified workload of a hosted agent, or `None` for an agent that gave none. Show it as text.
    pub workload: Option<Workload>,
    /// The time of the request, as the time since the Unix epoch.
    pub created: Duration,
    /// The end of the request, as the time since the Unix epoch.
    pub ends: Duration,
    /// Whether an account approved the request.
    pub approved: bool,
    /// The first grant that the agent asks for, with its reason, or `None`. Show the reason as text. The approval gives
    /// this grant or a narrower one ([`Agents::approve`]).
    pub grant: Option<FirstGrant>,
}

/// The first grant that an agent asks for in its enrollment request, with its reason ([`Agents::enroll`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstGrant {
    /// The services that the agent asks to reach.
    pub audiences: Vec<Id<Audience>>,
    /// The permissions that the agent asks for.
    pub permissions: Vec<Permission>,
    /// The end of the grant, as the time since the Unix epoch in whole seconds.
    pub deadline: Duration,
    /// Why the agent asks: at most [`TEXT_BYTES_MAX`](crate::approval::TEXT_BYTES_MAX) bytes that pass the
    /// [text check](crate::text::check).
    pub reason: String,
}

impl FirstGrant {
    /// The grant that the agent asks for.
    #[must_use]
    pub fn draft(&self) -> Draft<'_> {
        Draft {
            audiences: &self.audiences,
            permissions: &self.permissions,
            deadline: self.deadline,
            allowance: None,
        }
    }

    /// The record form `[audiences, permissions, deadline, reason]`.
    fn form(&self) -> Value<'_> {
        Value::Array(vec![
            Value::Array(self.audiences.iter().map(Id::to_cbor).collect()),
            permissions_form(&self.permissions),
            Value::Unsigned(self.deadline.as_secs()),
            Value::Text(&self.reason),
        ])
    }

    /// The grant of the record form `value`, or `None` for another form, or for more than `limits` permit.
    fn parse(value: &Value<'_>, limits: Limits) -> Option<Self> {
        let Value::Array(items) = value else {
            return None;
        };
        let [
            Value::Array(audiences),
            Value::Array(permissions),
            Value::Unsigned(deadline),
            Value::Text(reason),
        ] = items.as_slice()
        else {
            return None;
        };
        (audiences.len() <= limits.audiences && permissions.len() <= limits.permissions).then_some(())?;
        Some(Self {
            audiences: audiences
                .iter()
                .map(|audience| Id::from_cbor(audience).ok())
                .collect::<Option<_>>()?,
            permissions: parse_permissions(permissions)?,
            deadline: Duration::from_secs(*deadline),
            reason: (*reason).into(),
        })
    }
}

impl Request {
    /// The route of the request: [`Route::Workload`] for a request with a workload, [`Route::Loopback`] for a request
    /// with a loopback address, and else [`Route::ShownCode`]. Show it with the time of the request.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn route(&self) -> Route {
        Route::of(self.loopback.is_some(), self.workload.is_some())
    }
}

/// The answer of a check of a user code, which the commit of its proposal releases ([`Self::release`]). The proposal
/// reads the request at its version and writes its next version, and for a wrong code it counts the wrong check. Thus
/// of the checks that read one version, one commits and each other conflicts, so each answer costs one commit, also
/// for checks at the same time.
#[derive(Debug)]
pub struct Checked<T> {
    operation: OperationId,
    answer: Option<T>,
}

impl<T> Checked<T> {
    /// The check of `proposal`, with `answer` for a right code, or `None` for a wrong one.
    pub(crate) fn new(proposal: &Proposal, answer: Option<T>) -> Self {
        Self {
            operation: proposal.operation().id.clone(),
            answer,
        }
    }

    /// The answer of a right code, if `outcome` is the accepted commit of the proposal of this check, also the receipt
    /// of a lookup of its operation after a lost response. `None` for a wrong code, and for each other outcome: show
    /// nothing of the request, and tell the human to give the code again.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn release(self, outcome: &Outcome) -> Option<T> {
        let Outcome::Accepted(receipt) = outcome else {
            return None;
        };
        (*receipt.operation() == self.operation)
            .then_some(self.answer)
            .flatten()
    }
}

/// The state of an enrollment request for its agent ([`Agents::finish`]).
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "the caller matches the status at once, as it takes `(Proposal, Plan)` from each other operation; a box adds an allocation to each finish"
)]
pub enum Status {
    /// No account approved the request yet. Ask again after [`POLL_INTERVAL`].
    Waiting,
    /// An account approved the request. The commit of the proposal consumes the request and writes the agent identity.
    Approved(Proposal, Plan),
}

/// What an agent holds to prove its requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holder {
    /// An enrolled agent: the COSE Key Thumbprint of its composite ML-DSA-65 + ECDSA P-256 public key. Each request
    /// presents the key, and proves the possession of it.
    Key([u8; 32]),
    /// The agent of a workload that its owner approved for each run ([`Standing`]), which is [`Identity::workload`]. It
    /// holds no key: each run proves its own key, with a token of its platform for that key.
    Workload,
    /// A client agent of the bearer bridge ([`crate::bridge`]): the client identifier of the OAuth client that its owner
    /// approved. It holds no key, so it presents bearer tokens, and it has no rotation.
    Client(Box<str>),
}

/// A current agent identity ([`Agents::identity`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The identifier of the agent.
    pub agent: Id<Agent>,
    /// The human owner: the account of the approval.
    pub owner: Id<Human>,
    /// What the agent holds to prove its requests.
    pub holder: Holder,
    /// The name that the agent gave at its request, or that its owner gave to a workload.
    pub name: String,
    /// The verified workload of the request of a hosted agent, or the workload that its owner approved for each run.
    /// `None` for each other agent.
    pub workload: Option<Workload>,
    /// The time of the finish, as the time since the Unix epoch.
    pub created: Duration,
    /// The generation of the identity: 1 at the enrollment, and 1 more for each rotation and each new key for the web.
    /// The next rotation statement names it ([`Rotation::statement`]).
    pub generation: u64,
    /// The version of the identity record. A rotation writes a new one, and a revocation ends the record.
    pub version: AuthorityVersion,
    /// The version of the anchor record of the agents of the owner at the enrollment. The one stop of the owner
    /// ([`Agents::stop`]) ends that record, so each identity that binds it refuses from then on.
    pub anchor: AuthorityVersion,
    /// The end of the record of a child: the deadline of its grant, which never changes ([`Agents::child`]). `None` for
    /// each other agent.
    pub end: Option<Duration>,
    /// The Ed25519 public key that signs the requests of the agent for other sites ([`Agents::web_key`]).
    pub web: Option<[u8; 32]>,
}

impl Identity {
    /// The COSE Key Thumbprint of the key of the agent, as the approval page shows it at the enrollment
    /// ([`Request::fingerprint`]), or `None` for an agent that holds no key.
    #[must_use]
    pub const fn fingerprint(&self) -> Option<[u8; 32]> {
        match self.holder {
            Holder::Key(thumbprint) => Some(thumbprint),
            Holder::Workload | Holder::Client(_) => None,
        }
    }

    /// The JSON body of the answer to the finish or to a rotation of the agent: `{"agent","owner","generation"}`, the
    /// text form of each identifier and the generation of the key.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn json(&self) -> Vec<u8> {
        let (agent, owner) = (self.agent.to_string(), self.owner.to_string());
        let mut out = vec![0; 96 + 6 * (agent.len() + owner.len())];
        let len = json::write(&mut out, |place| {
            place.object(|body| {
                body.member("agent").str(&agent)?;
                body.member("owner").str(&owner)?;
                body.member("generation").u64(self.generation)
            })
        })
        .expect("the body fits its buffer");
        out.truncate(len);
        out
    }

    /// The record form of an enrolled agent: `["rsauthnz.agent.7", owner, key, name, created, workload, anchor, web]`,
    /// with `key` the COSE Key Thumbprint of its key, or null for the agent of an approved workload, `created` in whole
    /// seconds, `workload` its form or null, `anchor` the version of the anchor record of the agents of the owner, and
    /// `web` the key of [`Self::web`] or null.
    /// The record form of a client agent:
    /// `["rsauthnz.agent.client.2", owner, client, name, created, anchor]`.
    pub(crate) fn form(&self) -> Box<[u8]> {
        let key = match &self.holder {
            Holder::Key(thumbprint) => Value::Bytes(thumbprint),
            Holder::Workload => Value::Null,
            Holder::Client(client) => {
                return cbor::form([
                    Value::Text(CLIENT_FORM),
                    self.owner.to_cbor(),
                    Value::Text(client),
                    Value::Text(&self.name),
                    Value::Unsigned(self.created.as_secs()),
                    self.anchor.to_cbor(),
                ]);
            }
        };
        cbor::form([
            Value::Text(AGENT_FORM),
            self.owner.to_cbor(),
            key,
            Value::Text(&self.name),
            Value::Unsigned(self.created.as_secs()),
            workload_form(self.workload.as_ref()),
            self.anchor.to_cbor(),
            self.web.as_ref().map_or(Value::Null, |web| Value::Bytes(web)),
        ])
    }

    /// The identity of `agent` in the record `record`, or `None` for another form within `limits`. The generation is
    /// the count of the version.
    pub(crate) fn parse(agent: &Id<Agent>, record: &Record, limits: Limits) -> Option<Self> {
        let value = cbor::decode(&record.data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let (owner, holder, name, created, workload, anchor, web) = match items.as_slice() {
            [
                Value::Text(AGENT_FORM),
                owner,
                key,
                Value::Text(name),
                Value::Unsigned(created),
                workload,
                anchor,
                web,
            ] => {
                let workload = workload_parse(workload)?;
                let web = match web {
                    Value::Null => None,
                    Value::Bytes(web) => Some((*web).try_into().ok()?),
                    _ => return None,
                };
                let holder = match key {
                    Value::Bytes(thumbprint) => Holder::Key((*thumbprint).try_into().ok()?),
                    Value::Null if workload.is_some() => Holder::Workload,
                    _ => return None,
                };
                (owner, holder, name, created, workload, anchor, web)
            }
            [
                Value::Text(CLIENT_FORM),
                owner,
                Value::Text(client),
                Value::Text(name),
                Value::Unsigned(created),
                anchor,
            ] => (
                owner,
                Holder::Client((*client).into()),
                name,
                created,
                None,
                anchor,
                None,
            ),
            _ => return None,
        };
        Some(Self {
            agent: agent.clone(),
            owner: Id::from_cbor(owner).ok()?,
            holder,
            name: (*name).into(),
            workload,
            created: Duration::from_secs(*created),
            generation: record.version.count()?,
            version: record.version.clone(),
            anchor: AuthorityVersion::from_cbor(anchor).ok()?,
            end: record.end,
            web,
        })
    }

    /// Whether the anchor record `anchor` of the agents of the owner is the one that the identity binds: the owner did
    /// not stop its agents since the enrollment.
    pub(crate) fn anchored(&self, anchor: Option<&Record>) -> bool {
        anchor.is_some_and(|anchor| anchor.version == self.anchor)
    }
}

/// The anchor record of the agents of one owner, as an enrollment reads it: its current version, or the version of a
/// new record when no record exists, as after a stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// The current record, at its version.
    Current(AuthorityVersion),
    /// No record: the enrollment writes one at this version, which the driver allocated above each dead version.
    New(AuthorityVersion),
}

impl Anchor {
    /// The version that the new identity binds.
    #[must_use]
    pub const fn version(&self) -> &AuthorityVersion {
        match self {
            Self::Current(version) | Self::New(version) => version,
        }
    }
}

/// The approval of an enrollment request: the owner, the account generation of its verification, the digest of the
/// redirect code of a loopback request, and the first grant that the owner decided.
type Approval = (Id<Human>, Epoch, Option<[u8; 32]>, Option<Decided>);

/// An enrollment request record: `[REQUEST_FORM, check, device, agent, key, name, created, loopback, attempts,
/// approved, workload, asked]`. `check` is the last 4 letters of the user code, `device` the SHA-256 digest of the
/// device code, `key` the COSE Key Thumbprint of the key of the agent, `created` the time of the request in whole
/// seconds, `loopback` the loopback address or null, `attempts` the number of wrong checks, `approved` the [`Approval`]
/// or null, `workload` its issuer and its subject, or null, and `asked` the first grant that the agent asks for, or
/// null.
struct Pending {
    check: [u8; 4],
    device: [u8; 32],
    agent: Id<Agent>,
    key: [u8; 32],
    name: String,
    created: u64,
    loopback: Option<Loopback>,
    attempts: u64,
    approved: Option<Approval>,
    workload: Option<Workload>,
    asked: Option<FirstGrant>,
}

impl Pending {
    /// The record form.
    fn form(&self) -> Box<[u8]> {
        let approved = self
            .approved
            .as_ref()
            .map_or(Value::Null, |(owner, epoch, redirect, decided)| {
                Value::Array(vec![
                    owner.to_cbor(),
                    epoch.form(),
                    redirect.as_ref().map_or(Value::Null, |digest| Value::Bytes(digest)),
                    decided.as_ref().map_or(Value::Null, Decided::form),
                ])
            });
        cbor::form([
            Value::Text(REQUEST_FORM),
            Value::Bytes(&self.check),
            Value::Bytes(&self.device),
            self.agent.to_cbor(),
            Value::Bytes(&self.key),
            Value::Text(&self.name),
            Value::Unsigned(self.created),
            self.loopback
                .as_ref()
                .map_or(Value::Null, |loopback| Value::Text(loopback.as_str())),
            Value::Unsigned(self.attempts),
            approved,
            workload_form(self.workload.as_ref()),
            self.asked.as_ref().map_or(Value::Null, FirstGrant::form),
        ])
    }

    /// The request of the record `record`, or `None` for another form within `limits`.
    fn parse(record: &Record, limits: Limits) -> Option<Self> {
        let value = cbor::decode(&record.data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(REQUEST_FORM),
            Value::Bytes(check),
            Value::Bytes(device),
            agent,
            Value::Bytes(key),
            Value::Text(name),
            Value::Unsigned(created),
            loopback,
            Value::Unsigned(attempts),
            approved,
            workload,
            asked,
        ] = items.as_slice()
        else {
            return None;
        };
        let asked = match asked {
            Value::Null => None,
            asked => Some(FirstGrant::parse(asked, limits)?),
        };
        let loopback = match loopback {
            Value::Null => None,
            Value::Text(text) => Some(Loopback::parse(text).ok()?),
            _ => return None,
        };
        let approved = match approved {
            Value::Null => None,
            Value::Array(items) => {
                let [owner, epoch, redirect, decided] = items.as_slice() else {
                    return None;
                };
                let redirect = match redirect {
                    Value::Null => None,
                    Value::Bytes(digest) => Some((*digest).try_into().ok()?),
                    _ => return None,
                };
                let decided = match decided {
                    Value::Null => None,
                    decided => Some(Decided::parse(decided, limits)?),
                };
                Some((Id::from_cbor(owner).ok()?, Epoch::parse(epoch)?, redirect, decided))
            }
            _ => return None,
        };
        Some(Self {
            check: (*check).try_into().ok()?,
            device: (*device).try_into().ok()?,
            agent: Id::from_cbor(agent).ok()?,
            key: (*key).try_into().ok()?,
            name: (*name).into(),
            created: *created,
            loopback,
            attempts: *attempts,
            approved,
            workload: workload_parse(workload)?,
            asked,
        })
    }
}

/// The form of the workload `workload` of a record: `[issuer, subject, [[claim, text], …]]`, or null.
fn workload_form(workload: Option<&Workload>) -> Value<'_> {
    workload.map_or(Value::Null, |workload| {
        let claims = workload.claims().iter();
        let claims = claims.map(|(name, text)| Value::Array(vec![Value::Text(name), Value::Text(text)]));
        Value::Array(vec![
            Value::Text(workload.issuer()),
            Value::Text(workload.subject()),
            Value::Array(claims.collect()),
        ])
    })
}

/// The workload of the form `value` of a record, or `None` in it for null. `None` for another form.
fn workload_parse(value: &Value<'_>) -> Option<Option<Workload>> {
    match value {
        Value::Null => Some(None),
        Value::Array(items) => match items.as_slice() {
            [Value::Text(issuer), Value::Text(subject), Value::Array(claims)] => {
                let claims = claims.iter().map(|claim| match claim {
                    Value::Array(claim) => match claim.as_slice() {
                        [Value::Text(name), Value::Text(text)] => Some(((*name).into(), (*text).into())),
                        _ => None,
                    },
                    _ => None,
                });
                Workload::stored(issuer, subject, claims.collect::<Option<_>>()?).map(Some)
            }
            _ => None,
        },
        _ => None,
    }
}

impl Agents {
    /// The enrollment of agents under `authority`, whose records and forms are within `limits`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn new(authority: Id<Authority>, limits: Limits) -> Self {
        Self {
            authority,
            limits,
            remote: Remote::Pairing,
            pairing: None,
        }
    }

    /// The enrollment with `remote`, what a remote agent with no workload identity can use. The default is
    /// [`Remote::Pairing`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn with_remote(mut self, remote: Remote) -> Self {
        self.remote = remote;
        self
    }

    /// The enrollment with `key`, the key of the keyed digests of pairing codes ([`Self::offer`]). The store keeps only
    /// these digests, so a dump of the store gives no code, and a writer of the store with no key cannot make an offer
    /// whose code it knows. Derive the key from a secret of the site, apart from each other key. A new key ends each
    /// open offer.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn with_pairing(mut self, key: [u8; 32]) -> Self {
        self.pairing = Some(Arc::new(SecretBytes::new(key)));
        self
    }

    /// Proposes an enrollment request of an agent with the public key `key` and the name `name`, for a local agent with
    /// the address `loopback`, and for a hosted agent with its verified workload `workload`, which the request keeps
    /// for the approval page. The agent stores the private part of `key` in custody before the request. The
    /// commit writes the request, which ends after [`ENROLLMENT_LIFETIME`]. Give the agent the [`Started`] value at
    /// once, and the device code from the artifact of the accepted commit: [`DeviceCode::from_bytes`]. A request
    /// authenticates no caller, so its audit names the agent, and no field names an owner. The operation identity is
    /// new: after a lost response, the agent asks again, and the earlier request ends unused. Two open requests with
    /// the first 4 letters of one user code conflict: ask again. A request with no loopback address and no workload
    /// is the agent-shown code, which needs [`Remote::ShownCode`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse), and its commit. Limit the rate of requests of one client.
    ///
    /// # Errors
    ///
    /// [`Error::ShownCode`] for a request with no loopback address and no workload under [`Remote::Pairing`].
    /// [`Error::Name`] if `name` is empty, longer than [`NAME_BYTES_MAX`], or fails the [text check](crate::text::check).
    /// [`Error::Time`] if `now` has no bound or the end overflows, and [`Error::Transition`] for the proposal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the key, the name, the loopback address, the workload, the first grant, the time, and the random source are each one input of one request"
    )]
    pub fn enroll(
        &self,
        key: &[u8; KEY_BYTES],
        name: &str,
        loopback: Option<&Loopback>,
        workload: Option<&Workload>,
        grant: Option<&FirstGrant>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Started), Error> {
        let route = Route::of(loopback.is_some(), workload.is_some());
        (route != Route::ShownCode || self.remote == Remote::ShownCode).ok_or(Error::ShownCode)?;
        name_valid(name)?;
        if let Some(grant) = grant {
            let reason = &grant.reason;
            let valid =
                !reason.is_empty() && reason.len() <= crate::approval::TEXT_BYTES_MAX && text::check(reason).is_ok();
            valid.ok_or(Error::Reason)?;
            self.grants().deadline(&grant.draft(), now)?;
        }
        now.latest()?;
        let end = now
            .estimate()
            .checked_add(ENROLLMENT_LIFETIME)
            .ok_or(TimeError::Overflow)?;
        let code = UserCode::random(random);
        let device = cleared(|| DeviceCode::from_bytes(draw(random)));
        let agent = self.new_agent(random);
        let request = self.request_key(&code);
        let pending = Pending {
            check: *code.check(),
            device: device.digest(),
            agent: agent.clone(),
            key: cose::fingerprint(key),
            name: name.into(),
            created: now.estimate().as_secs(),
            loopback: loopback.cloned(),
            attempts: 0,
            approved: None,
            workload: workload.cloned(),
            asked: grant.cloned(),
        };
        let actor = Principal::Agent(agent.clone());
        let mut proposal = self.proposal(
            OperationId::random(random),
            actor,
            REQUEST,
            Value::Bytes(request.as_bytes()),
            now,
        )?;
        let version = self.version(1, &device.digest());
        proposal.write(request.clone(), None, version.clone(), Some(end), pending.form())?;
        proposal.prepare(Prepared::new(device.as_bytes().to_vec(), request, version))?;
        Ok((proposal, Plan::default(), Started { code, agent }))
    }

    /// Proposes the check of the user code `code` by the signed-in human of `access`, for the approval page. Commit the
    /// proposal: [`Checked::release`] of its outcome gives the request for a right code. Show its fingerprint as the
    /// agent shows it, so that the human approves only the agent on their own screen.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One request lookup, and its commit.
    ///
    /// # Errors
    ///
    /// [`Error::Request`] if no request has the first 4 letters of `code`: it ended, or a finish consumed it.
    /// [`Error::Locked`] after [`ATTEMPTS_MAX`] wrong checks, and [`Error::Expired`] after its end. [`Error::Time`] if
    /// `now` has no bound. [`Error::Record`] if the record has no valid form, and [`Failure::Store`] if the read fails.
    /// [`Error::Transition`] for the proposal.
    pub async fn request<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        code: &UserCode,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Checked<Request>), Failure<S::Error>> {
        let (key, record, pending) = self.open(store, code, now).await?;
        let right = pending.check == *code.check();
        let ends = record.end.ok_or(Error::Record)?;
        let request = right.then(|| Request {
            agent: pending.agent.clone(),
            fingerprint: pending.key,
            name: pending.name.clone(),
            loopback: pending.loopback.clone(),
            workload: pending.workload.clone(),
            created: Duration::from_secs(pending.created),
            ends,
            approved: pending.approved.is_some(),
            grant: pending.asked.clone(),
        });
        let proposal = self.check(key, &record, pending, access.session().account(), right, now, random)?;
        let checked = Checked::new(&proposal, request);
        Ok((proposal, Plan::default(), checked))
    }

    /// Proposes the approval of the request of `code` by the account of `fresh`, a fresh user verification of a
    /// passkey session. Thus an approval comes only from a signed-in human, and the owner comes only from the approval.
    /// The agent then has [`ENROLLMENT_LIFETIME`] to finish. The proposal reads the session and the request at their
    /// versions, so a second approval conflicts. Its deadline is the earliest of the end of the verification and of the
    /// request.
    ///
    /// The approval is also a check of `code`: for a wrong code, the proposal counts the wrong check and approves
    /// nothing. [`Checked::release`] of the accepted commit gives the loopback address of a loopback request, or `None`
    /// in it for another request. Only the receipt of that commit gives the redirect code: [`RedirectCode::from_bytes`]
    /// of its artifact. Then send the browser to [`Loopback::redirect`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One request lookup, and its commit.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::request`]. [`Error::Approved`] if an account approved the request already. [`Error::Time`]
    /// if the end overflows.
    pub async fn approve<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        code: &UserCode,
        grant: Option<&Decided>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Checked<Option<Loopback>>), Failure<S::Error>> {
        let owner = fresh.account();
        let (key, record, mut pending) = self.open(store, code, now).await?;
        if pending.check != *code.check() {
            let proposal = self.check(key, &record, pending, owner, false, now, random)?;
            let checked = Checked::new(&proposal, None);
            return Ok((proposal, Plan::default(), checked));
        }
        pending.approved.is_none().ok_or(Error::Approved)?;
        let actor = Principal::Human(owner.clone());
        let mut proposal = self.proposal(
            OperationId::random(random),
            actor,
            APPROVE,
            Value::Bytes(key.as_bytes()),
            now,
        )?;
        fresh.gate(&mut proposal)?;
        proposal.until(record.end.ok_or(Error::Record)?);
        let end = now
            .estimate()
            .checked_add(ENROLLMENT_LIFETIME)
            .ok_or(TimeError::Overflow)?;
        let redirect = pending
            .loopback
            .is_some()
            .then(|| cleared(|| RedirectCode::from_bytes(draw(random))));
        if let (Some(grant), Some(asked)) = (grant, &pending.asked) {
            grant::within(&grant.draft(), &asked.draft()).ok_or(Error::Wider)?;
        }
        pending.approved = Some((
            owner.clone(),
            fresh.epoch.clone(),
            redirect.as_ref().map(RedirectCode::digest),
            grant.cloned(),
        ));
        let version = self.rewrite(&mut proposal, key.clone(), &record, &pending, Some(end))?;
        if let Some(redirect) = redirect {
            proposal.prepare(Prepared::new(redirect.as_bytes().to_vec(), key, version))?;
        }
        let checked = Checked::new(&proposal, Some(pending.loopback));
        Ok((proposal, Plan::default(), checked))
    }

    /// The finish of the request of `code` by its agent, which proves itself with its device code `device`, and for a
    /// loopback request also with the redirect code `redirect` that the browser brought to its loopback address. Until
    /// an account approves the request, the finish gives [`Status::Waiting`] and writes nothing. Then it proposes the
    /// commit that consumes the request and writes the agent identity of [`Started::agent`], with the account of the
    /// approval as its owner and the key of the request. The proposal reads the account revision of the approval, so a
    /// recovery of the account between the approval and the finish stops it. The identity binds the anchor record of
    /// the agents of the owner ([`Self::anchor`]): the proposal reads it, or writes a new one at a version from
    /// `driver`, so a stop of the owner before the commit makes it conflict. Its deadline is the end of the request.
    /// Choose `operation`, and keep it for a lookup: after a lost response, read the identity
    /// ([`Self::identity`]).
    ///
    /// The request pays for no anchor: the consumption writes no journal entry, and a restore ends each pending
    /// request.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One request lookup, and for an approved request one
    /// account revision lookup and one anchor lookup.
    ///
    /// # Errors
    ///
    /// [`Error::Request`] if no open request has `code` and `device`, or a recovery of the account of the approval ended
    /// the approval. [`Error::Redirect`] if a loopback request has no redirect code or another one, or a request of no
    /// loopback address has one. [`Error::Locked`], [`Error::Expired`], [`Error::Time`], [`Error::Record`], and
    /// [`Failure::Store`] as for [`Self::request`]. [`Error::Driver`] if the driver allocates no anchor version, and
    /// [`Error::Transition`] for the proposal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the two codes, the redirect, the time, the operation, and the driver of the anchor are each one input of one finish"
    )]
    pub async fn finish<S: Store>(
        &self,
        store: &mut S,
        code: &UserCode,
        device: &DeviceCode,
        redirect: Option<&RedirectCode>,
        now: Reading,
        operation: OperationId,
        driver: &mut Driver,
    ) -> Result<Status, Failure<S::Error>> {
        let (key, record, pending) = self.open(store, code, now).await?;
        (pending.check == *code.check() && pending.device == device.digest()).ok_or(Error::Request)?;
        (pending.loopback.is_some() == redirect.is_some()).ok_or(Error::Redirect)?;
        let Some((owner, epoch, expected, grant)) = &pending.approved else {
            return Ok(Status::Waiting);
        };
        (expected.as_ref() == redirect.map(RedirectCode::digest).as_ref()).ok_or(Error::Redirect)?;
        epoch
            .holds(read(store, &epoch.key()).await?.as_ref())
            .ok_or(Error::Request)?;
        let route = Route::of(pending.loopback.is_some(), pending.workload.is_some());
        let request = Value::Array(vec![Value::Bytes(key.as_bytes()), pending.agent.to_cbor()]);
        let mut proposal = self.proposal(operation, Principal::Human(owner.clone()), ENROLL, request, now)?;
        proposal.read(epoch.dependency())?;
        proposal.end(key, record.version)?;
        proposal.until(record.end.ok_or(Error::Record)?);
        let anchor = self.anchor(store, owner, driver).await?;
        let enrolled = Identity {
            agent: pending.agent.clone(),
            owner: owner.clone(),
            holder: Holder::Key(pending.key),
            name: pending.name.clone(),
            workload: pending.workload.clone(),
            created: Duration::from_secs(now.estimate().as_secs()),
            generation: 1,
            version: self.version(1, &pending.key),
            anchor: anchor.version().clone(),
            end: None,
            web: None,
        };
        self.bind(&mut proposal, &enrolled, route, &anchor)?;
        if let Some(grant) = grant {
            self.first(store, owner, &enrolled.agent, grant, now, driver, &mut proposal)
                .await?;
        }
        Ok(Status::Approved(proposal, Plan::default()))
    }

    /// Proposes the end of the request of `code` by the signed-in human of `access`, who declines it, also after an
    /// approval. Then each check and each finish of the request refuses with [`Error::Request`], so nobody can approve
    /// it later by mistake. A decline needs no fresh user verification, so it has the same weight as an approval.
    ///
    /// The decline is also a check of `code`: for a wrong code, the proposal counts the wrong check and ends nothing.
    /// [`Checked::release`] of the accepted commit gives `Some(())` for a right code.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One request lookup, and its commit.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::request`].
    pub async fn decline<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        code: &UserCode,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Checked<()>), Failure<S::Error>> {
        let actor = access.session().account();
        let (key, record, pending) = self.open(store, code, now).await?;
        if pending.check != *code.check() {
            let proposal = self.check(key, &record, pending, actor, false, now, random)?;
            let checked = Checked::new(&proposal, None);
            return Ok((proposal, Plan::default(), checked));
        }
        let request = Value::Bytes(key.as_bytes());
        let actor = Principal::Human(actor.clone());
        let mut proposal = self.proposal(OperationId::random(random), actor, DECLINE, request, now)?;
        access.gate(&mut proposal)?;
        proposal.end(key, record.version)?;
        let checked = Checked::new(&proposal, Some(()));
        Ok((proposal, Plan::default(), checked))
    }

    /// Proposes the rotation of the key of the agent of `rotation` to its new key. The current key and the new key
    /// each sign the statement of the current generation ([`Rotation::statement`]), so a rotation needs both keys, and
    /// a statement of an earlier generation never matches again. The commit writes the identity of the new key at
    /// the next generation, and keeps its owner, its name, its workload, and its time of creation. The plan names the
    /// identity as replaced, so the restore journal ends the earlier version: no restore gives the earlier key again.
    /// The audit names the agent and, as a separate field, its owner. Choose `operation`, and keep it for a lookup.
    /// Then answer with the [`Identity::json`] of [`Self::identity`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One identity lookup, and the signature checks of the two
    /// composite signatures, each within the limits.
    ///
    /// # Errors
    ///
    /// [`Error::NotEnrolled`] if the store holds no identity of the agent, or its owner stopped its agents
    /// ([`Self::stop`]). [`Error::Record`] if its record has no valid form. [`Error::Rotated`] if the new key is the
    /// current key: a rotation to it committed, for example before a lost response. [`Error::Signature`] if the old key
    /// is not the current key, if a signature does not verify with its key over the statement, also for a statement of
    /// another generation, or if the checks pass the limits. [`Error::Transition`] for the proposal, and
    /// [`Failure::Store`] if the read fails.
    pub async fn rotate<S: Store>(
        &self,
        store: &mut S,
        rotation: &Rotation,
        now: Reading,
        operation: OperationId,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let mut identity = self.identity(store, &rotation.agent).await?;
        let current = identity.fingerprint().ok_or(Error::Keyless)?;
        let new = cose::fingerprint(&rotation.new_key);
        (current != new).ok_or(Error::Rotated)?;
        (current == cose::fingerprint(&rotation.old_key)).ok_or(Error::Signature)?;
        let statement = Rotation::statement(
            &rotation.agent,
            &rotation.old_key,
            &rotation.new_key,
            identity.generation,
        );
        for (public, signature) in [
            (&rotation.old_key, &rotation.old_signature),
            (&rotation.new_key, &rotation.new_signature),
        ] {
            let verifier = crypto::Verifier::ml_dsa_65_ecdsa_p256(public).ok_or(Error::Signature)?;
            let verified = verifier.verify(&statement, signature, &mut SignatureBudget::new(&self.limits));
            verified.is_ok_and(|verified| verified).ok_or(Error::Signature)?;
        }
        identity.holder = Holder::Key(new);
        let change = (ROTATE, "agent-key", crypto::sha256(&statement));
        Ok(self.replace(identity, change, now, operation)?)
    }

    /// Proposes `key` as the Ed25519 key that signs the requests of an agent for other sites (Web Bot Auth), in place of
    /// an earlier one. `evidence` is of a request that the agent signed with its identity key. The site serves the key
    /// ([`Self::web_keys`]) until the identity ends, and no check of this library takes it. The commit has the
    /// effects of [`Self::rotate`], and it keeps the identity key.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The lookups of [`Self::identity`].
    ///
    /// # Errors
    ///
    /// [`Error::Keyless`] if `evidence` is not of an agent with a key, and [`Error::Signature`] if a rotation replaced
    /// the key that signed, if a short secret authenticated the request, or at or after the end of `evidence`.
    /// [`Error::Rotated`] if `key` is the current key, for example after a lost response. The other errors of
    /// [`Self::rotate`].
    pub async fn web_key<S: Store>(
        &self,
        store: &mut S,
        evidence: &Evidence,
        key: [u8; 32],
        now: Reading,
        operation: OperationId,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let latest = now.latest()?;
        let artifact = evidence.artifact().ok_or(Error::Keyless)?;
        let Subject::Agent { agent, .. } = &artifact.claims().subject else {
            return Err(Error::Keyless.into());
        };
        let mut identity = self.identity(store, agent).await?;
        let holder = identity.fingerprint().ok_or(Error::Keyless)?;
        let signed = evidence.method() == Method::KeyPossession && artifact.confirmation == Some(holder);
        (signed && latest < artifact.end()).ok_or(Error::Signature)?;
        (identity.web.replace(key) != Some(key)).ok_or(Error::Rotated)?;
        Ok(self.replace(
            identity,
            (WEB_KEY, "agent-web-key", crypto::sha256(&key)),
            now,
            operation,
        )?)
    }

    /// The JWK set that the site serves at the address of `agent` for Web Bot Auth: its key of [`Self::web_key`], or no
    /// key for an agent that ended at `now` or has none.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The lookups of [`Self::identity`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::identity`], other than [`Error::NotEnrolled`].
    pub async fn web_keys<S: Store>(
        &self,
        store: &mut S,
        agent: &Id<Agent>,
        now: Reading,
    ) -> Result<String, Failure<S::Error>> {
        let latest = now.latest()?;
        let web = match self.identity(store, agent).await {
            Ok(identity) => identity.web.filter(|_| identity.end.is_none_or(|end| latest < end)),
            Err(Failure::Refused(Error::NotEnrolled)) => None,
            Err(error) => return Err(error),
        };
        let key = web.and_then(|web| jose::listed(Algorithm::Ed25519, &web));
        Ok(format!(r#"{{"keys":[{}]}}"#, key.unwrap_or_default()))
    }

    /// Proposes the next version of the current identity record with the content of `identity`, for the change
    /// `(action, credential, digest)`.
    fn replace(
        &self,
        mut identity: Identity,
        (action, credential, digest): (&str, &str, [u8; 32]),
        now: Reading,
        operation: OperationId,
    ) -> Result<(Proposal, Plan), Error> {
        let key = self.agent_key(&identity.agent);
        let request = Value::Array(vec![Value::Bytes(key.as_bytes()), Value::Bytes(&digest)]);
        let mut proposal = self.proposal(
            operation,
            Principal::Agent(identity.agent.clone()),
            action,
            request,
            now,
        )?;
        proposal.attribute(identity.owner.clone());
        proposal.read(Dependency::Version(
            self.anchor_key(&identity.owner),
            identity.anchor.clone(),
        ))?;
        let next = self.next(&identity.version, &digest)?;
        let read = mem::replace(&mut identity.version, next.clone());
        proposal.write(key.clone(), Some(&read), next, identity.end, identity.form())?;
        proposal.event(
            Type::CredentialChange,
            &[
                ("user", &identity.owner),
                ("application", &identity.agent),
                ("credential_type", &credential),
                ("change_type", &"update"),
            ],
        );
        proposal.agent = Some(identity.name.into());
        let plan = Plan {
            replaced: vec![key],
            ..Plan::default()
        };
        Ok((proposal, plan))
    }

    /// Proposes the revocation of `agent` by the signed-in human of `access`, who must be its owner. The commit ends
    /// the identity, its grant ([`crate::grant`]), and its entry under the owner at the versions that the proposal
    /// read, so the restore journal keeps each end, and each later check of the agent refuses with
    /// [`Error::NotEnrolled`]. After it, [`Approvals::prune`](crate::approval::Approvals::prune) ends the requests of the
    /// agent. The proposal reads the session, so a revocation from a session that ended refuses. To change the owner,
    /// revoke the agent, and enroll it again: the new enrollment gives a new agent identifier.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Three keyed lookups, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::NotEnrolled`] if the store holds no identity of `agent`, also for an agent of another owner, so the
    /// answer tells no other human that the agent exists. [`Error::Record`] if its record has no valid form.
    /// [`Error::Transition`] for the proposal, and [`Failure::Store`] if the read fails.
    pub async fn revoke<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        agent: &Id<Agent>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let key = self.agent_key(agent);
        let record = read(store, &key).await?.ok_or(Error::NotEnrolled)?;
        let identity = Identity::parse(agent, &record, self.limits).ok_or(Error::Record)?;
        let owner = access.session().account();
        (identity.owner == *owner).ok_or(Error::NotEnrolled)?;
        let actor = Principal::Human(owner.clone());
        let request = Value::Bytes(key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), actor, REVOKE, request, now)?;
        access.gate(&mut proposal)?;
        self.end(store, &identity, record, &mut proposal).await?;
        Ok((proposal, Plan::default()))
    }

    /// Adds to `proposal` the end of the agent `identity` at the version of its identity record `record`, of its grant
    /// and the slot of the grant of a child, and of its entry under its owner, each at the version that it reads.
    async fn end<S: Store>(
        &self,
        store: &mut S,
        identity: &Identity,
        record: Record,
        proposal: &mut Proposal,
    ) -> Result<(), Failure<S::Error>> {
        let (owner, agent) = (&identity.owner, &identity.agent);
        let key = self.agent_key(agent);
        proposal.end(key, record.version)?;
        let grant = grant::key(&self.authority, owner, agent);
        let entry = grant::entry_key(&self.authority, owner, agent);
        let records = store.read_keys([&grant, &entry]).await.map_err(Failure::Store)?;
        if let Some(record) = &records[0] {
            let parsed = Grant::parse(record, self.limits).ok_or(Error::Record)?;
            self.grants().free(store, &parsed, proposal).await?;
        }
        for (key, record) in [grant, entry].into_iter().zip(records) {
            if let Some(record) = record {
                proposal.end(key, record.version)?;
            }
        }
        proposal.event(Type::AgentRevoked, &[("user", owner), ("application", agent)]);
        proposal.agent = Some(identity.name.as_str().into());
        Ok(())
    }

    /// The grants of the agents of this authority.
    fn grants(&self) -> Grants {
        Grants::new(self.authority.clone(), self.limits)
    }

    /// Adds the first grant `grant` of `agent` from `owner` to `proposal`, the commit that writes its identity
    /// ([`Grants::decide`]).
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the owner, the agent, the grant, the time, the driver, and the proposal are each one input of one grant"
    )]
    async fn first<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        agent: &Id<Agent>,
        grant: &Decided,
        now: Reading,
        driver: &mut Driver,
        proposal: &mut Proposal,
    ) -> Result<Grant, Failure<S::Error>> {
        Ok(self
            .grants()
            .first(store, owner, agent, grant, now, driver, proposal)
            .await?)
    }

    /// The client agent of the OAuth client `client` for `owner`. Its identifier derives from the authority, the owner,
    /// and the client, so each owner has one client agent for each client, and a token request finds it with one
    /// keyed read.
    pub(crate) fn client_agent(&self, owner: &Id<Human>, client: &str) -> Id<Agent> {
        let form = cbor::form([
            Value::Text(CLIENT_AGENT_FORM),
            self.authority.to_cbor(),
            owner.to_cbor(),
            Value::Text(client),
        ]);
        let digest = crypto::sha256(&form);
        let bytes = digest.first_chunk().expect("a digest has 32 bytes");
        self.agent_id(bytes)
    }

    /// The identity of the client agent of the bearer bridge for the OAuth client `client` with the name `name`, owned
    /// by `owner` under `anchor` ([`Self::client_agent`]). Its version holds the stamp `stamp` from the driver, so an
    /// identity after a revocation or a stop is above each earlier version of its key. The caller writes the record
    /// with [`Self::bind`] or [`Self::bind_over`].
    pub(crate) fn client(
        &self,
        owner: &Id<Human>,
        client: &str,
        name: &str,
        anchor: &Anchor,
        now: Reading,
        stamp: Stamp,
    ) -> Identity {
        let coordinate = [stamp.to_bytes().as_slice(), &crypto::sha256(client.as_bytes())].concat();
        Identity {
            agent: self.client_agent(owner, client),
            owner: owner.clone(),
            holder: Holder::Client(client.into()),
            name: name.into(),
            workload: None,
            created: Duration::from_secs(now.estimate().as_secs()),
            generation: 1,
            version: AuthorityVersion::new(self.authority.clone(), &coordinate)
                .expect("a coordinate of 48 bytes is valid"),
            anchor: anchor.version().clone(),
            end: None,
            web: None,
        }
    }

    /// The current identity of `agent`: its owner, its key, and the generation of its key. Each check of a request of
    /// the agent reads it, so a key that no enrollment bound, that a rotation replaced, or that a revocation or a
    /// restore ended refuses.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed lookups: the identity, and the anchor record of
    /// the agents of its owner.
    ///
    /// # Errors
    ///
    /// [`Error::NotEnrolled`] if the store holds no identity of `agent`, or its owner stopped its agents since its
    /// enrollment ([`Self::stop`]). [`Error::Record`] if its record has no valid form, and [`Failure::Store`] if a read
    /// fails.
    pub async fn identity<S: Store>(&self, store: &mut S, agent: &Id<Agent>) -> Result<Identity, Failure<S::Error>> {
        let record = read(store, &self.agent_key(agent)).await?.ok_or(Error::NotEnrolled)?;
        let identity = Identity::parse(agent, &record, self.limits).ok_or(Error::Record)?;
        let anchor = read(store, &self.anchor_key(&identity.owner)).await?;
        identity.anchored(anchor.as_ref()).ok_or(Error::NotEnrolled)?;
        Ok(identity)
    }

    /// The key, the record, and the request of `code`, while it is open at `now` and not locked. Only the first 4
    /// letters of `code` find it: the caller checks the rest.
    async fn open<S: Store>(
        &self,
        store: &mut S,
        code: &UserCode,
        now: Reading,
    ) -> Result<(Key, Record, Pending), Failure<S::Error>> {
        let latest = now.latest()?;
        let key = self.request_key(code);
        let record = read(store, &key).await?.ok_or(Error::Request)?;
        (latest < record.end.ok_or(Error::Record)?).ok_or(Error::Expired)?;
        let pending = Pending::parse(&record, self.limits).ok_or(Error::Record)?;
        (pending.attempts < ATTEMPTS_MAX).ok_or(Error::Locked)?;
        Ok((key, record, pending))
    }

    /// The proposal of a check of the user code of the open request `pending` at `key` by the human `actor`, with one
    /// more wrong check if the code is not `right`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the request, its record, its state, the actor, the result, the time, and the random source are each one input of one check"
    )]
    fn check(
        &self,
        key: Key,
        record: &Record,
        mut pending: Pending,
        actor: &Id<Human>,
        right: bool,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Proposal, Error> {
        if !right {
            pending.attempts = pending.attempts.checked_add(1).ok_or(Error::Record)?;
        }
        let actor = Principal::Human(actor.clone());
        let request = Value::Bytes(key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), actor, CHECK, request, now)?;
        self.rewrite(&mut proposal, key, record, &pending, record.end)?;
        Ok(proposal)
    }

    /// Adds to `proposal` the read of the request `key` at the version of `record`, and the write of `pending` at the
    /// next version, which ends at `end`. The identity of the version is the digest of the form. Thus of two proposals
    /// that read one version, one commits and the other conflicts.
    fn rewrite(
        &self,
        proposal: &mut Proposal,
        key: Key,
        record: &Record,
        pending: &Pending,
        end: Option<Duration>,
    ) -> Result<AuthorityVersion, Error> {
        let data = pending.form();
        let version = self.next(&record.version, &crypto::sha256(&data))?;
        proposal.write(key, Some(&record.version), version.clone(), end, data)?;
        Ok(version)
    }

    /// The key of the request of `code`: [`Kind::AgentEnrollment`] with the SHA-256 digest of the canonical CBOR form
    /// `[REQUEST_FORM, authority, locator]`, where `locator` is the first 4 letters of the code.
    fn request_key(&self, code: &UserCode) -> Key {
        Kind::AgentEnrollment.form_key([
            Value::Text(REQUEST_FORM),
            self.authority.to_cbor(),
            Value::Bytes(code.locator()),
        ])
    }

    /// A new agent identifier of the authority from 16 random bytes of `random`.
    fn new_agent(&self, random: &mut ChaCha20Rng) -> Id<Agent> {
        self.agent_id(&draw(random))
    }

    /// The agent identifier of the authority with the base64url text of `bytes`.
    fn agent_id(&self, bytes: &[u8; 16]) -> Id<Agent> {
        let mut value = [0; 22];
        let value = Url
            .encode(bytes, &mut value)
            .expect("16 bytes have 22 base64url characters");
        let value = core::str::from_utf8(value).expect("base64url is ASCII");
        Id::new(self.authority.namespace(), value).expect("base64url text is a valid value")
    }

    /// Adds to `proposal` the new identity `identity`, which enrolled on `route` under the anchor `anchor` of the agents
    /// of its owner, and its entry under its owner, each read as absent. The proposal reads the anchor record at its
    /// version, or writes a new one after reading its absence, so a stop of the owner before the commit makes it
    /// conflict.
    pub(crate) fn bind(
        &self,
        proposal: &mut Proposal,
        identity: &Identity,
        route: Route,
        anchor: &Anchor,
    ) -> Result<(), transition::Error> {
        self.bind_over(proposal, identity, route, anchor, None)
    }

    /// Adds to `proposal` the new identity `identity` as [`Self::bind`] does. With `previous`, the versions of the
    /// identity record and the entry record of the agent that a stop of the owner left, the proposal reads each record
    /// at its version in place of its absence, and replaces it.
    pub(crate) fn bind_over(
        &self,
        proposal: &mut Proposal,
        identity: &Identity,
        route: Route,
        anchor: &Anchor,
        previous: Option<[&AuthorityVersion; 2]>,
    ) -> Result<(), transition::Error> {
        let anchor_key = self.anchor_key(&identity.owner);
        match anchor {
            Anchor::Current(version) => proposal.read(Dependency::Version(anchor_key, version.clone()))?,
            Anchor::New(version) => {
                let data = cbor::form([Value::Text(ANCHOR_FORM), identity.owner.to_cbor()]);
                proposal.write(anchor_key, None, version.clone(), None, data)?;
            }
        }
        proposal.write(
            self.agent_key(&identity.agent),
            previous.map(|[version, _]| version),
            identity.version.clone(),
            identity.end,
            identity.form(),
        )?;
        // The end or a change of the grant of a parent ends its children, so a receiver of events must know the parent.
        let parent = match &proposal.audit().actor {
            Principal::Agent(parent) if route == Route::Child => parent.to_string(),
            _ => String::new(),
        };
        proposal.event(
            Type::AgentEnrolled,
            &[
                ("user", &identity.owner),
                ("application", &identity.agent),
                ("parent", &parent),
            ],
        );
        proposal.agent = Some(identity.name.as_str().into());
        grant::enter(
            proposal,
            &self.authority,
            identity,
            route,
            previous.map(|[_, entry]| entry),
        )
    }

    /// The key of the anchor record of the agents of `owner` ([`anchor_key`]).
    pub(crate) fn anchor_key(&self, owner: &Id<Human>) -> Key {
        anchor_key(&self.authority, owner)
    }

    /// The anchor record of the agents of `owner` for a new identity: its current version, or a new version from
    /// `driver` when no record exists. The driver allocates above each dead version, so an anchor after a stop never
    /// takes the version of the one that the stop ended.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Driver`] if the driver allocates no version, and [`Failure::Store`] if the read fails.
    pub async fn anchor<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        driver: &mut Driver,
    ) -> Result<Anchor, Failure<S::Error>> {
        let key = self.anchor_key(owner);
        let [held, dead] = store
            .read_keys([&key, &crate::store::ended_key(&key)])
            .await
            .map_err(Failure::Store)?;
        Ok(match held {
            Some(record) => Anchor::Current(record.version),
            None => {
                // The anchor after a one stop is above the dead version of the stopped one.
                if let Some(dead) = &dead {
                    driver.observe(&dead.version);
                }
                let stamp = driver.allocate()?;
                let owner = crypto::sha256(&cbor::form([Value::Text(ANCHOR_FORM), owner.to_cbor()]));
                let coordinate = [stamp.to_bytes().as_slice(), owner.as_slice()].concat();
                Anchor::New(
                    AuthorityVersion::new(self.authority.clone(), &coordinate)
                        .expect("a coordinate of 48 bytes is valid"),
                )
            }
        })
    }

    /// Proposes the one stop of the signed-in human of `access`: the end of the anchor record of its agents. From the
    /// commit on, each identity of an agent of the owner refuses with [`Error::NotEnrolled`] at its next check, each
    /// grant of those agents serves nothing, and each pending approval of them refuses, until
    /// [`Approvals::prune`](crate::approval::Approvals::prune) ends it. The commit ends one record for any number of
    /// agents, and the restore journal keeps the end, as it keeps each revocation. The owner enrolls and grants again
    /// after it: the next enrollment writes a new anchor record. Its audit names the owner as the actor and the action
    /// `rsauthnz:agent.stop`.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One keyed read and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NotEnrolled`] if the owner has no agent to stop. [`Error::Transition`] for the proposal, and
    /// [`Failure::Store`] if the read fails.
    pub async fn stop<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let owner = access.session().account();
        let key = self.anchor_key(owner);
        let record = read(store, &key).await?.ok_or(Error::NotEnrolled)?;
        let actor = Principal::Human(owner.clone());
        let request = Value::Bytes(key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), actor, STOP, request, now)?;
        access.gate(&mut proposal)?;
        proposal.end(key, record.version)?;
        proposal.event(Type::AgentsStopped, &[("user", owner)]);
        Ok((proposal, Plan::default()))
    }

    /// The key of the identity record of `agent`: [`Kind::Agent`] with the SHA-256 digest of the canonical CBOR form
    /// `["rsauthnz.agent.7", authority, agent]`.
    pub(crate) fn agent_key(&self, agent: &Id<Agent>) -> Key {
        Kind::Agent.form_key([Value::Text(AGENT_FORM), self.authority.to_cbor(), agent.to_cbor()])
    }

    /// The version `count` of a record of the authority, with the identity `identity` of the new state.
    fn version(&self, count: u64, identity: &[u8; 32]) -> AuthorityVersion {
        AuthorityVersion::counted(self.authority.clone(), count, identity)
    }

    /// The version after `read`, with the identity `identity`.
    fn next(&self, read: &AuthorityVersion, identity: &[u8; 32]) -> Result<AuthorityVersion, Error> {
        let count = read.count().and_then(|count| count.checked_add(1));
        Ok(self.version(count.ok_or(Error::Record)?, identity))
    }

    /// A proposal of `actor` for `action` on `request`. Its request is `[authority, request]`, so one operation identity
    /// under two authorities of one store binds two requests.
    fn proposal(
        &self,
        operation: OperationId,
        actor: Principal,
        action: &str,
        request: Value<'_>,
        now: Reading,
    ) -> Result<Proposal, Error> {
        let audit = Audit::of(actor, action, now);
        let request = Value::Array(vec![self.authority.to_cbor(), request]);
        Proposal::start(operation, audit, &request, self.limits).map_err(Error::Transition)
    }
}

/// Checks the new name `name` of an agent: its length, and the [text check](crate::text::check). A stored name reads with
/// no check.
fn name_valid(name: &str) -> Result<(), Error> {
    let valid = (1..=NAME_BYTES_MAX).contains(&name.len()) && text::check(name).is_ok();
    valid.ok_or(Error::Name)
}

/// `N` random bytes from `random`.
fn draw<const N: usize>(random: &mut ChaCha20Rng) -> [u8; N] {
    let mut bytes = [0; N];
    random.fill_bytes(&mut bytes);
    bytes
}

/// The keyed read of `key`.
async fn read<S: Store>(store: &mut S, key: &Key) -> Result<Option<Record>, Failure<S::Error>> {
    store.read(key).await.map_err(Failure::Store)
}

/// The cause of a refused operation of agent enrollment. No error holds a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A JSON body of an agent is not of its form, or is longer than [`BODY_BYTES_MAX`].
    Malformed,
    /// The name of an agent is empty, longer than [`NAME_BYTES_MAX`], or fails the [text check](crate::text::check).
    Name,
    /// The text is not a loopback address ([`Loopback`]).
    Loopback,
    /// No open enrollment request has the user code and the device code: the request ended, a finish consumed it, a
    /// human declined it, or a recovery of the account of the approval ended the approval. The agent makes a new
    /// request.
    Request,
    /// The end of the enrollment request or of the pairing offer passed. The agent makes a new request, or the owner a
    /// new offer.
    Expired,
    /// The application did not turn on the agent-shown user code ([`Remote::ShownCode`]). The agent pairs with a code of
    /// its owner ([`Agents::offer`]), or, on the computer of its owner, gives a loopback address.
    ShownCode,
    /// No open pairing offer has the code: the code is wrong, an agent used it, or a recovery of the account of the
    /// owner ended the offer. The owner makes a new offer.
    Offer,
    /// The enrollment has no pairing key ([`Agents::with_pairing`]).
    PairingKey,
    /// This build on this CPU cannot encode or decode a pairing code with data-independent timing.
    Dit,
    /// The request had [`ATTEMPTS_MAX`] wrong checks of its user code. The agent makes a new request.
    Locked,
    /// An account approved the enrollment request already.
    Approved,
    /// A loopback request has no redirect code or another one, or a request of no loopback address has one.
    Redirect,
    /// The store holds no identity of the agent: no enrollment bound it, its owner revoked it, or a restore lost it.
    /// The agent enrolls again.
    NotEnrolled,
    /// The new key of a rotation or for the web is the current key of the agent: its commit exists.
    Rotated,
    /// The old key of a rotation is not the current key of the agent, or a signature of the rotation does not verify
    /// with its key over the statement of the current generation. Or a new key for the web comes with a signature of an
    /// earlier key, with evidence that ended, or with no signature.
    Signature,
    /// The agent is of an approved workload, or a client agent of the bearer bridge. It holds no key, so it has no
    /// rotation and no child, and its grant has no allowance.
    Keyless,
    /// A record has no valid form. Restore the store from a snapshot.
    Record,
    /// The reading of the time has no bound, or a time overflows. Use a reading with a bound.
    Time(TimeError),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
    /// The commit driver allocates no version of a new anchor record. The error gives the recovery.
    Driver(driver::Error),
    /// The key set of the platform is missing or stale, or the reading refuses. Refresh the key set.
    Trust(trust::Error),
    /// The workload identity token refuses. The agent gets a new token.
    Token(jose::Error),
    /// The workload credential or its proof refuses, or the key or the proof of a parent agent.
    Credential(credential::Error),
    /// The trust snapshot does not admit the workload credential: it has no registration of the workload, or a
    /// rotation, a recovery, or a revocation ended the credential. The workload gets a new credential.
    Admission,
    /// A text of the workload is empty, longer than [`WORKLOAD_BYTES_MAX`], or fails the [text
    /// check](crate::text::check). Or a standing approval has a `*` that [`Standing`] does not permit, or more than
    /// [`CLAIMS_MAX`] claims, or the token of a run is of a platform whose tokens name no key ([`Binding::Bearer`]).
    Workload,
    /// The reason of the first grant of an enrollment request is empty, longer than
    /// [`TEXT_BYTES_MAX`](crate::approval::TEXT_BYTES_MAX), or fails the [text check](crate::text::check).
    Reason,
    /// The first grant of an approval names an audience or a permission that the request does not name, or a later
    /// deadline. Or the grant of a child names more than the grant of its parent or its allowance permits, or the parent
    /// has no allowance.
    Wider,
    /// The parent holds the most live children of its allowance. A child frees its place at its end, at the end of its
    /// grant, or when its parent ends it. Then the parent enrolls again.
    Children,
    /// The first grant refuses. The error gives the cause.
    Grant(grant::Error),
}

crate::store::converts! {
    Error:
        Time(TimeError),
        Transition(transition::Error),
        Driver(driver::Error),
        Trust(trust::Error),
        Token(jose::Error),
        Credential(credential::Error),
        Grant(grant::Error),
}

impl Recover for Error {
    /// Make a new request, or read the current state again, when the enrollment request changes. Wait for the key set of
    /// a platform.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Request | Self::Expired | Self::Locked | Self::Approved | Self::Offer => Recovery::Restart,
            Self::Transition(error) => error.recovery(),
            Self::Driver(error) => error.recovery(),
            Self::Grant(error) => error.recovery(),
            Self::Malformed
            | Self::Name
            | Self::ShownCode
            | Self::PairingKey
            | Self::Dit
            | Self::Loopback
            | Self::Redirect
            | Self::NotEnrolled
            | Self::Rotated
            | Self::Signature
            | Self::Keyless
            | Self::Record
            | Self::Time(_)
            | Self::Token(_)
            | Self::Credential(_)
            | Self::Admission
            | Self::Workload
            | Self::Reason
            | Self::Wider => Recovery::Refuse,
            Self::Children => Recovery::Restart,
            Self::Trust(_) => Recovery::Wait,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("the body is not of its form"),
            Self::Name => f.write_str("the name of the agent is not valid"),
            Self::Loopback => f.write_str("the text is not a loopback address"),
            Self::Request => f.write_str("no open enrollment request has the codes"),
            Self::Expired => f.write_str("the enrollment request or the pairing offer expired"),
            Self::ShownCode => f.write_str("the application did not turn on the agent-shown user code"),
            Self::Offer => f.write_str("no open pairing offer has the code"),
            Self::PairingKey => f.write_str("the enrollment has no pairing key"),
            Self::Dit => f.write_str("this CPU cannot encode the pairing code with data-independent timing"),
            Self::Locked => f.write_str("the enrollment request had too many wrong checks of its user code"),
            Self::Approved => f.write_str("an account approved the enrollment request already"),
            Self::Redirect => f.write_str("the redirect code is missing, wrong, or not expected"),
            Self::NotEnrolled => f.write_str("the store holds no identity of the agent"),
            Self::Rotated => f.write_str("the new key is the current key of the agent"),
            Self::Signature => f.write_str("a signature of the rotation does not verify"),
            Self::Keyless => f.write_str("the agent holds no key of its own"),
            Self::Record => f.write_str("a record of agent enrollment has no valid form"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
            Self::Driver(error) => write!(f, "the commit driver refused: {error}"),
            Self::Trust(error) => write!(f, "the key set of the platform refused: {error}"),
            Self::Token(error) => write!(f, "the workload identity token refused: {error}"),
            Self::Credential(error) => write!(f, "the credential or the proof refused: {error}"),
            Self::Admission => f.write_str("the trust snapshot does not admit the workload credential"),
            Self::Workload => f.write_str("a text or the platform of the workload is not valid"),
            Self::Reason => f.write_str("the reason is empty, too long, or fails the text check"),
            Self::Wider => f.write_str("the grant names more than the request or the grant of the parent"),
            Self::Children => f.write_str("the parent holds the most live children of its allowance"),
            Self::Grant(error) => write!(f, "the first grant refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

/// The key of the anchor record of the agents of `owner` under `authority`: [`Kind::Agent`] with the SHA-256 digest of
/// the canonical CBOR form `["rsauthnz.agent.anchor.1", authority, owner]`. A one stop of the owner writes it.
pub(crate) fn anchor_key(authority: &Id<Authority>, owner: &Id<Human>) -> Key {
    Kind::Agent.form_key([Value::Text(ANCHOR_FORM), authority.to_cbor(), owner.to_cbor()])
}
