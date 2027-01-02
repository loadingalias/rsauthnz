//! A complete site of rsauthnz from one file. [`Site::read`] reads the site file. A [`Site`] then gives the builder of its
//! [`Auth`], its rules, its pages, and its background work.
//!
//! The program `rsauthnz-site` serves one site. A host of many sites uses this library for each one, so a site moves
//! between the two with its export and the same file. The guide "Run a site" gives each field of the file.

mod config;
mod draft;
pub mod files;
pub mod host;
mod json;
pub mod mcp;
mod moves;
mod pages;
pub mod proof;
mod store;

use core::fmt;
use core::time::Duration;

use http::Response;
use rsauthnz::agent::{Binding, Platform};
use rsauthnz::approval::{self, FieldKind, Type, WAIT_DEFAULT};
use rsauthnz::auth::{self, Auth, Builder, SignUp};
use rsauthnz::authz::Requirements;
use rsauthnz::bridge::{self, CONFIGURED_MAX, Client, Format, Scope};
use rsauthnz::crypto::Algorithm;
use rsauthnz::event::Receiver;
use rsauthnz::id::{Action, Id, Principal, Resource, Unit, Workload};
use rsauthnz::jose;
use rsauthnz::limits::Limits;
use rsauthnz::session;
use rsauthnz::store::{Journal, Store};
use rsauthnz::text;
use rsauthnz::trust::{Freshness, KeySet};
use rsauthnz_policy::{By, Change, Relation, Rule, Rules, Stored, change};
use rsauthnz_rsnetwork::fetch::Fetch;
use rscodec::base64::Profile::Url;
use rsnetwork_tokio::client::Dialer;

pub use config::Error;
use config::{Field, ID, Object};
use mcp::Tool;
use pages::Pages;

/// The time in which a replaced session identifier still serves the other tabs of its browser.
const GRACE: Duration = Duration::from_secs(30);

/// A key that a platform removed serves for one hour at most.
const PLATFORM: Freshness = Freshness::within(Duration::from_secs(60 * 60), Duration::from_secs(5));

/// A site as its file describes it.
#[derive(Debug)]
pub struct Site {
    origin: String,
    name: String,
    domain: String,
    sign_up: SignUp,
    session: session::Policy,
    rules: Rules,
    operations: Vec<Type>,
    backends: Vec<Backend>,
    receivers: Vec<Receiver>,
    receipts: Option<(Duration, Vec<[u8; 32]>)>,
    enforcement: Vec<[u8; 32]>,
    platforms: Vec<Trusted>,
    clients: Vec<Client>,
    /// The name and the address of each MCP server.
    servers: Vec<(String, String)>,
    tools: Vec<Tool>,
    pages: Pages,
}

/// A program of the application that calls `POST /backend`.
#[derive(Debug)]
struct Backend {
    name: Id<Workload>,
    fingerprint: String,
    relations: Vec<Id<Action>>,
}

/// A platform of hosted agents, and the address of its key set.
#[derive(Debug)]
struct Trusted {
    issuer: String,
    audience: String,
    algorithm: Algorithm,
    kind: jose::Kind,
    binding: Binding,
    keys: String,
}

impl Trusted {
    fn platform(&self) -> Option<Platform> {
        let limits = Limits::default();
        let profile = jose::Profile::new(self.algorithm, self.kind, &self.issuer, &self.audience, limits);
        Some(Platform {
            keys: KeySet::new(profile.ok()?, PLATFORM).ok()?,
            binding: self.binding,
        })
    }
}

/// The access that a person can give to an agent.
#[derive(Debug)]
struct Offer {
    resource: Id<Resource>,
    action: Id<Action>,
    /// Whether each rule of the action needs an approval of each operation.
    approval: bool,
    budget: Option<Budget>,
}

#[derive(Debug)]
struct Budget {
    unit: Id<Unit>,
    limit: u64,
    period: Option<Duration>,
    threshold: Option<u64>,
}

impl Site {
    /// The site of the site file `text`, which is JSON with comments and a last comma.
    ///
    /// # Errors
    ///
    /// The first field that is wrong, missing, or unknown.
    pub fn read(text: &str) -> Result<Self, Error> {
        Self::from_file(Object::file(text)?)
    }

    /// The site of the site file `text` on the computer of its developer, at `http://localhost` and `port`. The file can
    /// leave out its origin.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::read`].
    pub fn local(text: &str, port: u16) -> Result<Self, Error> {
        let mut file = Object::file(text)?;
        file.put("origin", format!("http://localhost:{port}"));
        drop(file.take("domain"));
        Self::from_file(file)
    }

    fn from_file(mut file: Object) -> Result<Self, Error> {
        let origin = file.need("origin")?;
        let origin = origin.parse(
            "the address of the site, such as \"https://auth.example.com\"",
            |origin| rsauthnz_http::Site::new(origin).ok().map(|_| origin.to_owned()),
        )?;
        let name = file.need("name")?.parse("1 to 64 bytes of visible text", |name| {
            let valid = (1..=64).contains(&name.len()) && text::check(name).is_ok();
            valid.then(|| name.to_owned())
        })?;
        let (_, host) = origin.split_once("://").unwrap_or_default();
        let host = host.split_once(':').map_or(host, |(host, _)| host);
        let domain = file.take("domain").map_or_else(
            || Ok(host.to_owned()),
            |domain| {
                domain.parse("the host of the origin or a domain above it", |domain| {
                    let above = host
                        .strip_suffix(domain)
                        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
                    above.then(|| domain.to_owned())
                })
            },
        )?;
        let sign_up = file.take("signUp").map_or(Ok(SignUp::Open), |sign_up| {
            sign_up.parse("\"open\" or \"invitation\"", |sign_up| match sign_up {
                "open" => Some(SignUp::Open),
                "invitation" => Some(SignUp::InvitationOnly),
                _ => None,
            })
        })?;
        let session = file.take("session").map_or(Ok(session::Policy::AAL2), |session| {
            let mut session = session.object()?;
            let policy = session::Policy {
                lifetime: session.need("lifetime")?.duration()?,
                idle: session.need("idle")?.duration()?,
                grace: GRACE,
            };
            session.done().map(|()| policy)
        })?;

        let rules = file.each("rules", rule)?;
        let known = |relation: &Id<Action>| {
            rules
                .iter()
                .flat_map(|rule| &rule.path)
                .any(|used| used.guard() == relation)
        };
        let given = |action: &Id<Action>| rules.iter().any(|rule| rule.action == *action);
        let operations = file.each("operations", operation)?;
        let offers = file.each("permissions", |offer| {
            let action = offer.need("action")?;
            let action = action.checked(
                ID,
                |text| text.parse().ok(),
                given,
                "no rule has this action, so nobody can give it",
            )?;
            let mut rules = rules.iter().filter(|rule| rule.action == action);
            Ok(Offer {
                resource: offer.need("resource")?.id()?,
                approval: rules.all(|rule| rule.requires.approval),
                action,
                budget: offer.take("budget").map(budget).transpose()?,
            })
        })?;
        let backends = file.each("backends", |backend| {
            let relations = backend.take("relations").map_or(Ok(Vec::new()), Field::list)?;
            let relations = relations.into_iter().map(|relation| {
                let guard = |name: &str| Some(Relation::new(name).ok()?.guard().clone());
                relation.checked("the name of a relation", guard, known, "no rule uses this relation")
            });
            Ok(Backend {
                relations: relations.collect::<Result<_, _>>()?,
                name: backend.need("name")?.id()?,
                fingerprint: backend
                    .need("fingerprint")?
                    .parse("the fingerprint of the public key of the backend", |fingerprint| {
                        digest(fingerprint).map(|_| fingerprint.to_owned())
                    })?,
            })
        })?;
        let servers = file.object("servers")?.rest().map(mcp::server);
        let servers = servers.collect::<Result<Vec<_>, _>>()?;
        let tools = file.each("tools", |tool| Tool::read(tool, &servers, &operations, &offers))?;
        let clients = file.each("clients", |client| {
            let redirects = client.need("redirects")?.list()?.into_iter().map(mcp::address);
            Ok(Client {
                id: client.need("id")?.text()?,
                name: client.need("name")?.text()?,
                redirects: redirects.collect::<Result<_, _>>()?,
                jwks: None,
            })
        })?;
        let receivers = file.each("receivers", receiver)?;
        let receipts = file.take("receipts").map(|receipts| {
            let mut receipts = receipts.object()?;
            let made = (
                receipts.need("interval")?.duration()?,
                digests(receipts.take("auditors"))?,
            );
            receipts.done().map(|()| made)
        });
        let site = Self {
            domain,
            enforcement: digests(file.take("enforcement"))?,
            platforms: file.each("platforms", |line| platform(line, &origin))?,
            pages: Pages::read(&mut file, &name, &offers, sign_up, given(&auth::invite_action()))?,
            rules: Rules::new(rules).map_err(|_| Error {
                at: "rules".into(),
                cause: format!("there can be {} rules", rsauthnz_policy::RULES_MAX),
            })?,
            receipts: receipts.transpose()?,
            origin,
            name,
            sign_up,
            session,
            operations,
            backends,
            clients,
            servers,
            tools,
            receivers,
        };
        file.done()?;
        let named = |(at, tool): (usize, &Tool)| site.tools.iter().take(at).any(|other| other.name == tool.name);
        let cause = if site.tools.iter().enumerate().any(named) {
            "two tools have one name".into()
        } else if site.scopes().len() > CONFIGURED_MAX {
            format!("the tools can have {CONFIGURED_MAX} actions")
        } else {
            return Ok(site);
        };
        let at = "tools".into();
        Err(Error { at, cause })
    }

    /// The origin of the site, such as `https://auth.example.com`.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The name of the site.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The domain of the passkeys: the one of the file, or the host of the origin.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The builder of the [`Auth`] of the site, with each setting of the file. `fetch` sends the HTTPS requests of the site.
    /// Give the builder the custody of the issuer key ([`Builder::issuer`]), and build it.
    #[must_use]
    pub fn builder(&self, fetch: &Fetch<Dialer>) -> Builder {
        let mut builder = Auth::builder(&self.origin, &self.name)
            .rp_id(&self.domain)
            .policy(self.session)
            .sign_up(self.sign_up)
            .stored(Stored::load)
            .enforcement(self.enforcement.clone())
            .events(self.receivers.clone());
        if let Some((interval, auditors)) = &self.receipts {
            builder = builder.receipts(*interval, auditors.clone());
        }
        for operation in &self.operations {
            builder = builder.operation(operation.clone());
        }
        for backend in &self.backends {
            builder = builder.backend(backend.name.clone(), &backend.fingerprint, backend.relations.clone());
        }
        for trusted in &self.platforms {
            let platform = trusted
                .platform()
                .expect("the reader of the file made this platform one time");
            let (fetch, keys) = (fetch.clone(), trusted.keys.clone());
            builder = builder.platform(platform, move || fetch.get(&keys));
        }
        if let Some(uri) = self.mcp() {
            let site = bridge::Resource {
                uri,
                audience: auth::audience(),
                format: Format::Native,
            };
            let documents = fetch.clone();
            builder = builder
                .bridge(self.clients.clone(), vec![site], self.scopes())
                .documents(move |url| documents.document(url));
        }
        let fetch = fetch.clone();
        builder.push_events(move |push| fetch.push(push))
    }

    /// The address of the MCP endpoint ([`Self::endpoint`]), or `None` for a file with no tool.
    #[must_use]
    pub fn mcp(&self) -> Option<String> {
        (!self.tools.is_empty()).then(|| format!("{}{}", self.origin, mcp::PATH))
    }

    /// The OAuth scopes of the tools: one for each action, with its text as the name.
    fn scopes(&self) -> Vec<Scope> {
        let mut scopes = Vec::<Scope>::new();
        for Tool { action, .. } in &self.tools {
            if !scopes.iter().any(|scope| scope.action == *action) {
                scopes.push(Scope {
                    name: action.to_string(),
                    action: action.clone(),
                });
            }
        }
        scopes
    }

    /// Commits the rules of the file to the store of `auth`. Call it at each start of a server. Rules that the store holds
    /// commit nothing.
    ///
    /// # Errors
    ///
    /// The errors of [`change`].
    pub async fn commit_rules<S: Store + Journal + Clone>(
        &self,
        auth: &Auth<S>,
    ) -> Result<(), auth::Error<<S as Store>::Error>> {
        let site = Principal::Workload(Id::new("rsauthnz", "site").expect("a valid identifier"));
        change(auth, By::Host(&site), Change::Rules(&self.rules)).await
    }

    /// The page, the script, or the style sheet at `path`, or `None` for another path, which goes to the route set.
    #[must_use]
    pub fn page(&self, path: &str) -> Option<Response<Vec<u8>>> {
        self.pages.get(path)
    }

    /// The loops that each server of the site runs beside its requests ([`Work::run`]): one for each receiver that gets its
    /// events by push, and one for the receipts.
    pub fn work(&self) -> impl Iterator<Item = Work> {
        let pushed = self.receivers.iter().filter(|receiver| receiver.push.is_some());
        let receipts = self.receipts.as_ref().map(|(interval, _)| Work::Receipts(*interval));
        pushed
            .map(|receiver| Work::Push(receiver.audience.clone()))
            .chain(receipts)
    }
}

/// A loop of a server beside its requests.
#[derive(Clone, Debug)]
pub enum Work {
    /// The events to the receiver with this audience.
    Push(String),
    /// The checkpoints of the receipts, one in each interval.
    Receipts(Duration),
}

impl fmt::Display for Work {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Push(audience) => write!(f, "the events of {audience}"),
            Self::Receipts(_) => f.write_str("the receipts"),
        }
    }
}

impl Work {
    /// Runs the loop on `auth` until its future drops. `sleep` waits for a time, and `failed` gets the cause of each failed
    /// pass. The loop then waits, and tries again.
    pub async fn run<S, F>(&self, auth: &Auth<S>, sleep: impl Fn(Duration) -> F, failed: impl Fn(&dyn fmt::Display))
    where
        S: Store + Journal + Clone,
        F: Future<Output = ()>,
    {
        loop {
            let (more, wait) = match self {
                Self::Push(audience) => (auth.push_events(audience).await, Duration::from_secs(1)),
                Self::Receipts(interval) => (auth.append_log().await, *interval),
            };
            match more {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => failed(&error),
            }
            sleep(wait).await;
        }
    }
}

/// A rule of the policy. With no path, each person has the action.
fn rule(rule: &mut Object) -> Result<Rule, Error> {
    let needed = "at most 4 relations with \"/\" between them, such as \"parent/viewer\"";
    let path = rule.take("path").map_or(Ok(Vec::new()), |path| {
        path.parse(needed, |path| {
            let path: Option<Vec<_>> = path.split('/').map(|name| Relation::new(name).ok()).collect();
            path.filter(|path| path.len() <= rsauthnz_policy::PATH_MAX)
        })
    })?;
    let max_age = rule.take("maxAge").map(Field::duration).transpose()?;
    Ok(Rule {
        action: rule.need("action")?.id()?,
        path,
        requires: Requirements {
            max_age: max_age.unwrap_or(Requirements::PASSKEY.max_age),
            approval: rule.take("approval").map_or(Ok(false), Field::flag)?,
            ..Requirements::PASSKEY
        },
        secret: rule.take("secret").map_or(Ok(false), Field::flag)?,
    })
}

/// A type of operation.
fn operation(operation: &mut Object) -> Result<Type, Error> {
    let id = operation.need("type")?.id()?;
    let version = operation.take("version").map_or(Ok(1), Field::number)?;
    let title = operation.need("title")?.text()?;
    let fields = operation.each("fields", |field| {
        let (name, label) = (field.need("name")?.text()?, field.need("label")?.text()?);
        let kind = field.need("kind")?;
        let kind = match kind.as_text() {
            Some("amount") => FieldKind::Amount {
                unit: field.need("unit")?.id()?,
                decimals: field.need("decimals")?.number()?,
            },
            Some("count") => FieldKind::Count {
                unit: field.need("unit")?.id()?,
                label: field.need("things")?.text()?.into(),
            },
            Some("choice") => {
                let choices = field.need("choices")?.list()?.into_iter();
                FieldKind::Choice(choices.map(|choice| Ok(choice.text()?.into())).collect::<Result<_, _>>()?)
            }
            Some("text") => FieldKind::Text {
                max: field.need("max")?.number()?,
            },
            Some("lines") => FieldKind::Lines {
                max: field.need("max")?.number()?,
            },
            Some("content") => FieldKind::Content,
            Some("iban") => FieldKind::Iban,
            Some("https") => FieldKind::Https,
            Some("resource") => FieldKind::Resource,
            Some("time") => FieldKind::Time,
            _ => {
                return Err(kind.error(
                    "it must be \"amount\", \"count\", \"choice\", \"text\", \"lines\", \"content\", \"iban\", \"https\", \
                     \"resource\", or \"time\"",
                ));
            }
        };
        Ok(approval::Field {
            optional: field.take("optional").map_or(Ok(false), Field::flag)?,
            ..approval::Field::new(&name, &label, kind)
        })
    })?;
    let cost = operation.take("cost").map(Field::text).transpose()?;
    let wait = operation.take("wait").map_or(Ok(WAIT_DEFAULT), Field::duration)?;
    Type::new(id, version, &title, fields, cost.as_deref())
        .and_then(|declared| declared.with_wait(wait))
        .map_err(|error| operation.error(error))
}

fn budget(budget: Field) -> Result<Budget, Error> {
    let mut budget = budget.object()?;
    let made = Budget {
        unit: budget.need("unit")?.id()?,
        limit: budget.need("limit")?.number()?,
        period: budget.take("period").map(Field::duration).transpose()?,
        threshold: budget.take("threshold").map(Field::number).transpose()?,
    };
    budget.done().map(|()| made)
}

fn receiver(receiver: &mut Object) -> Result<Receiver, Error> {
    Ok(Receiver {
        audience: receiver.need("audience")?.text()?,
        secret: receiver.need("digest")?.parse(DIGEST, digest)?,
        algorithm: receiver.take("algorithm").map_or_else(
            || Ok(Algorithm::default()),
            |name| {
                let signs = [
                    Algorithm::MlDsa65EcdsaP256,
                    Algorithm::MlDsa65,
                    Algorithm::Ed25519,
                    Algorithm::Es256,
                ];
                algorithm(name, &signs)
            },
        )?,
        push: receiver.take("push").map(https).transpose()?,
    })
}

/// A platform of hosted agents. The audience of its tokens is the agent endpoint of the site at `origin`.
fn platform(line: &mut Object, origin: &str) -> Result<Trusted, Error> {
    let trusted = Trusted {
        issuer: line.need("issuer")?.text()?,
        audience: line
            .take("audience")
            .map_or_else(|| Ok(format!("{origin}/agent")), Field::text)?,
        algorithm: line.take("algorithm").map_or(Ok(Algorithm::Rs256), |name| {
            algorithm(
                name,
                &[Algorithm::Rs256, Algorithm::Ps256, Algorithm::Es256, Algorithm::Ed25519],
            )
        })?,
        kind: line.take("kind").map_or(Ok(jose::Kind::Jwt), |kind| {
            kind.parse("\"jwt\" or \"svid\"", |kind| match kind {
                "jwt" => Some(jose::Kind::Jwt),
                "svid" => Some(jose::Kind::Svid),
                _ => None,
            })
        })?,
        binding: line.take("binding").map_or(Ok(Binding::Key), |binding| {
            binding.parse("\"key\" or \"bearer\"", |binding| match binding {
                "key" => Some(Binding::Key),
                "bearer" => Some(Binding::Bearer),
                _ => None,
            })
        })?,
        keys: https(line.need("keys")?)?,
    };
    let valid = trusted.platform().is_some();
    valid
        .then_some(trusted)
        .ok_or_else(|| line.error("the issuer or the audience is not valid"))
}

/// What the text of a digest must be.
const DIGEST: &str = "the digest that `rsauthnz-site secret` gives";

/// The 32 bytes of a base64url text, or `None` for another text.
fn digest(text: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    let decoded = Url.decode(text.as_bytes(), &mut digest).ok()?.len();
    (decoded == digest.len()).then_some(digest)
}

fn digests(list: Option<Field>) -> Result<Vec<[u8; 32]>, Error> {
    let list = list.map_or(Ok(Vec::new()), Field::list)?;
    list.into_iter().map(|text| text.parse(DIGEST, digest)).collect()
}

/// The algorithm of `known` whose JOSE name is the text `name`.
fn algorithm(name: Field, known: &[Algorithm]) -> Result<Algorithm, Error> {
    let names: Vec<_> = known.iter().filter_map(|known| jose::alg(*known)).collect();
    name.parse(&format!("one of {}", names.join(", ")), |name| {
        known.iter().copied().find(|known| jose::alg(*known) == Some(name))
    })
}

fn https(address: Field) -> Result<String, Error> {
    address.parse("an address that starts with \"https://\"", |address| {
        address.starts_with("https://").then(|| address.to_owned())
    })
}
