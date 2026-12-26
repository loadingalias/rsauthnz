//! Bounded OpenID Federation 1.0 resolution. The host drives each GET through the issuer refresh ticket.

mod entity;
mod policy;
mod statement;

pub use entity::{ENTITY_LIFETIME, Entity};

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::json;

use self::policy::Policy;
use self::statement::{Mark, Statement, host};
use super::{ALGORITHMS_MAX, Client, Discovered, Endpoints, Error, text};
use crate::crypto::Algorithm;
use crate::form::Form;
use crate::jose::{self, Profile};
use crate::limits::Limits;
use crate::time::Reading;
use crate::trust::{Freshness, Ticket};

/// The most entity statements per refresh, including failed fetches and alternate paths.
/// Each compact JWS has at most [`jose::TOKEN_BYTES_MAX`] bytes.
pub const FEDERATION_FETCHES_MAX: usize = 16;

const AUTHORITIES_MAX: usize = 8;
const INTERMEDIATES_MAX: usize = 2;
const INVALID: json::Error = json::Error::new(json::ErrorKind::Type, 0);

/// The public federation signing keys of one trust anchor, obtained outside the federation search.
#[derive(Clone, Copy, Debug)]
pub struct TrustAnchor<'a> {
    /// The exact HTTPS entity identifier.
    pub id: &'a str,
    /// A public JWK set with a distinct, nonempty `kid` for each key.
    pub key_set: &'a [u8],
}

/// The trust sources for automatic registration under [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0-final.html).
/// Configure at most eight authorities in total. A path can have at most two intermediates.
/// The site publishes its signed Entity Configuration at its HTTPS client ID
/// ([`Builder::federation_entity`](crate::auth::Builder::federation_entity)).
/// Authenticate with `private_key_jwt` and use pushed requests or signed request objects.
#[derive(Clone, Copy, Debug)]
pub struct Federation<'a> {
    /// The freshness bounds for signed statements and the provider key set.
    pub freshness: Freshness,
    /// One or more pinned anchors. The first valid path in breadth-first order wins.
    pub anchors: &'a [TrustAnchor<'a>],
    /// The only intermediates whose configurations the host can fetch.
    pub intermediates: &'a [&'a str],
    /// The accepted statement signature algorithms, independent of the ID token algorithms.
    pub algorithms: &'a [Algorithm],
}

/// The provider at index zero, then the anchors and the intermediates of the configuration.
struct Peer {
    id: Box<str>,
    pins: Option<Vec<Profile>>,
}

/// Both indexes always come from the configuration. Equal indexes identify an Entity Configuration.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct Step {
    issuer: usize,
    subject: usize,
}

impl Step {
    const fn entity(index: usize) -> Self {
        Self {
            issuer: index,
            subject: index,
        }
    }

    const fn configuration(self) -> bool {
        self.issuer == self.subject
    }
}

pub(super) struct Resolver {
    entities: Vec<Peer>,
    base: Vec<Profile>,
    max_age: Duration,
    // Only statements on an installed path advance these marks. At most one per ordered pair.
    installed: BTreeMap<Step, Mark>,
    search: Search,
    pub(super) next: Option<(Ticket, Duration, Box<str>)>,
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver").finish_non_exhaustive()
    }
}

type Resolution = ((Arc<Endpoints>, Box<str>), Duration);

impl Resolver {
    pub(super) fn new(config: Federation<'_>, issuer: &str, client: &str, limits: Limits) -> Result<Self, Error> {
        (host(issuer).is_some()
            && host(client).is_some()
            && !config.anchors.is_empty()
            && config.anchors.len().saturating_add(config.intermediates.len()) <= AUTHORITIES_MAX
            && (1..=ALGORITHMS_MAX).contains(&config.algorithms.len()))
        .ok_or(Error::Config)?;
        let mut base = Vec::new();
        for (at, &algorithm) in config.algorithms.iter().enumerate() {
            (!config.algorithms[..at].contains(&algorithm)).ok_or(Error::Config)?;
            base.push(Profile::new(algorithm, jose::Kind::Jwt, issuer, client, limits).map_err(|_| Error::Config)?);
        }
        let mut entities = vec![Peer {
            id: issuer.into(),
            pins: None,
        }];
        let anchors = config.anchors.iter().map(|anchor| (anchor.id, Some(anchor.key_set)));
        for (id, keys) in anchors.chain(config.intermediates.iter().map(|&id| (id, None))) {
            (host(id).is_some() && !entities.iter().any(|entity| *entity.id == *id)).ok_or(Error::Config)?;
            let pins = keys.map(|bytes| statement::pins(&base, bytes)).transpose()?;
            entities.push(Peer { id: id.into(), pins });
        }
        Ok(Self {
            entities,
            base,
            max_age: config.freshness.max_age,
            installed: BTreeMap::new(),
            search: Search::default(),
            next: None,
        })
    }

    pub(super) fn start(&mut self) -> Box<str> {
        self.search = Search::default();
        self.search.paths.push_back(vec![0]);
        self.next = None;
        configuration(&self.entities[0].id)
    }

    pub(super) fn accept(
        &mut self,
        ticket: Ticket,
        body: Result<&[u8], Error>,
        now: Reading,
        latest: Duration,
        configured: &[Algorithm],
        client: &Client,
    ) -> Result<Option<Resolution>, Error> {
        let earliest = now.earliest()?;
        let step = self.search.request;
        let reply = body.and_then(|bytes| Statement::read(bytes, step, self, earliest, latest));
        let mut refusal = reply.as_ref().err().copied().unwrap_or(Error::Federation);
        self.search.replies.insert(step, reply.ok());
        // The queue has at most 1 + 8 + 8² + 8³ entries over its lifetime. Never follow a cycle.
        while let Some(path) = self.search.paths.pop_front() {
            let &index = path.last().ok_or(Error::Federation)?;
            let here = Step::entity(index);
            if !self.search.replies.contains_key(&here) {
                return self.queue(ticket, path, here, configuration(&self.entities[index].id));
            }
            let Some(entity) = self.search.replies.get(&here).and_then(Option::as_ref) else {
                continue;
            };
            if entity.end <= latest {
                continue;
            }
            if self.entities[index].pins.is_none() {
                for (parent, authority) in self.entities.iter().enumerate().skip(1) {
                    if path.contains(&parent) || !entity.hints.iter().any(|hint| **hint == *authority.id) {
                        continue;
                    }
                    if path.len() > INTERMEDIATES_MAX && authority.pins.is_none() {
                        refusal = Error::FederationLimit;
                        continue;
                    }
                    let mut candidate = path.clone();
                    candidate.push(parent);
                    self.search.paths.push_back(candidate);
                }
                continue;
            }
            match self.search.validate(&path, &self.entities, latest, configured, client) {
                Ok(Progress::Fetch(step, url)) => return self.queue(ticket, path, step, url),
                Ok(Progress::Complete(value)) => {
                    for step in steps(&path) {
                        self.installed.insert(step, self.search.statement(step)?.mark);
                    }
                    self.search = Search::default();
                    return Ok(Some(value));
                }
                Err(error) => refusal = error,
            }
        }
        self.search = Search::default();
        Err(refusal)
    }

    fn queue(
        &mut self,
        ticket: Ticket,
        path: Vec<usize>,
        step: Step,
        url: Box<str>,
    ) -> Result<Option<Resolution>, Error> {
        (self.search.replies.len() < FEDERATION_FETCHES_MAX).ok_or(Error::FederationLimit)?;
        let end = steps(&path)
            .filter_map(|item| self.search.statement(item).ok().map(|statement| statement.end))
            .min()
            .ok_or(Error::Federation)?;
        self.search.paths.push_front(path);
        self.search.request = step;
        self.next = Some((ticket, end, url));
        Ok(None)
    }
}

fn configuration(id: &str) -> Box<str> {
    format!("{}/.well-known/openid-federation", id.trim_suffix('/')).into()
}

fn steps(path: &[usize]) -> impl Iterator<Item = Step> {
    path.iter()
        .copied()
        .map(Step::entity)
        .chain(path.array_windows().map(|&[subject, issuer]| Step { issuer, subject }))
}

enum Progress {
    Fetch(Step, Box<str>),
    Complete(Resolution),
}

#[derive(Default)]
struct Search {
    paths: VecDeque<Vec<usize>>,
    request: Step,
    // Remember failures too. No path fetches the same statement twice.
    replies: BTreeMap<Step, Option<Statement>>,
}

impl Search {
    fn statement(&self, step: Step) -> Result<&Statement, Error> {
        self.replies
            .get(&step)
            .and_then(Option::as_ref)
            .ok_or(Error::Federation)
    }

    /// Walk down from the pinned anchor. Authenticate a parent before using its fetch endpoint.
    fn validate(
        &self,
        path: &[usize],
        entities: &[Peer],
        latest: Duration,
        configured: &[Algorithm],
        client: &Client,
    ) -> Result<Progress, Error> {
        let mut policy = Policy::default();
        let mut delegated = None;
        let mut end = Duration::MAX;
        for &index in path {
            end = end.min(self.statement(Step::entity(index))?.end);
        }
        (latest < end).ok_or(Error::Federation)?;
        for (at, &[subject, issuer]) in path.array_windows().enumerate().rev() {
            let step = Step { issuer, subject };
            if !self.replies.contains_key(&step) {
                let parent = self.statement(Step::entity(issuer))?;
                let endpoint = parent.fetch.as_deref().ok_or(Error::Federation)?;
                let mut url = Form::new(endpoint.into());
                if !endpoint.contains('?') {
                    url.raw("?");
                }
                url.pair("sub", &entities[subject].id);
                return Ok(Progress::Fetch(step, url.into_string().into()));
            }
            let statement = self.statement(step)?;
            end = end.min(statement.end);
            (latest < end && statement.constraints.allows(&path[..=at], entities)).ok_or(Error::Federation)?;
            if let Some(keys) = delegated {
                statement.signer.endorsed(keys).ok_or(Error::Federation)?;
            }
            delegated = Some(statement.keys.as_slice());
            policy.merge(&statement.policy).map_err(|_| Error::Federation)?;
        }
        let leaf = self.statement(Step::entity(0))?;
        let direct = self.statement(Step {
            issuer: path[1],
            subject: 0,
        })?;
        let body = leaf
            .provider
            .resolve(&direct.provider, policy, client)
            .map_err(|_| Error::Federation)?;
        let value = Discovered::read(&entities[0].id, configured, client, body.as_bytes())?;
        Ok(Progress::Complete((value, end)))
    }
}

fn check(valid: bool) -> Result<(), json::Error> {
    valid.ok_or(INVALID)
}

fn strings(value: json::Value<'_, '_, '_>) -> Result<Vec<String>, json::Error> {
    let mut items = value.elements()?;
    let mut list = Vec::new();
    while let Some(item) = items.next()? {
        list.push(text(item.str()?)?);
    }
    Ok(list)
}
