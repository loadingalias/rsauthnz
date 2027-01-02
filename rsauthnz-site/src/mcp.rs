//! The MCP endpoint of a site, `/mcp`, with the tools of its file (MCP revision 2026-07-28). Each call is one operation: one
//! commit checks the grant of the agent, charges the budget, uses the approval of the owner, and writes the record. Then
//! the call goes one time to the MCP server of the tool, which knows nothing of all this.

use core::time::Duration;
use core::{fmt, mem};
use std::io;
use std::sync::Arc;

use http::header::{ACCEPT, ALLOW, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use rsauthnz::approval::{self, FieldKind, FieldValue, InstanceId, Operation, Status, Type, Waiting};
use rsauthnz::auth;
use rsauthnz::id::{Action, Id, Resource};
use rsauthnz::oidc::FetchError;
use rsauthnz::random::system;
use rsauthnz::store::{Journal, Store};
use rsauthnz::transition::{Cause, OperationId, Recovery};
use rsauthnz_http::routes::{BACKEND_BYTES_MAX, DECISION_WAIT_MAX};
use rsauthnz_http::{Problem, ProblemKind, Routes, json, machine_json};
use rsauthnz_rsnetwork::fetch::Fetch;
use rscodec::base64::Profile::Url;
use rscodec::json::Limits;
use rscrypto::Sha256;
use rsnetwork_tokio::client::Dialer;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, timeout};

use crate::config::{Error, Field, Object};
use crate::json::{Node, object};
use crate::{Offer, Site};

/// The path of the endpoint.
pub const PATH: &str = "/mcp";

/// The one revision of MCP of the endpoint and of the servers behind it.
const REVISION: &str = "2026-07-28";

/// The time for which the site and a client keep a list of tools.
const LISTED: Duration = Duration::from_secs(60);

/// The time of a server for its list. After a failure, the site waits as long before it asks again.
const LISTING: Duration = Duration::from_secs(10);

/// The most parts of the list of a server.
const PARTS_MAX: usize = 16;

/// The turns in which a call waits for its person: 5 minutes. Clients end a request after one minute, so each turn is a request
/// of [`DECISION_WAIT_MAX`]. The approval can come later than the last one.
const TURNS: u8 = 6;

/// After a longer wait, a call with its approval takes one more turn. So its server has the minute of a new request.
const SHORT: Duration = Duration::from_secs(5);

/// The time of a server for its answer to a call.
const ANSWER: Duration = Duration::from_secs(50);

/// The calls on their way to a server at one time. Each one has a connection of [`Fetch`], and some are left for the lists.
const CALLS_MAX: usize = 240;

/// The limits of a message. The answer of a server has 1 MiB at most.
const MESSAGE: Limits = Limits {
    input_bytes_max: 1 << 20,
    depth_max: 32,
    string_bytes_max: 1 << 20,
    members_max: 1 << 16,
    elements_max: 1 << 16,
    number_digits_max: 64,
};

const PARSE_ERROR: &str = "-32700";
const INVALID_REQUEST: &str = "-32600";
const METHOD_NOT_FOUND: &str = "-32601";
const INVALID_PARAMS: &str = "-32602";
const HEADER_MISMATCH: &str = "-32020";
const UNSUPPORTED_VERSION: &str = "-32022";

/// The members of `_meta` of each request and each result.
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER: &str = "io.modelcontextprotocol/serverInfo";
const CLIENT: &str = "io.modelcontextprotocol/clientInfo";

/// What a model must know before it calls a tool.
const INSTRUCTIONS: &str = "Each call acts for the person who owns this agent, and the site keeps a record of it. Some calls need the \
                            approval of that person, and wait for it. After a refusal, do not try to get the same effect in another way.";

/// A tool of the endpoint.
#[derive(Clone, Debug)]
pub(crate) struct Tool {
    pub(crate) name: String,
    source: Source,
    pub(crate) action: Id<Action>,
    resource: Id<Resource>,
    operation: Type,
    /// How each field of the operation reads its argument.
    forms: Vec<Form>,
}

#[derive(Clone, Debug)]
enum Source {
    /// The site answers after the commit. The tool has this definition.
    Site(Node),
    /// A server answers.
    Server {
        /// The place of the server in the file.
        at: usize,
        /// The name of the tool at the server.
        name: String,
        /// The digest of the definition that the operator accepted.
        digest: String,
    },
}

/// How a field of an operation reads its argument.
#[derive(Clone, Copy, Debug)]
enum Form {
    /// A text, or the whole number of the field.
    Plain,
    /// A decimal number with this number of places at most, such as 20.50.
    Decimal(u8),
    /// The JSON text of any value, also of a null.
    Json,
    /// The JSON text of all arguments that no other field has, as one object.
    Rest,
    /// The same number for each call, with no argument.
    Fixed(u64),
}

impl Form {
    /// The form that `lines` give to the field `field` of the operation of a tool. `own` is a tool of the site itself.
    fn of(field: &approval::Field, lines: &mut Object, own: bool) -> Result<Self, Error> {
        let (amount, default) = match field.kind {
            FieldKind::Amount { decimals, .. } => (true, Self::Decimal(decimals)),
            _ => (false, Self::Plain),
        };
        // 20.50 and 2050 can be one amount, and a wrong guess pays 100 times too much. So each server needs its line.
        let line = if amount && !own {
            Some(lines.need(&field.name)?)
        } else {
            lines.take(&field.name)
        };
        let Some(line) = line else {
            return Ok(default);
        };
        let text = matches!(
            field.kind,
            FieldKind::Text { .. } | FieldKind::Lines { .. } | FieldKind::Content
        );
        match (&field.kind, line.as_text()) {
            (FieldKind::Amount { .. }, Some("decimal")) => Ok(default),
            (FieldKind::Amount { .. }, Some("minor")) => Ok(Self::Plain),
            (_, Some("json")) if text && !own => Ok(Self::Json),
            (_, Some("rest")) if text && !own && field.optional => Ok(Self::Rest),
            (FieldKind::Amount { .. } | FieldKind::Count { .. }, None) => line.number().map(Self::Fixed),
            _ => Err(line.error(
                "it must be \"decimal\" or \"minor\" for an amount, \"json\" for a text, \"rest\" for an optional text, or the \
                 number of each call",
            )),
        }
    }

    /// The value that the card shows for `argument`, and the argument for the server, made from that value. `None` for an
    /// argument of another form.
    fn read(self, field: &approval::Field, argument: Option<Node>) -> Option<(FieldValue, Option<Node>)> {
        let text = |text: &str| match field.kind {
            FieldKind::Content => FieldValue::content(&Sha256::digest(text.as_bytes()), text.len() as u64),
            _ => FieldValue::Text(text.into()),
        };
        let (value, argument) = match (self, argument) {
            (Self::Fixed(number), None) => (FieldValue::Number(number), None),
            (_, None) if field.optional => (FieldValue::Absent, None),
            (Self::Json | Self::Rest, Some(argument)) => {
                let shown = match field.kind {
                    FieldKind::Lines { .. } => argument.lines(0),
                    _ => argument.to_string(),
                };
                (text(&shown), Some(argument))
            }
            (Self::Decimal(places), Some(Node::Text(text))) => {
                let steps = steps(&text, places)?;
                (FieldValue::Number(steps), Some(decimal(steps, places).into()))
            }
            (Self::Decimal(places), Some(Node::Number(text))) => {
                let steps = steps(&text, places)?;
                let text = decimal(steps, places);
                let short = text
                    .contains('.')
                    .then(|| text.trim_end_matches('0').trim_end_matches('.'));
                (
                    FieldValue::Number(steps),
                    Some(Node::Number(short.unwrap_or(&text).into())),
                )
            }
            (Self::Plain, Some(Node::Number(number))) => {
                let number = number.parse().ok()?;
                (FieldValue::Number(number), Some(Node::from(number)))
            }
            (Self::Plain, Some(Node::Text(given))) => match &field.kind {
                FieldKind::Choice(labels) => {
                    let at = labels.iter().position(|label| **label == *given)?;
                    (FieldValue::Number(at as u64), Some(given.into()))
                }
                _ => (text(&given), Some(given.into())),
            },
            _ => return None,
        };
        Some((value, argument))
    }

    /// The JSON type of the argument, and what it must be.
    fn needed(self, kind: &FieldKind) -> (&'static str, String) {
        match (self, kind) {
            (Self::Decimal(places), FieldKind::Amount { unit, .. }) => (
                "number",
                format!("a number of {} with at most {places} decimals", unit.value()),
            ),
            (_, FieldKind::Amount { unit, decimals }) => (
                "integer",
                format!(
                    "a whole number of {} with the last {decimals} digits as decimals",
                    unit.value()
                ),
            ),
            (_, FieldKind::Count { label, .. }) => ("integer", format!("a whole number of {label}")),
            (_, FieldKind::Time) => ("integer", "a time in seconds since the Unix epoch".into()),
            (_, FieldKind::Choice(labels)) => ("string", format!("one of {labels:?}")),
            (_, FieldKind::Iban) => ("string", "an IBAN with no space".into()),
            (_, FieldKind::Https) => ("string", "an address that starts with https://".into()),
            (_, FieldKind::Resource) => ("string", "an identifier such as shop:orders".into()),
            (Self::Json | Self::Rest, FieldKind::Text { max } | FieldKind::Lines { max }) => (
                "string",
                format!("a value whose JSON has at most {max} bytes and no hidden character"),
            ),
            (Self::Json | Self::Rest, FieldKind::Content) => ("string", "a value".into()),
            (_, FieldKind::Content) => ("string", "a text".into()),
            (_, FieldKind::Text { max }) => ("string", format!("visible text of at most {max} bytes in one line")),
            (_, FieldKind::Lines { max }) => (
                "string",
                format!("visible text of at most {max} bytes, with at most 2 empty lines and 80 spaces in a row"),
            ),
        }
    }
}

/// The smallest steps of the decimal `text`: 2050 for `20.5` with 2 places. `None` for more places, a sign, or an exponent.
fn steps(text: &str, places: u8) -> Option<u64> {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let (part, places) = (part.trim_end_matches('0'), usize::from(places));
    let digits = whole.bytes().chain(part.bytes()).all(|byte| byte.is_ascii_digit());
    let valid = digits && !whole.is_empty() && part.len() <= places;
    valid.then(|| format!("{whole}{part:0<places$}"))?.parse().ok()
}

/// The decimal text of `steps`: `20.50` for 2050 with 2 places.
fn decimal(steps: u64, places: u8) -> String {
    let places = usize::from(places);
    let digits = format!("{steps:0>width$}", width = places + 1);
    match digits.split_at(digits.len() - places) {
        (whole, "") => whole.into(),
        (whole, part) => format!("{whole}.{part}"),
    }
}

/// The name and the address of a server.
pub(crate) fn server((name, address): (String, Field)) -> Result<(String, String), Error> {
    // It is the name of a file, and the first part of its actions.
    let plain = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
    let valid = (1..=32).contains(&name.len()) && name.bytes().all(plain);
    valid.ok_or_else(|| address.error("the name of a server has 1 to 32 small letters, digits, and \"-\""))?;
    Ok((name, self::address(address)?))
}

/// An HTTPS address, or an address of this computer.
pub(crate) fn address(field: Field) -> Result<String, Error> {
    field.parse(
        "an address that starts with \"https://\", or with \"http://localhost\" for this computer",
        |address| {
            let uri: Uri = address.parse().ok()?;
            let valid = match uri.scheme_str()? {
                "http" => matches!(uri.host()?, "localhost" | "127.0.0.1" | "[::1]"),
                scheme => scheme == "https",
            };
            valid.then(|| address.to_owned())
        },
    )
}

impl Tool {
    /// The permission that a call of the tool needs.
    const fn permission(&self) -> (&Id<Action>, &Id<Resource>) {
        (&self.action, &self.resource)
    }

    /// The tool of one line of the file, for an operation of `operations` and a permission of `offers`.
    pub(crate) fn read(
        line: &mut Object,
        servers: &[(String, String)],
        operations: &[Type],
        offers: &[Offer],
    ) -> Result<Self, Error> {
        let name = tool_name(line.need("name")?)?;
        let action = line.need("action")?;
        // OAuth clients ask for the action as a scope.
        let action: Id<Action> = action.parse(
            "an identifier of at most 64 characters, such as \"shop:order.place\"",
            |text| {
                (text.len() <= 64 && !text.contains(['"', '\\']))
                    .then(|| text.parse().ok())
                    .flatten()
            },
        )?;
        let resource: Id<Resource> = line.need("resource")?.id()?;
        let operation = line.need("operation")?;
        let of = |text: &str| {
            let id = text.parse().ok()?;
            let versions = operations.iter().filter(|operation| *operation.id() == id);
            versions.max_by_key(|operation| operation.version()).cloned()
        };
        let operation = operation.parse("the type of an operation of this file", of)?;
        let offer = offers
            .iter()
            .find(|offer| offer.action == action && offer.resource == resource)
            .ok_or_else(|| line.error("no permission has this action on this resource, so nobody can give it"))?;
        if let Some(budget) = &offer.budget {
            let paid = operation.cost().is_some_and(|cost| match &cost.kind {
                FieldKind::Amount { unit, .. } | FieldKind::Count { unit, .. } => *unit == budget.unit,
                _ => false,
            });
            paid.ok_or_else(|| line.error("the permission has a budget, and the operation has no cost in its unit"))?;
        }

        let server = line.take("server").map(|server| {
            server.parse("the name of a server of this file", |name| {
                servers.iter().position(|(server, _)| server == name)
            })
        });
        let server = server.transpose()?;
        let mut lines = line.object("fields")?;
        let forms = operation.fields().iter();
        let forms = forms.map(|field| Form::of(field, &mut lines, server.is_none()));
        let forms: Vec<_> = forms.collect::<Result<_, _>>()?;
        lines.done()?;
        let source = match server {
            Some(at) => Source::Server {
                at,
                name: line.take("tool").map_or_else(|| Ok(name.clone()), tool_name)?,
                digest: line.need("digest")?.text()?,
            },
            None => {
                let description = line.need("description")?.text()?;
                Source::Site(definition(&name, description, &operation, &forms))
            }
        };
        Ok(Self {
            name,
            source,
            action,
            resource,
            operation,
            forms,
        })
    }

    /// The definition of the tool `name` in `list`, if it is the one with the digest `accepted`.
    fn found<'a>(name: &str, accepted: &str, list: &'a List) -> Result<&'a Node, String> {
        let named = |(_, one): &&(String, Node)| one.get("name").and_then(Node::text) == Some(name);
        match list.iter().find(named) {
            None => Err("the server does not have it".into()),
            Some((digest, _)) if digest != accepted => Err(format!(
                "it is not the one that the site file accepts, its digest is now {digest}"
            )),
            Some((_, one)) if in_fields(one) => {
                Err("it needs arguments in HTTP fields, which a site does not send".into())
            }
            Some((_, one)) => Ok(one),
        }
    }

    /// The operation that `arguments` ask for, and the arguments for the server. An argument that does not fit gives a text
    /// for the model.
    fn operation(&self, arguments: Node) -> Result<(Operation, Node), String> {
        let (mut values, mut sent) = (Vec::new(), Vec::new());
        let fields = || self.operation.fields().iter().zip(&self.forms);
        let Node::Object(arguments) = arguments else {
            return Err("The arguments must be an object. Nothing ran.".into());
        };
        let own = |name: &str| {
            let mut named = fields().filter(|(_, form)| !matches!(form, Form::Fixed(_) | Form::Rest));
            named.any(|(field, _)| *field.name == *name)
        };
        let (own, mut rest): (Vec<_>, Vec<_>) = arguments.into_iter().partition(|(name, _)| own(name));
        let mut own = Node::Object(own);
        let refuse = |(field, form): (&approval::Field, &Form)| {
            format!(
                "The argument `{}` must be {}. Nothing ran.",
                field.name,
                form.needed(&field.kind).1
            )
        };
        for (field, form) in fields() {
            let argument = match form {
                Form::Fixed(_) => None,
                Form::Rest if rest.is_empty() => None,
                Form::Rest => Some(Node::Object(mem::take(&mut rest))),
                Form::Json => own.take(&field.name),
                // A null is no argument.
                _ => own.take(&field.name).filter(|argument| *argument != Node::Null),
            };
            let (value, argument) = form.read(field, argument).ok_or_else(|| refuse((field, form)))?;
            values.push(value);
            match (form, argument) {
                (Form::Rest, Some(Node::Object(rest))) => sent.extend(rest),
                (_, argument) => sent.extend(argument.map(|argument| (field.name.to_string(), argument))),
            }
        }
        if let Some((name, _)) = rest.first() {
            return Err(format!("This site permits no argument `{name}`. Nothing ran."));
        }
        let operation = Operation::new(&self.operation, values).map_err(|error| match error {
            approval::Error::Value(at) => fields().nth(at.into()).map_or_else(|| error.to_string(), refuse),
            error => format!("The arguments are not valid: {error}. Nothing ran."),
        })?;
        Ok((operation, Node::Object(sent)))
    }
}

/// The name of a tool.
fn tool_name(field: Field) -> Result<String, Error> {
    field.parse("1 to 128 letters, digits, \"_\", \"-\", and \".\"", |name| {
        named(name).then(|| name.to_owned())
    })
}

/// Whether `name` has the form of the name of a tool.
pub(crate) fn named(name: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.');
    (1..=128).contains(&name.len()) && name.bytes().all(plain)
}

/// Whether the tool `definition` needs arguments in HTTP fields, which a site does not send.
pub(crate) fn in_fields(definition: &Node) -> bool {
    definition.to_string().contains(r#""x-mcp-header":"#)
}

/// The definition of a tool of the site itself.
fn definition(name: &str, description: String, operation: &Type, forms: &[Form]) -> Node {
    let fields = operation.fields().iter().zip(forms);
    let fields: Vec<_> = fields.filter(|(_, form)| !matches!(form, Form::Fixed(_))).collect();
    let properties = fields.iter().map(|(field, form)| {
        let (kind, needed) = form.needed(&field.kind);
        let schema = object! { "type" => kind, "description" => format!("{}: {needed}", field.label) };
        (field.name.to_string(), schema)
    });
    let required = fields.iter().filter(|(field, _)| !field.optional);
    let required: Vec<_> = required.map(|(field, _)| Node::from(&*field.name)).collect();
    object! {
        "name" => name,
        "title" => operation.title(),
        "description" => description,
        "inputSchema" => object! {
            "type" => "object",
            "properties" => Node::Object(properties.collect()),
            "required" => required,
            "additionalProperties" => false,
        },
    }
}

/// The digest of the definition `tool` of a server, and the definition that it covers: with the names in order, and with no
/// `_meta`. An agent sees only what the digest covers.
pub(crate) fn accepted(mut tool: Node) -> (String, Node) {
    drop(tool.take("_meta"));
    tool.sort();
    let mut digest = [0; 43];
    let digest = Url.encode(&Sha256::digest(tool.to_string().as_bytes()), &mut digest);
    let digest = digest.expect("the text of 32 bytes has 43 characters");
    (String::from_utf8_lossy(digest).into(), tool)
}

/// The function that reads the credential of the server of a name, or gives `None` for a server with no credential.
pub(crate) type Credential = dyn Fn(&str) -> io::Result<Option<String>> + Send + Sync;

/// The tools of a server, each with its digest ([`accepted`]).
type List = Vec<(String, Node)>;

/// The servers behind a site.
pub(crate) struct Servers {
    /// The name and the address of each one.
    pub(crate) all: Vec<(String, String)>,
    pub(crate) fetch: Fetch<Dialer>,
    pub(crate) credential: Box<Credential>,
}

impl Servers {
    /// The answer to the request `method` at the server `at`, which goes there one time: its result, or the error of the server.
    /// The outer error says what came in place of an answer, and has no text of the server.
    async fn ask(&self, at: usize, method: &str, mut params: Node) -> Result<Result<Node, String>, String> {
        let (name, address) = &self.all[at];
        let credential = (self.credential)(name).map_err(|error| format!("no credential: {error}"))?;
        let mut request = Request::post(address)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", REVISION)
            .header("mcp-method", method);
        if let Some(tool) = params.get("name").and_then(Node::text) {
            request = request.header("mcp-name", tool);
        }
        if let Some(credential) = &credential {
            // The answer is searched for these bytes, so a JSON text has them as they are.
            let plain = |byte: u8| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\');
            let plain = !credential.is_empty() && credential.bytes().all(plain);
            let value = HeaderValue::try_from(format!("Bearer {credential}"))
                .ok()
                .filter(|_| plain);
            let mut value = value.ok_or("no credential: it is empty or has a character that no credential has")?;
            value.set_sensitive(true);
            request = request.header(AUTHORIZATION, value);
        }
        if let Node::Object(params) = &mut params {
            let meta = object! { VERSION => REVISION, CAPABILITIES => object! {}, CLIENT => info("rsauthnz-site") };
            params.push(("_meta".into(), meta));
        }
        let body = object! { "jsonrpc" => "2.0", "id" => 1, "method" => method, "params" => params };
        let request = request.body(body.to_string().into_bytes());
        let answer = self.fetch.call(request.map_err(|error| error.to_string())?).await;
        let answer = answer.map_err(|error| match error {
            FetchError::Deadline => "no answer in time",
            FetchError::TooLarge => "an answer that is too large",
            _ => "no complete answer",
        })?;
        let status = answer.status();
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            return Err(format!(
                "the HTTP status {status}, so its credential is absent or wrong"
            ));
        }
        let message = message(&answer);
        let mut message = message.ok_or_else(|| format!("no message of MCP, with the HTTP status {status}"))?;
        if credential.is_some_and(|credential| message.to_string().contains(&credential)) {
            return Err("an answer that holds the credential of the server".into());
        }
        if let Some(error) = message.take("error") {
            return Ok(Err(format!("the error {:.500}", error.to_string())));
        }
        // A server with no session of an earlier revision gives no type, and its result is complete.
        let complete = |result: &Node| {
            result
                .get("resultType")
                .is_none_or(|kind| kind.text() == Some("complete"))
        };
        let result = message.take("result").filter(complete);
        result.map(Ok).ok_or_else(|| "a result that is not complete".into())
    }

    /// The tools of the server `at`, as it gives them.
    pub(crate) async fn read(&self, at: usize) -> Result<Vec<Node>, String> {
        let read = async {
            let (mut tools, mut params) = (Vec::new(), object! {});
            for _ in 0..PARTS_MAX {
                let mut part = self.ask(at, "tools/list", params).await??;
                let Some(Node::List(mut list)) = part.take("tools") else {
                    return Err("a list with no tools".into());
                };
                tools.append(&mut list);
                let Some(next) = part.take("nextCursor") else {
                    return Ok(tools);
                };
                params = object! { "cursor" => next };
            }
            Err(format!("a list of more than {PARTS_MAX} parts"))
        };
        timeout(LISTING, read)
            .await
            .unwrap_or_else(|_| Err("no list in time".into()))
    }
}

/// The name and the version of this side of a connection.
fn info(name: &str) -> Node {
    object! { "name" => name, "version" => env!("CARGO_PKG_VERSION") }
}

/// The answer to our request in the body of `answer`, which is JSON or a stream of events. An error can have no identity.
fn message(answer: &Response<Vec<u8>>) -> Option<Node> {
    let parse = |text: &[u8]| {
        let message = Node::parse(text, &MESSAGE).ok()?;
        let ours = message
            .get("id")
            .is_some_and(|id| [Node::Null, Node::from(1)].contains(id));
        ours.then_some(message)
    };
    let media = answer.headers().get(CONTENT_TYPE).map(HeaderValue::as_bytes);
    if !media.is_some_and(|media| media.starts_with(b"text/event-stream")) {
        return parse(answer.body());
    }
    let mut data = String::new();
    for line in str::from_utf8(answer.body()).ok()?.lines().chain([""]) {
        if let Some(part) = line.strip_prefix("data:") {
            data.push_str(part);
        } else if line.is_empty() {
            if let Some(message) = parse(data.as_bytes()) {
                return Some(message);
            }
            data.clear();
        }
    }
    None
}

/// The end of a request before its answer.
enum Stop {
    /// An error of the protocol, with its HTTP status.
    Protocol(StatusCode, Node),
    /// A refusal with its own HTTP response: an agent with no valid token, or a site that cannot serve now.
    Http(Problem),
    /// A call that failed, with the text for the model, and the problem for the log.
    Failed(String, Option<Problem>),
    /// A call that waits for its person, with the answer that makes the client send it again.
    Waiting(Node),
}

impl Stop {
    fn protocol(status: StatusCode, code: &str, text: impl Into<String>) -> Self {
        Self::Protocol(
            status,
            object! { "code" => Node::Number(code.into()), "message" => text.into() },
        )
    }

    /// A request that is no valid request of the protocol.
    fn invalid(code: &str, text: impl Into<String>) -> Self {
        Self::protocol(StatusCode::BAD_REQUEST, code, text)
    }

    fn failed(text: impl Into<String>) -> Self {
        Self::Failed(text.into(), None)
    }
}

/// The MCP endpoint of a site at [`PATH`] ([`Site::endpoint`]).
pub struct Endpoint {
    name: String,
    origin: String,
    tools: Vec<Tool>,
    servers: Servers,
    /// The list of each server, with the time at which the site reads it again.
    lists: Vec<Mutex<(Instant, Arc<List>)>>,
    log: Box<dyn Fn(fmt::Arguments<'_>) + Send + Sync>,
    calls: Semaphore,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("tools", &self.tools)
            .finish_non_exhaustive()
    }
}

impl Site {
    /// The MCP endpoint with the tools of the file, or `None` for a file with no tool. `fetch` calls the servers of the file. Its
    /// [`egress`](Fetch::egress) is `Any` only when the operator of the site is also the one of the host. `credential` gives the
    /// credential of the server of a name for each call, or `None` for a server with no credential. `log` gets each failure of
    /// a server.
    pub fn endpoint(
        &self,
        mut fetch: Fetch<Dialer>,
        credential: impl Fn(&str) -> io::Result<Option<String>> + Send + Sync + 'static,
        log: impl Fn(fmt::Arguments<'_>) + Send + Sync + 'static,
    ) -> Option<Endpoint> {
        fetch.timeout = ANSWER;
        (!self.tools.is_empty()).then(|| Endpoint {
            name: self.name.clone(),
            origin: self.origin.clone(),
            tools: self.tools.clone(),
            servers: Servers {
                all: self.servers.clone(),
                fetch,
                credential: Box::new(credential),
            },
            lists: self
                .servers
                .iter()
                .map(|_| Mutex::new((Instant::now(), Arc::default())))
                .collect(),
            log: Box::new(log),
            calls: Semaphore::new(CALLS_MAX),
        })
    }
}

impl Endpoint {
    /// Reads the list of each server one time, so the log shows at the start of the site what does not work.
    pub async fn check(&self) {
        for at in 0..self.lists.len() {
            self.list(at).await;
        }
    }

    /// The answer to `request`, which `routes` check.
    pub async fn serve<S: Store + Journal + Clone>(
        &self,
        routes: &Routes<S>,
        request: &Request<Vec<u8>>,
    ) -> Response<Vec<u8>> {
        if request.method() != Method::POST {
            let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
            response.headers_mut().insert(ALLOW, HeaderValue::from_static("POST"));
            return response;
        }
        let body = match machine_json(request, BACKEND_BYTES_MAX) {
            Ok(body) => body,
            Err(refusal) => return Problem::from(refusal).response(routes.site()),
        };
        let (id, answer) = match Node::parse(body, &MESSAGE) {
            Ok(mut message) => match message.take("id") {
                // A notification has no answer, and no effect here.
                None if message.get("method").is_some() => return empty(StatusCode::ACCEPTED),
                id => (id, Box::pin(self.answer(routes, request, message)).await),
            },
            Err(_) => (None, Err(Stop::invalid(PARSE_ERROR, "the body is no JSON"))),
        };
        let (status, name, mut value, problem) = match answer {
            Ok(result) | Err(Stop::Waiting(result)) => (StatusCode::OK, "result", result, None),
            Err(Stop::Failed(text, problem)) => {
                let content = vec![object! { "type" => "text", "text" => text }];
                let failed = object! { "resultType" => "complete", "content" => content, "isError" => true };
                (StatusCode::OK, "result", failed, problem)
            }
            Err(Stop::Protocol(status, error)) => (status, "error", error, None),
            Err(Stop::Http(problem)) => return problem.response(routes.site()),
        };
        if name == "result"
            && let Node::Object(result) = &mut value
        {
            result.push(("_meta".into(), object! { SERVER => info(&self.name) }));
        }
        let message = object! { "jsonrpc" => "2.0", "id" => id.unwrap_or(Node::Null), name => value };
        let mut response = json(message.to_string().into_bytes());
        *response.status_mut() = status;
        if let Some(problem) = problem {
            // The host logs the problem of each response.
            response.extensions_mut().insert(problem);
        }
        response
    }

    async fn answer<S: Store + Journal + Clone>(
        &self,
        routes: &Routes<S>,
        request: &Request<Vec<u8>>,
        mut message: Node,
    ) -> Result<Node, Stop> {
        let params = message.take("params").unwrap_or(Node::Null);
        let Some(method) = message.get("method").and_then(Node::text) else {
            return Err(Stop::invalid(INVALID_REQUEST, "the body is no request of JSON-RPC"));
        };
        // `initialize`, the first request of each earlier revision, has its version in another place.
        let meta = params.get("_meta");
        let version = meta
            .and_then(|meta| meta.get(VERSION))
            .or_else(|| params.get("protocolVersion"));
        let version = version.and_then(Node::text).unwrap_or_default();
        if version != REVISION {
            let text = format!("this site has only the revision {REVISION} of MCP");
            let data = object! { "supported" => vec![Node::from(REVISION)], "requested" => version };
            let code = Node::Number(UNSUPPORTED_VERSION.into());
            let error = object! { "code" => code, "message" => text, "data" => data };
            return Err(Stop::Protocol(StatusCode::BAD_REQUEST, error));
        }
        let Some(capabilities) = meta.and_then(|meta| meta.get(CAPABILITIES)) else {
            return Err(Stop::invalid(
                INVALID_PARAMS,
                format!("`_meta` has no `{CAPABILITIES}`"),
            ));
        };
        let tool = params
            .get("name")
            .and_then(Node::text)
            .filter(|_| method == "tools/call");
        for (name, value) in [
            ("mcp-protocol-version", Some(version)),
            ("mcp-method", Some(method)),
            ("mcp-name", tool),
        ] {
            let same = |value: &str| request.headers().get(name).is_some_and(|field| *field == *value);
            if !value.is_none_or(same) {
                return Err(Stop::invalid(
                    HEADER_MISMATCH,
                    format!("the field {name} is not the one of the body"),
                ));
            }
        }
        match method {
            "server/discover" => {
                self.held(routes, request).await?;
                Ok(object! {
                    "resultType" => "complete",
                    "supportedVersions" => vec![Node::from(REVISION)],
                    "capabilities" => object! { "tools" => object! {} },
                    "instructions" => INSTRUCTIONS,
                    "ttlMs" => LISTED.as_secs() * 1000,
                    "cacheScope" => "private",
                })
            }
            "tools/list" => {
                let mut tools = Vec::new();
                for (tool, held) in self.tools.iter().zip(self.held(routes, request).await?) {
                    if held && let Some(definition) = self.definition(tool).await {
                        tools.push(definition);
                    }
                }
                Ok(object! {
                    "resultType" => "complete",
                    "tools" => tools,
                    "ttlMs" => LISTED.as_secs() * 1000,
                    "cacheScope" => "private",
                })
            }
            "tools/call" => {
                let opens = capabilities.get("elicitation").and_then(|modes| modes.get("url"));
                self.call(routes, request, opens.is_some(), params).await
            }
            _ => Err(Stop::protocol(
                StatusCode::NOT_FOUND,
                METHOD_NOT_FOUND,
                format!("this site has no method {method}"),
            )),
        }
    }

    /// Whether the agent of `request` can use each tool now.
    async fn held<S: Store + Journal + Clone>(
        &self,
        routes: &Routes<S>,
        request: &Request<Vec<u8>>,
    ) -> Result<Vec<bool>, Stop> {
        let mut permissions = Vec::new();
        for tool in &self.tools {
            if !permissions.contains(&tool.permission()) {
                permissions.push(tool.permission());
            }
        }
        let held = routes.agent_permissions(request, &permissions).await;
        let held = held.map_err(Stop::Http)?;
        let held = |tool: &Tool| {
            permissions
                .iter()
                .zip(&held)
                .any(|(one, held)| *held && *one == tool.permission())
        };
        Ok(self.tools.iter().map(held).collect())
    }

    /// The definition of `tool` for its agents, or `None` while its server does not have the one that the operator accepted.
    async fn definition(&self, tool: &Tool) -> Option<Node> {
        match &tool.source {
            Source::Site(definition) => Some(definition.clone()),
            Source::Server { at, name, digest } => {
                let mut definition = Tool::found(name, digest, &*self.list(*at).await).ok()?.clone();
                if let Node::Object(members) = &mut definition {
                    let name = members.iter_mut().find(|(member, _)| member == "name");
                    name.into_iter().for_each(|(_, name)| *name = (*tool.name).into());
                }
                Some(definition)
            }
        }
    }

    /// The tools of the server `at`, from a list that is not older than [`LISTED`]. Each new list writes to the log why a tool of
    /// the file does not work.
    async fn list(&self, at: usize) -> Arc<List> {
        let mut list = self.lists[at].lock().await;
        if list.0 <= Instant::now() {
            let server = &self.servers.all[at].0;
            let (time, new) = match self.servers.read(at).await {
                Ok(new) => {
                    let new: List = new.into_iter().map(accepted).collect();
                    for tool in &self.tools {
                        if let Source::Server { at: own, name, digest } = &tool.source
                            && *own == at
                            && let Err(cause) = Tool::found(name, digest, &new)
                        {
                            (self.log)(format_args!("{server}: the tool {} does not work: {cause}", tool.name));
                        }
                    }
                    (LISTED, new)
                }
                Err(cause) => {
                    (self.log)(format_args!("{server}: no tool works, because its list gave {cause}"));
                    (LISTING, List::new())
                }
            };
            *list = (Instant::now() + time, Arc::new(new));
        }
        Arc::clone(&list.1)
    }

    /// Runs one call: the check of the agent, the decision of its person, one commit, and then the server.
    async fn call<S: Store + Journal + Clone>(
        &self,
        routes: &Routes<S>,
        request: &Request<Vec<u8>>,
        opens: bool,
        mut params: Node,
    ) -> Result<Node, Stop> {
        let name = params.get("name").and_then(Node::text).unwrap_or_default();
        let Some(tool) = self.tools.iter().find(|tool| tool.name == name) else {
            self.held(routes, request).await?;
            return Err(Stop::protocol(
                StatusCode::OK,
                INVALID_PARAMS,
                format!("this site has no tool {name}"),
            ));
        };
        let scope = routes.agent_limited(request, &[tool.permission()]).await;
        let mut scope = scope.map_err(|problem| self.refused(problem))?;
        let arguments = params.take("arguments").unwrap_or(object! {});
        let (operation, arguments) = tool.operation(arguments).map_err(Stop::failed)?;
        let id = match params.take("requestState") {
            None => OperationId::random(&mut system()),
            Some(state) => {
                let answer = params.get("inputResponses").and_then(|answers| answers.get("approval"));
                let action = answer.and_then(|answer| answer.get("action")).and_then(Node::text);
                if matches!(action, Some("decline" | "cancel")) {
                    return Err(Stop::failed("The person did not open the approval page. Nothing ran."));
                }
                let title = tool.operation.title();
                self.decided(routes, state.text().unwrap_or_default(), title).await?
            }
        };
        if self.definition(tool).await.is_none() {
            return Err(Stop::failed(
                "This tool does not work now, and the log of the site says why to its operator. Nothing ran.",
            ));
        }
        // Before the commit, so a call that finds no place pays nothing.
        let Ok(_place) = self.calls.try_acquire() else {
            return Err(Stop::failed(BUSY));
        };
        let receipt = match routes.auth().execute(&mut scope, &id, &operation).await {
            Ok(receipt) => receipt,
            Err(auth::Error::Waiting(waiting)) => return Err(self.ask(&waiting, tool.operation.title(), opens)),
            Err(error) => return Err(self.refused(error.into())),
        };
        let (at, name) = match &tool.source {
            Source::Site(_) => return Ok(self.done(tool.operation.title(), &id)),
            Source::Server { at, name, .. } if receipt.is_first() => (*at, name),
            Source::Server { .. } => {
                return Err(Stop::failed(
                    "The site accepted this call one time before, so it does not run again, and its outcome is not known here. \
                     Look at the current state before another call.",
                ));
            }
        };
        let params = object! { "name" => &**name, "arguments" => arguments };
        let failed = |error: String| {
            Stop::failed(format!(
                "The server of this tool gave {error}. The call can have run, so look at the current state before another call."
            ))
        };
        let answer = self.servers.ask(at, "tools/call", params).await.map_err(|error| {
            (self.log)(format_args!(
                "{}: a call of {} gave {error}",
                self.servers.all[at].0, tool.name
            ));
            failed(error)
        })?;
        // The error of a server can name a person, so the log does not have it.
        let mut result = answer.map_err(failed)?;
        drop(result.take("_meta"));
        Ok(result)
    }

    /// The answer of a tool of the site itself: the operation `title` has its one record under `id`. A second call with this
    /// identity gives the same answer.
    fn done(&self, title: &str, id: &OperationId) -> Node {
        let mut text = [0; 86];
        let id = Url
            .encode(id.as_bytes(), &mut text)
            .expect("an identity has 64 bytes at most");
        let id = String::from_utf8_lossy(id);
        let text = format!("{title}: done. {} has the record {id}.", self.name);
        object! {
            "resultType" => "complete",
            "content" => vec![object! { "type" => "text", "text" => text }],
            "structuredContent" => object! { "operation" => &*id },
        }
    }

    /// Waits for one turn until the owner decides on the operation `title` of `state`, and gives its identity: `state` with no
    /// number of the turn. So each copy of a call with one approval is one operation.
    async fn decided<S: Store + Journal + Clone>(
        &self,
        routes: &Routes<S>,
        state: &str,
        title: &str,
    ) -> Result<OperationId, Stop> {
        let (operation, turn) = state.rsplit_once('.').unwrap_or_default();
        let instance = InstanceId::parse(operation.split_once('.').unwrap_or_default().0);
        let (Ok(instance), Ok(turn), Ok(id)) = (instance, turn.parse(), OperationId::new(operation.as_bytes())) else {
            return Err(Stop::invalid(INVALID_PARAMS, "`requestState` is not one of this site"));
        };
        let wait = if turn < TURNS {
            DECISION_WAIT_MAX
        } else {
            Duration::ZERO
        };
        // The client calls again at once.
        let again = |turn: u8| {
            let state = format!("{operation}.{turn}");
            Err(Stop::Waiting(
                object! { "resultType" => "input_required", "requestState" => state },
            ))
        };
        let start = Instant::now();
        match routes.approval_status(&instance, wait).await {
            Ok(Status::Approved) if start.elapsed() < SHORT => Ok(id),
            Ok(Status::Approved) => again(turn),
            Ok(Status::Denied(reason)) => Err(Stop::failed(denied(reason.as_deref()))),
            Ok(Status::Pending) if start.elapsed() >= DECISION_WAIT_MAX => again(turn.saturating_add(1)),
            // This was the last turn, or too many others wait.
            Ok(Status::Pending) => {
                let page = format!("{}?instance={}", routes.auth().approval_page(), instance.text());
                Err(later(title, &page))
            }
            // An instance that is not there can have run. Then the commit finds its operation.
            Err(auth::Error::Approval(approval::Error::Instance)) => Ok(id),
            Err(auth::Error::Approval(approval::Error::Expired)) => {
                Err(Stop::failed("The person did not decide in time. Nothing ran."))
            }
            Err(error) => Err(self.refused(error.into())),
        }
    }

    /// The answer to a call of the operation `title` that needs an approval. A client that `opens` addresses shows the page to
    /// its person. Each other one gives the address to its model.
    fn ask(&self, waiting: &Waiting, title: &str, opens: bool) -> Stop {
        let page = &*waiting.page;
        if !opens {
            return later(title, page);
        }
        let message = format!("“{title}” at {} needs your approval.", self.name);
        let params = object! { "mode" => "url", "url" => page, "message" => message };
        let asked = object! { "method" => "elicitation/create", "params" => params };
        Stop::Waiting(object! {
            "resultType" => "input_required",
            "inputRequests" => object! { "approval" => asked },
            "requestState" => format!("{}.{}.0", waiting.instance.text(), waiting.expires.as_secs()),
        })
    }

    /// The refusal of a call, in words for a model.
    fn refused(&self, problem: Problem) -> Stop {
        let text = match problem.kind() {
            ProblemKind::Unauthorized { .. } => return Stop::Http(problem),
            ProblemKind::Caused(_, Cause::BudgetSpent) => "This call is over the budget of this agent. Nothing ran.",
            ProblemKind::Caused(Recovery::Refuse, Cause::ApprovalDenied) => {
                return Stop::Failed(denied(problem.reason()), Some(problem));
            }
            ProblemKind::Caused(_, Cause::ApprovalDenied | Cause::ApprovalsFull) => {
                let text = "The person who owns this agent denied a call a moment ago, or too many calls wait for them. Nothing \
                            ran. Call this tool again in some minutes.";
                return Stop::Failed(text.into(), Some(problem));
            }
            ProblemKind::Recovery(Recovery::Wait | Recovery::Restart) => {
                return Stop::Failed(BUSY.into(), Some(problem));
            }
            ProblemKind::Recovery(Recovery::Lookup) => {
                let text = "The outcome of this call is unknown. Look at the current state before another call.";
                return Stop::Failed(text.into(), Some(problem));
            }
            _ => "This agent has no access to this tool. Nothing ran.",
        };
        let text = format!("{text} The person who owns it can change that at {}", self.origin);
        Stop::Failed(text, Some(problem))
    }
}

/// The refusal of a call that its person denied, with their reason.
fn denied(reason: Option<&str>) -> String {
    let reason = reason.map_or_else(String::new, |reason| format!(" They say: “{reason}”"));
    format!("The person who owns this agent denied it. Nothing ran.{reason}")
}

/// The answer to a call of the operation `title` whose approval on `page` can come after the end of the call.
fn later(title: &str, page: &str) -> Stop {
    Stop::failed(format!(
        "“{title}” needs the approval of the person who owns this agent. Nothing ran. Show them this address: {page}\n\
         In the 5 minutes after the approval, call this tool again with the same arguments."
    ))
}

/// The refusal of a call that the site has no room for.
const BUSY: &str = "The site cannot serve this call now. Nothing ran. Call this tool again in some seconds.";

/// A response with no body.
fn empty(status: StatusCode) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    response
}
