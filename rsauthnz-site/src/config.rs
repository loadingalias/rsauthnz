//! The reader of the two configuration files: JSON with comments and a last comma. Each refusal names its field.

use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use rsauthnz::id::{Id, IdError, Kind};
use rscodec::json::{self, ErrorKind, Limits, Profile, Slot, Value};

/// The limits of one file. A node of the file can hold 6 levels of nodes.
const LIMITS: Limits = Limits {
    input_bytes_max: 256 * 1024,
    depth_max: 8,
    string_bytes_max: 4 * 1024,
    members_max: 1024,
    elements_max: 1024,
    number_digits_max: 19,
};

/// The open objects and arrays of a file, and the names of each open object.
const SLOTS: usize = 2048;

/// What the text of an identifier must be.
pub(crate) const ID: &str = "an identifier, such as \"shop:order\"";

/// The refusal of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// The field, such as `operations[0].cost`, or the line and the column of a text that is no JSON.
    pub at: String,
    /// What is wrong with it.
    pub cause: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.at, self.cause)
    }
}

impl core::error::Error for Error {}

/// A value of a file, with the text of each string in place of its escapes.
#[derive(Debug)]
enum Node {
    Null,
    Bool(bool),
    Number(u64),
    Text(String),
    List(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl Node {
    /// The value of the reader. The depth of [`LIMITS`] bounds the recursion.
    fn read(mut value: Value<'_, '_, '_>) -> Result<Self, json::Error> {
        let text = |text: json::Str<'_>| {
            let mut decoded = vec![0; text.len()];
            text.decode(&mut decoded).map(str::to_owned)
        };
        Ok(match value.kind()? {
            json::Kind::Null => {
                value.null()?;
                Self::Null
            }
            json::Kind::Bool => Self::Bool(value.bool()?),
            json::Kind::Number => Self::Number(value.number()?.to_u64()?),
            json::Kind::String => Self::Text(text(value.str()?)?),
            json::Kind::Array => {
                let (mut elements, mut list) = (value.elements()?, Vec::new());
                while let Some(element) = elements.next()? {
                    list.push(Self::read(element)?);
                }
                Self::List(list)
            }
            json::Kind::Object => {
                let (mut members, mut fields) = (value.members()?, Vec::new());
                while let Some((name, value)) = members.next()? {
                    fields.push((text(name)?, Self::read(value)?));
                }
                Self::Object(fields)
            }
        })
    }
}

/// A field of a file.
#[derive(Debug)]
pub(crate) struct Field {
    path: String,
    node: Node,
}

impl Field {
    /// The refusal of this field.
    pub(crate) fn error(&self, cause: impl fmt::Display) -> Error {
        Error {
            at: self.path.clone(),
            cause: cause.to_string(),
        }
    }

    fn wrong<T>(self, needed: &str) -> Result<T, Error> {
        Err(self.error(format_args!("it must be {needed}")))
    }

    pub(crate) fn text(self) -> Result<String, Error> {
        match self.node {
            Node::Text(text) => Ok(text),
            _ => self.wrong("a text"),
        }
    }

    pub(crate) fn flag(self) -> Result<bool, Error> {
        match self.node {
            Node::Bool(flag) => Ok(flag),
            _ => self.wrong("true or false"),
        }
    }

    /// A whole number that `T` can hold.
    pub(crate) fn number<T: TryFrom<u64>>(self) -> Result<T, Error> {
        match self.node {
            Node::Number(number) => number.try_into().map_err(|_| self.error("the number is too large")),
            _ => self.wrong("a whole number"),
        }
    }

    /// The value that `parse` gives for the text of the field. `needed` says what a wrong text must be.
    pub(crate) fn parse<T>(self, needed: &str, parse: impl FnOnce(&str) -> Option<T>) -> Result<T, Error> {
        match &self.node {
            Node::Text(text) if let Some(value) = parse(text) => Ok(value),
            _ => self.wrong(needed),
        }
    }

    /// The value of [`Self::parse`], which `holds` accepts. `cause` says why it refuses one.
    pub(crate) fn checked<T>(
        self,
        needed: &str,
        parse: impl FnOnce(&str) -> Option<T>,
        holds: impl FnOnce(&T) -> bool,
        cause: &str,
    ) -> Result<T, Error> {
        let refused = self.error(cause);
        let value = self.parse(needed, parse)?;
        if holds(&value) { Ok(value) } else { Err(refused) }
    }

    /// An identifier, such as `shop:order.place`.
    pub(crate) fn id<K: Kind>(self) -> Result<Id<K>, Error>
    where
        Id<K>: FromStr<Err = IdError>,
    {
        self.parse(ID, |text| text.parse().ok())
    }

    /// A time with its unit, such as `50ms`, `30s`, `5m`, `8h`, or `7d`.
    pub(crate) fn duration(self) -> Result<Duration, Error> {
        self.parse(
            "a time with its unit, such as \"50ms\", \"30s\", \"5m\", \"8h\", or \"7d\"",
            |text| {
                let (number, unit) = text.split_at_checked(text.find(|letter: char| !letter.is_ascii_digit())?)?;
                let unit = match unit {
                    "ms" => Duration::from_millis(1),
                    "s" => Duration::from_secs(1),
                    "m" => Duration::from_mins(1),
                    "h" => Duration::from_hours(1),
                    "d" => Duration::from_hours(24),
                    _ => return None,
                };
                number
                    .parse()
                    .ok()
                    .and_then(|number| unit.checked_mul(number))
                    .filter(|time| !time.is_zero())
            },
        )
    }

    pub(crate) fn list(self) -> Result<Vec<Self>, Error> {
        match self.node {
            Node::List(nodes) => {
                let fields = nodes.into_iter().enumerate();
                let fields = fields.map(|(at, node)| Self {
                    path: format!("{}[{at}]", self.path),
                    node,
                });
                Ok(fields.collect())
            }
            _ => self.wrong("a list"),
        }
    }

    pub(crate) fn object(self) -> Result<Object, Error> {
        match self.node {
            Node::Object(fields) => Ok(Object {
                path: self.path,
                fields,
            }),
            _ => self.wrong("an object"),
        }
    }

    /// The text of the field, for a field whose text selects the form of other fields, or that can be an object.
    pub(crate) fn as_text(&self) -> Option<&str> {
        match &self.node {
            Node::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// An object of a file. Each read takes its field out, so [`Self::done`] finds a field that nobody knows.
#[derive(Debug)]
pub(crate) struct Object {
    path: String,
    fields: Vec<(String, Node)>,
}

impl Object {
    /// The object of the file `text`.
    pub(crate) fn file(text: &str) -> Result<Self, Error> {
        let bytes = plain(text);
        let mut slots = vec![Slot::EMPTY; SLOTS];
        let node = json::read(&bytes, &LIMITS, Profile::Rfc8259, &mut slots, |reader| {
            Node::read(reader.value())
        });
        let node = node.map_err(|error| {
            let before = text.as_bytes().get(..error.offset()).unwrap_or(text.as_bytes());
            let line = before.split(|byte| *byte == b'\n').count();
            let column = before.rsplit(|byte| *byte == b'\n').next().map_or(0, <[u8]>::len);
            let cause = match error.kind() {
                ErrorKind::Duplicate => "the name is there two times",
                ErrorKind::Type | ErrorKind::Range => "a number must be whole and not negative",
                ErrorKind::End => "the file ends too early",
                ErrorKind::Limit(_) | ErrorKind::Scratch => "the file is too large or too deep here",
                _ => "this is no JSON",
            };
            Error {
                at: format!("line {line}, column {}", column.saturating_add(1)),
                cause: cause.into(),
            }
        })?;
        let root = Field {
            path: String::new(),
            node,
        };
        root.object().map_err(|error| Error {
            at: "the file".into(),
            ..error
        })
    }

    /// The path of the field `name`.
    fn path(&self, name: &str) -> String {
        if self.path.is_empty() {
            name.into()
        } else {
            format!("{}.{name}", self.path)
        }
    }

    /// The field `name`, or `None` when it is absent or `null`.
    pub(crate) fn take(&mut self, name: &str) -> Option<Field> {
        let at = self.fields.iter().position(|(field, _)| field == name)?;
        let (_, node) = self.fields.swap_remove(at);
        (!matches!(node, Node::Null)).then(|| Field {
            path: self.path(name),
            node,
        })
    }

    /// Gives the field `name` the text `text`.
    pub(crate) fn put(&mut self, name: &str, text: String) {
        self.fields.retain(|(field, _)| field != name);
        self.fields.push((name.into(), Node::Text(text)));
    }

    /// The field `name`, which must be there.
    pub(crate) fn need(&mut self, name: &str) -> Result<Field, Error> {
        self.take(name).ok_or_else(|| Error {
            at: self.path(name),
            cause: "the field is missing".into(),
        })
    }

    /// The values that `read` gives for the objects of the list `name`, or none when the list is absent.
    pub(crate) fn each<T>(
        &mut self,
        name: &str,
        read: impl Fn(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let list = self.take(name).map_or(Ok(Vec::new()), Field::list)?;
        let values = list.into_iter().map(|item| {
            let mut item = item.object()?;
            let value = read(&mut item)?;
            item.done().map(|()| value)
        });
        values.collect()
    }

    /// The refusal of this object.
    pub(crate) fn error(&self, cause: impl fmt::Display) -> Error {
        Error {
            at: self.path.clone(),
            cause: cause.to_string(),
        }
    }

    /// Each field of the object, for an object whose names are data.
    pub(crate) fn rest(self) -> impl Iterator<Item = (String, Field)> {
        let paths: Vec<_> = self.fields.iter().map(|(name, _)| self.path(name)).collect();
        let fields = self.fields.into_iter().zip(paths);
        fields.map(|((name, node), path)| (name, Field { path, node }))
    }

    /// Refuses a field that no read took.
    pub(crate) fn done(self) -> Result<(), Error> {
        self.fields.first().map_or(Ok(()), |(name, _)| {
            Err(Error {
                at: self.path(name),
                cause: "no field has this name".into(),
            })
        })
    }
}

/// `text` with a space for each byte of a comment, and for each comma after the last value of an object or a list. Each
/// other byte keeps its offset.
fn plain(text: &str) -> Vec<u8> {
    let mut plain = Vec::with_capacity(text.len());
    // The last byte that is no space, and the offset of a comma after a value.
    let (mut rest, mut last, mut comma) = (text.as_bytes(), b'[', None);
    while let Some(&byte) = rest.first() {
        let len = match rest {
            [b'"', ..] => string(rest),
            [b'/', b'/', ..] => rest.iter().position(|byte| *byte == b'\n').unwrap_or(rest.len()),
            [b'/', b'*', ..] => {
                let end = rest.array_windows().skip(2).position(|end| end == b"*/");
                end.map_or(rest.len(), |end| end + 4)
            }
            _ => 1,
        };
        let (token, after) = rest.split_at(len);
        rest = after;
        if byte == b'/' && len > 1 {
            plain.resize(plain.len() + len, b' ');
            continue;
        }
        if !byte.is_ascii_whitespace() {
            if matches!(byte, b']' | b'}')
                && let Some(comma) = comma.and_then(|at: usize| plain.get_mut(at))
            {
                *comma = b' ';
            }
            let after_value = !matches!(last, b'[' | b'{' | b',');
            comma = (byte == b',' && after_value).then_some(plain.len());
            last = byte;
        }
        plain.extend_from_slice(token);
    }
    plain
}

/// The length of the string at the start of `text`, or of all of `text` for a string with no end.
fn string(text: &[u8]) -> usize {
    let mut at = 1;
    while let Some(byte) = text.get(at) {
        at += match byte {
            b'"' => return at + 1,
            b'\\' => 2,
            _ => 1,
        };
    }
    text.len()
}
