//! A JSON value in memory: the two files of a site, the messages of MCP, and the definitions of tools.

use core::fmt::{self, Write as _};

use rscodec::json::{self, Limits, Profile, Slot, Value};

/// The most bytes in a line of [`Node::lines`], but for a long text.
const LINE_MAX: usize = 60;

/// A JSON value. The depth of the limits of [`Node::parse`] bounds the recursion of each function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    Null,
    Bool(bool),
    /// The text of a number, so it keeps each digit.
    Number(String),
    Text(String),
    List(Vec<Self>),
    Object(Vec<(String, Self)>),
}

/// An object with these members. Each value has a form of [`Node`].
macro_rules! object {
    ($($name:expr => $value:expr),* $(,)?) => {
        $crate::json::Node::Object(vec![$(($name.into(), $value.into())),*])
    };
}
pub(crate) use object;

impl Node {
    /// The value of the JSON text `text`. An object with one name two times refuses.
    pub(crate) fn parse(text: &[u8], limits: &Limits) -> Result<Self, json::Error> {
        // The reader needs a place for each open value and for each name. A name with its value has 4 bytes at least.
        let places = text.len() / 4 + usize::from(limits.depth_max);
        let mut places = vec![Slot::EMPTY; places];
        json::read(text, limits, Profile::Rfc8259, &mut places, |reader| {
            Self::read(reader.value())
        })
    }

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
            json::Kind::Number => Self::Number(value.number()?.as_str().into()),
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

    /// The member `name` of an object.
    pub(crate) fn get(&self, name: &str) -> Option<&Self> {
        let Self::Object(members) = self else {
            return None;
        };
        let member = members.iter().find(|(member, _)| member == name);
        member.map(|(_, value)| value)
    }

    /// The member `name` of an object, which loses it.
    pub(crate) fn take(&mut self, name: &str) -> Option<Self> {
        let Self::Object(members) = self else {
            return None;
        };
        let at = members.iter().position(|(member, _)| member == name)?;
        Some(members.remove(at).1)
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The JSON text for a person, at the depth `depth`: a list or an object that is too long for a line has each part on its own
    /// line.
    pub(crate) fn lines(&self, depth: usize) -> String {
        let line = self.to_string();
        let (open, parts, close) = match self {
            _ if line.len() <= LINE_MAX => return line,
            Self::List(list) => {
                let parts: Vec<_> = list.iter().map(|value| value.lines(depth + 1)).collect();
                ("[", parts, "]")
            }
            Self::Object(members) => {
                let part = |(name, value): &(String, Self)| {
                    format!("{}: {}", Self::from(name.as_str()), value.lines(depth + 1))
                };
                ("{", members.iter().map(part).collect(), "}")
            }
            _ => return line,
        };
        let end = format!("\n{:1$}", "", 2 * depth);
        format!("{open}{end}  {}{end}{close}", parts.join(&format!(",{end}  ")))
    }

    /// Puts the members of each object in the order of their names.
    pub(crate) fn sort(&mut self) {
        match self {
            Self::List(list) => list.iter_mut().for_each(Self::sort),
            Self::Object(members) => {
                members.sort_by(|(one, _), (other, _)| one.cmp(other));
                members.iter_mut().for_each(|(_, value)| value.sort());
            }
            _ => {}
        }
    }
}

impl From<&str> for Node {
    fn from(text: &str) -> Self {
        Self::Text(text.into())
    }
}

impl From<String> for Node {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<bool> for Node {
    fn from(flag: bool) -> Self {
        Self::Bool(flag)
    }
}

impl From<u64> for Node {
    fn from(number: u64) -> Self {
        Self::Number(number.to_string())
    }
}

impl From<Vec<Self>> for Node {
    fn from(list: Vec<Self>) -> Self {
        Self::List(list)
    }
}

/// The JSON text with no space between its parts.
impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(flag) => flag.fmt(f),
            Self::Number(number) => f.write_str(number),
            Self::Text(text) => quote(text, f),
            Self::List(list) => {
                f.write_char('[')?;
                for (at, value) in list.iter().enumerate() {
                    f.write_str(if at == 0 { "" } else { "," })?;
                    value.fmt(f)?;
                }
                f.write_char(']')
            }
            Self::Object(members) => {
                f.write_char('{')?;
                for (at, (name, value)) in members.iter().enumerate() {
                    f.write_str(if at == 0 { "" } else { "," })?;
                    quote(name, f)?;
                    f.write_char(':')?;
                    value.fmt(f)?;
                }
                f.write_char('}')
            }
        }
    }
}

/// Writes `text` as a JSON string.
fn quote(mut text: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_char('"')?;
    let mut part = [0; 256];
    while !text.is_empty() {
        let done = json::escape(text, &mut part);
        let (written, _) = part.split_at(done.written);
        f.write_str(str::from_utf8(written).map_err(|_| fmt::Error)?)?;
        (_, text) = text.split_at(done.read);
    }
    f.write_char('"')
}
