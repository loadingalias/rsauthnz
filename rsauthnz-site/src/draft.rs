//! The first site file before an MCP server, made from the list of its tools. The operator reads it and changes it.

use core::fmt::Write as _;

use rsauthnz::approval::{CHOICES_MAX, FIELD_NAME_BYTES_MAX, FIELDS_MAX, LABEL_BYTES_MAX, TEXT_BYTES_MAX};
use rsauthnz::text;

use crate::json::Node;
use crate::mcp::{accepted, in_fields, named};

/// The most characters in a line of a comment.
const LINE_MAX: usize = 110;

/// The site file with each of `tools`, the tools of the server `server` at `address`.
pub(crate) fn file(server: &str, address: &str, tools: &[Node]) -> String {
    let (mut operations, mut lines) = (String::new(), String::new());
    for tool in tools {
        let name = tool.get("name").and_then(Node::text).unwrap_or_default();
        if !named(name) || in_fields(tool) {
            comment(
                &mut operations,
                4,
                &format!("This tool cannot stand behind a site: {name:?}"),
            );
            continue;
        }
        let hint = tool.get("annotations").and_then(|hints| hints.get("readOnlyHint"));
        let action = if hint == Some(&Node::Bool(true)) {
            "read"
        } else {
            "write"
        };
        let (fields, forms, rest) = arguments(tool.get("inputSchema"));
        comment(
            &mut operations,
            4,
            tool.get("description").and_then(Node::text).unwrap_or_default(),
        );
        if !rest.is_empty() {
            comment(
                &mut operations,
                4,
                &format!("This site refuses the arguments {}.", rest.join(", ")),
            );
        }
        let title = label(tool.get("title"), name);
        writeln!(
            operations,
            "    {{ \"type\": \"{server}:{name}\", \"title\": {title}, \"fields\": [{fields}] }},"
        )
        .expect(WRITES);
        let (digest, _) = accepted(tool.clone());
        writeln!(
            lines,
            "    {{\n      \"name\": \"{name}\", \"server\": \"{server}\", \"operation\": \"{server}:{name}\",\n      \
             \"action\": \"{server}:{action}\", \"resource\": \"{server}:all\",{forms}\n      \
             \"digest\": \"{digest}\",\n    }},"
        )
        .expect(WRITES);
    }
    format!(
        include_str!("../www/tools.jsonc"),
        address = Node::from(address),
        server = server,
        operations = operations,
        lines = lines,
    )
}

/// What a write to a string gives.
const WRITES: &str = "a string takes each text";

/// The lines of the fields for the arguments of `schema`, the line with the form of each one that is no text, and the names
/// of the arguments that no field can have. The necessary arguments come first.
fn arguments(schema: Option<&Node>) -> (String, String, Vec<String>) {
    let (mut fields, mut forms, mut rest) = (String::new(), Vec::new(), Vec::new());
    let Some(Node::Object(properties)) = schema.and_then(|schema| schema.get("properties")) else {
        return (fields, String::new(), rest);
    };
    let required = schema.and_then(|schema| schema.get("required"));
    let required = |name: &str| matches!(required, Some(Node::List(list)) if list.contains(&name.into()));
    let (first, last): (Vec<_>, Vec<_>) = properties.iter().partition(|(name, _)| required(name));
    for (at, (name, schema)) in first.into_iter().chain(last).enumerate() {
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
        let valid = name.len() <= FIELD_NAME_BYTES_MAX && name.bytes().all(plain);
        if at >= FIELDS_MAX || !valid || !name.starts_with(|first: char| first.is_ascii_alphabetic()) {
            rest.push(format!("{name:?}"));
            continue;
        }
        let text = required(name) && schema.get("type").and_then(Node::text) == Some("string");
        let kind = match schema.get("enum") {
            Some(Node::List(choices))
                if text
                    && (1..=CHOICES_MAX).contains(&choices.len())
                    && choices.iter().all(|choice| choice.text().is_some_and(shown)) =>
            {
                format!("\"choice\", \"choices\": {}", Node::List(choices.clone()))
            }
            _ => format!("\"text\", \"max\": {TEXT_BYTES_MAX}"),
        };
        let label = label(schema.get("title"), name);
        // The model reads all of it, so the operator does too.
        let mut schema = schema.clone();
        let description = schema.take("description");
        comment(
            &mut fields,
            6,
            description.as_ref().and_then(Node::text).unwrap_or_default(),
        );
        if ["properties", "items", "anyOf", "oneOf", "allOf"]
            .iter()
            .any(|part| schema.get(part).is_some())
        {
            comment(&mut fields, 6, &schema.to_string());
        }
        writeln!(
            fields,
            "      {{ \"name\": \"{name}\", \"label\": {label}, \"kind\": {kind} }},"
        )
        .expect(WRITES);
        if !text {
            forms.push(format!("\"{name}\": \"json\""));
        }
    }
    let forms = match forms.join(", ") {
        forms if forms.is_empty() => forms,
        forms => format!("\n      \"fields\": {{ {forms} }},"),
    };
    let fields = if fields.is_empty() {
        fields
    } else {
        format!("\n{fields}    ")
    };
    (fields, forms, rest)
}

/// Whether a card can show `label`.
fn shown(label: &str) -> bool {
    (1..=LABEL_BYTES_MAX).contains(&label.len()) && text::check(label).is_ok()
}

/// The label of the server when a card can show it, or else the words of `name`: `Pull number` for `pullNumber` and for
/// `pull_number`.
fn label(title: Option<&Node>, name: &str) -> Node {
    if let Some(title) = title.and_then(Node::text).filter(|title| shown(title)) {
        return title.into();
    }
    let mut words = String::new();
    for letter in name.chars() {
        let small = words.ends_with(|last: char| last.is_ascii_lowercase() || last.is_ascii_digit());
        match letter {
            '_' | '-' | '.' => words.push(' '),
            'A'..='Z' if small => words.extend([' ', letter.to_ascii_lowercase()]),
            _ if words.trim_start().is_empty() => words.push(letter.to_ascii_uppercase()),
            _ => words.push(letter),
        }
    }
    let mut words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    words.truncate(LABEL_BYTES_MAX);
    words.into()
}

/// Writes `text` as a comment with `indent` spaces before it. A character that no page shows is there with its number, so a
/// hidden instruction for a model is visible.
fn comment(file: &mut String, indent: usize, text: &str) {
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let mut column = usize::MAX;
        for word in line.split(' ') {
            if column.saturating_add(word.len()) > LINE_MAX {
                let end = if column == usize::MAX { "" } else { "\n" };
                write!(file, "{end}{:indent$}//", "").expect(WRITES);
                column = 0;
            }
            file.push(' ');
            column = column.saturating_add(word.len() + 1);
            if text::check(word).is_ok() {
                file.push_str(word);
                continue;
            }
            for letter in word.chars() {
                match text::check(letter.encode_utf8(&mut [0; 4])) {
                    Ok(()) => file.push(letter),
                    Err(_) => write!(file, "<U+{:04X}>", u32::from(letter)).expect(WRITES),
                }
            }
        }
        file.push('\n');
    }
}
