//! Typed operations: the types of operation that an application declares once, as data, and the operations of
//! approval requests.
//!
//! A [`Type`] has an identifier, a version, a title, and at most [`FIELDS_MAX`] ordered [`Field`]s. Each field has a
//! name, a label, and a [`FieldKind`] from a closed set, because the card that renders it is trusted code. The title and
//! each label pass the [text check](crate::text::check). The display descriptor of a type is the canonical CBOR form of
//! its title, its fields, and its cost field ([`Type::descriptor`]). Its digest is the SHA-256 of that form, so a
//! changed label is a changed descriptor. A second language is a second descriptor, with its own digest.
//!
//! An [`Operation`] is a type and one value of each field, which [`Operation::new`] checks against its kind. Its
//! canonical form `["rsauthnz.operation.1", type, version, descriptor digest, [values in field order]]`
//! ([`Operation::form`]) is the operation of an approval request, so the challenge of the request covers it.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::ToString as _;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use crate::cbor::{self, Value};
use crate::crypto;
use crate::id::{Id, OperationType, Resource, Unit};
use crate::limits::Limits;
use crate::passkey;
use crate::text;

use super::{Error, WAIT_DEFAULT, WAIT_MAX};

/// The most fields of a type.
pub const FIELDS_MAX: usize = 16;

/// The most bytes of the name of a field: an ASCII letter, then ASCII letters, digits, `_`, and `-`.
pub const FIELD_NAME_BYTES_MAX: usize = 32;

/// The most bytes of a label: the title of a type, the label of a field, a label of a choice, and the label of a count.
pub const LABEL_BYTES_MAX: usize = 64;

/// The most labels of a choice.
pub const CHOICES_MAX: usize = 8;

/// The most decimals of an amount. A `u64` has 20 digits.
pub const DECIMALS_MAX: u8 = 18;

/// The largest maximum of a text field, in bytes.
pub const TEXT_BYTES_MAX: usize = 512;

/// The largest maximum of a field of several lines, in bytes. A person reads it before the request ends.
pub const LINES_BYTES_MAX: usize = 4096;

/// The most bytes of the value of an HTTPS field.
pub const HTTPS_BYTES_MAX: usize = 2048;

/// The most bytes of the descriptor of a type ([`Type::descriptor`]).
pub const DESCRIPTOR_BYTES_MAX: usize = 12 * 1024;

/// The most bytes of the canonical form of an operation ([`Operation::form`]). The default [`Limits`] hold each form of
/// an approval with an operation and a descriptor of their largest size.
pub const OPERATION_BYTES_MAX: usize = 8 * 1024;

/// The name of the descriptor form.
const DESCRIPTOR_FORM: &str = "rsauthnz.descriptor.1";

/// The name of the canonical form of an operation.
const FORM: &str = "rsauthnz.operation.1";

/// The kind of a field: the values that it admits, and how the card shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldKind {
    /// A number of the smallest step of `unit`, which has `decimals` decimal places. The card shows 25,000 of
    /// `iso4217:EUR` with 2 decimals as `250.00 EUR`, with the value of the unit as its code.
    Amount {
        /// The unit, and the unit of each budget that the type pays when the field is its cost.
        unit: Id<Unit>,
        /// The decimal places, at most [`DECIMALS_MAX`].
        decimals: u8,
    },
    /// A number of things: the card shows 3 with the label `messages` as `3 messages`.
    Count {
        /// The unit of each budget that the type pays when the field is its cost.
        unit: Id<Unit>,
        /// The label of the things.
        label: Box<str>,
    },
    /// An index into 1 to [`CHOICES_MAX`] labels, which are different. The card shows the label.
    Choice(Box<[Box<str>]>),
    /// An IBAN of ISO 13616 in its electronic form: 15 to 34 capital letters and digits, the two letters of a country,
    /// and two check digits that the mod-97 check of ISO 7064 accepts. The card shows groups of four characters.
    Iban,
    /// An HTTPS URL of at most [`HTTPS_BYTES_MAX`] printable ASCII bytes: `https://`, a domain name in lowercase with an
    /// optional port, and no user information or fragment. The card shows its host in strong text.
    Https,
    /// An identifier of a resource of the application in its text form, `namespace:value`.
    Resource,
    /// A time as seconds since the Unix epoch. The card shows the local time with its zone.
    Time,
    /// A text of at most `max` bytes that passes the [text check](crate::text::check). The card shows it as quoted data,
    /// with a note that the agent wrote it.
    Text {
        /// The most bytes of the text, 1 to [`TEXT_BYTES_MAX`].
        max: u16,
    },
    /// A text of several lines and at most `max` bytes, such as a message. The card shows it as a [`Self::Text`], with each
    /// line break and tab. Each part between them passes the [text check](crate::text::check). White space has at most 3 line
    /// breaks and 80 characters in a row, so no part of the text is out of view below an empty area.
    Lines {
        /// The most bytes of the text, 1 to [`LINES_BYTES_MAX`].
        max: u16,
    },
    /// A content that no person reads on a card, such as a file ([`FieldValue::content`]). The card shows its size and its
    /// SHA-256 digest, and says that it does not show the content.
    Content,
}

impl FieldKind {
    /// The CBOR form of the kind in the descriptor.
    fn form(&self) -> Value<'_> {
        let tag = |name| Value::Text(name);
        Value::Array(match self {
            Self::Amount { unit, decimals } => vec![tag("amount"), unit.to_cbor(), Value::Unsigned((*decimals).into())],
            Self::Count { unit, label } => vec![tag("count"), unit.to_cbor(), Value::Text(label)],
            Self::Choice(labels) => vec![
                tag("choice"),
                Value::Array(labels.iter().map(|label| Value::Text(label)).collect()),
            ],
            Self::Iban => vec![tag("iban")],
            Self::Https => vec![tag("https")],
            Self::Resource => vec![tag("resource")],
            Self::Time => vec![tag("time")],
            Self::Text { max } => vec![tag("text"), Value::Unsigned((*max).into())],
            Self::Lines { max } => vec![tag("lines"), Value::Unsigned((*max).into())],
            Self::Content => vec![tag("content")],
        })
    }

    /// The kind of the descriptor form `value`, or `None` for another form.
    fn parse(value: &Value<'_>) -> Option<Self> {
        let Value::Array(items) = value else {
            return None;
        };
        Some(match items.as_slice() {
            [Value::Text("amount"), unit, Value::Unsigned(decimals)] => Self::Amount {
                unit: Id::from_cbor(unit).ok()?,
                decimals: u8::try_from(*decimals).ok()?,
            },
            [Value::Text("count"), unit, Value::Text(label)] => Self::Count {
                unit: Id::from_cbor(unit).ok()?,
                label: (*label).into(),
            },
            [Value::Text("choice"), Value::Array(labels)] => Self::Choice(
                labels
                    .iter()
                    .map(|label| match label {
                        Value::Text(label) => Some((*label).into()),
                        _ => None,
                    })
                    .collect::<Option<_>>()?,
            ),
            [Value::Text("iban")] => Self::Iban,
            [Value::Text("https")] => Self::Https,
            [Value::Text("resource")] => Self::Resource,
            [Value::Text("time")] => Self::Time,
            [Value::Text("text"), Value::Unsigned(max)] => Self::Text {
                max: u16::try_from(*max).ok()?,
            },
            [Value::Text("lines"), Value::Unsigned(max)] => Self::Lines {
                max: u16::try_from(*max).ok()?,
            },
            [Value::Text("content")] => Self::Content,
            _ => return None,
        })
    }

    /// Refuses a kind out of its bounds.
    fn check(&self) -> Result<(), Declaration> {
        match self {
            Self::Amount { decimals, .. } => (*decimals <= DECIMALS_MAX).ok_or(Declaration::Kind),
            Self::Count { label: text, .. } => label(text),
            Self::Choice(labels) => {
                (1..=CHOICES_MAX).contains(&labels.len()).ok_or(Declaration::Kind)?;
                labels.iter().try_for_each(|text| label(text))?;
                let unique = labels.iter().enumerate().all(|(at, text)| !labels[..at].contains(text));
                unique.ok_or(Declaration::Kind)
            }
            Self::Text { max } => (1..=TEXT_BYTES_MAX)
                .contains(&usize::from(*max))
                .ok_or(Declaration::Kind),
            Self::Lines { max } => (1..=LINES_BYTES_MAX)
                .contains(&usize::from(*max))
                .ok_or(Declaration::Kind),
            Self::Iban | Self::Https | Self::Resource | Self::Time | Self::Content => Ok(()),
        }
    }

    /// Whether the kind admits `value`.
    fn admits(&self, value: &FieldValue) -> bool {
        match (self, value) {
            (Self::Amount { .. } | Self::Count { .. } | Self::Time, FieldValue::Number(_)) => true,
            (Self::Choice(labels), FieldValue::Number(index)) => {
                usize::try_from(*index).is_ok_and(|index| index < labels.len())
            }
            (Self::Iban, FieldValue::Text(text)) => iban(text),
            (Self::Https, FieldValue::Text(text)) => https(text),
            (Self::Resource, FieldValue::Text(text)) => text.parse::<Id<Resource>>().is_ok(),
            (Self::Text { max }, FieldValue::Text(text)) => {
                text.len() <= usize::from(*max) && text::check(text).is_ok()
            }
            (Self::Lines { max }, FieldValue::Text(text)) => text.len() <= usize::from(*max) && lines(text),
            (Self::Content, FieldValue::Text(text)) => content(text),
            _ => false,
        }
    }

    /// Whether a field of the kind can be the cost of its type: an amount or a count.
    const fn costs(&self) -> bool {
        matches!(self, Self::Amount { .. } | Self::Count { .. })
    }

    /// The unit of an amount or a count.
    const fn unit(&self) -> Option<&Id<Unit>> {
        match self {
            Self::Amount { unit, .. } | Self::Count { unit, .. } => Some(unit),
            _ => None,
        }
    }
}

/// A field of a type: its name, which a request uses, its label, which the card shows, its kind, and whether it is optional.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The name: 1 to [`FIELD_NAME_BYTES_MAX`] bytes, an ASCII letter, then ASCII letters, digits, `_`, and `-`.
    pub name: Box<str>,
    /// The label: 1 to [`LABEL_BYTES_MAX`] bytes that pass the [text check](crate::text::check).
    pub label: Box<str>,
    /// The kind.
    pub kind: FieldKind,
    /// Whether an operation can have no value of the field ([`FieldValue::Absent`]).
    pub optional: bool,
}

impl Field {
    /// The field `name` with the label `label` and the kind `kind`, of which each operation has a value. [`Type::new`] checks
    /// it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn new(name: &str, label: &str, kind: FieldKind) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            kind,
            optional: false,
        }
    }

    /// The field, but an operation can have no value of it ([`FieldValue::Absent`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn optional(self) -> Self {
        Self { optional: true, ..self }
    }
}

/// A type of operation that an application declares: its identifier, its version, its title, its fields, and its cost
/// field, with its descriptor and the digest of the descriptor.
///
/// ```
/// use rsauthnz::approval::{self, Field, FieldKind, FieldValue, Operation, Type};
/// use rsauthnz::id::Id;
///
/// let euro = Id::new("iso4217", "EUR")?;
/// let fields = vec![
///     Field::new("amount", "Amount", FieldKind::Amount { unit: euro.clone(), decimals: 2 }),
///     Field::new("payee", "Payee", FieldKind::Iban),
/// ];
/// let payment = Type::new(Id::new("bank", "payment")?, 1, "Payment", fields, Some("amount"))?;
///
/// let payee = |iban: &str| FieldValue::Text(iban.into());
/// let operation = Operation::new(&payment, vec![FieldValue::Number(12_000), payee("DE89370400440532013000")])?;
/// assert_eq!(operation.cost(), Some((&euro, 12_000)));
/// // A wrong check digit of the IBAN refuses, with the index of its field.
/// let wrong = Operation::new(&payment, vec![FieldValue::Number(12_000), payee("DE89370400440532013001")]);
/// assert_eq!(wrong.err(), Some(approval::Error::Value(1)));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Type {
    id: Id<OperationType>,
    version: u64,
    title: Box<str>,
    fields: Box<[Field]>,
    cost: Option<usize>,
    wait: Duration,
    descriptor: Box<[u8]>,
    digest: [u8; 32],
}

/// Two types are equal when an approval of one is an approval of the other. The [wait](Type::with_wait) does not count.
impl PartialEq for Type {
    fn eq(&self, other: &Self) -> bool {
        (&self.id, self.version, &self.descriptor) == (&other.id, other.version, &other.descriptor)
    }
}

impl Eq for Type {}

impl Type {
    /// The type `id` at `version`, with the title `title`, the fields `fields` in their order, and the cost field of the
    /// name `cost`. A type with a cost field pays the budgets of its unit: the cost of an operation of the type is the
    /// value of that field. Give a new version for each change of the fields, the labels, or the cost field.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The text check of each label and one SHA-256 digest.
    ///
    /// # Errors
    ///
    /// [`Declaration::Fields`] for more than [`FIELDS_MAX`] fields. [`Declaration::Name`] for a name that is not of its
    /// form, or that another field has. [`Declaration::Label`] for a title or a label that is empty, longer than
    /// [`LABEL_BYTES_MAX`], or fails the [text check](crate::text::check). [`Declaration::Kind`] for a kind out of its
    /// bounds. [`Declaration::Cost`] if `cost` names no field, an optional field, or a field that is not an amount or a count.
    /// [`Declaration::Size`] for a descriptor longer than [`DESCRIPTOR_BYTES_MAX`].
    pub fn new(
        id: Id<OperationType>,
        version: u64,
        title: &str,
        fields: Vec<Field>,
        cost: Option<&str>,
    ) -> Result<Self, Declaration> {
        (fields.len() <= FIELDS_MAX).ok_or(Declaration::Fields)?;
        label(title)?;
        for (at, field) in fields.iter().enumerate() {
            let unique = !fields[..at].iter().any(|other| other.name == field.name);
            (name_valid(&field.name) && unique).ok_or(Declaration::Name)?;
            label(&field.label)?;
            field.kind.check()?;
        }
        let cost = cost
            .map(|name| {
                let at = fields.iter().position(|field| *field.name == *name);
                // An operation with no cost would pay no budget.
                at.filter(|&at| fields[at].kind.costs() && !fields[at].optional)
                    .ok_or(Declaration::Cost)
            })
            .transpose()?;
        let form = Value::Array(vec![
            Value::Text(DESCRIPTOR_FORM),
            Value::Text(title),
            Value::Array(
                fields
                    .iter()
                    .map(|field| {
                        let mut form = vec![Value::Text(&field.name), Value::Text(&field.label), field.kind.form()];
                        form.extend(field.optional.then_some(Value::Text("optional")));
                        Value::Array(form)
                    })
                    .collect(),
            ),
            cost.map_or(Value::Null, |at| Value::Unsigned(at as u64)),
        ]);
        let descriptor = cbor::encode(&form, Limits::FORM).map_err(|_| Declaration::Size)?;
        (descriptor.len() <= DESCRIPTOR_BYTES_MAX).ok_or(Declaration::Size)?;
        let digest = crypto::sha256(&descriptor);
        Ok(Self {
            id,
            version,
            title: title.into(),
            fields: fields.into_boxed_slice(),
            cost,
            wait: WAIT_DEFAULT,
            descriptor: descriptor.into_boxed_slice(),
            digest,
        })
    }

    /// The type, but a request for an approval of its operation waits for the owner for `wait`, and not for [`WAIT_DEFAULT`].
    /// The end of the grant ends a request earlier. A change of the wait needs no new version.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Declaration::Wait`] for less than one second, or more than [`WAIT_MAX`].
    pub fn with_wait(self, wait: Duration) -> Result<Self, Declaration> {
        (Duration::from_secs(1) <= wait && wait <= WAIT_MAX).ok_or(Declaration::Wait)?;
        Ok(Self { wait, ..self })
    }

    /// The type `id` at `version` of the descriptor `descriptor` of a record, or `None` for bytes that are not the
    /// descriptor of a valid type.
    pub(super) fn parse(id: Id<OperationType>, version: u64, descriptor: &[u8]) -> Option<Self> {
        let value = cbor::decode(descriptor, Limits::default()).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(DESCRIPTOR_FORM),
            Value::Text(title),
            Value::Array(fields),
            cost,
        ] = items.as_slice()
        else {
            return None;
        };
        let fields = fields
            .iter()
            .map(|field| match field {
                Value::Array(items) => match items.as_slice() {
                    // The comparison at the end refuses each other mark.
                    [Value::Text(name), Value::Text(label), kind, optional @ ..] => Some(Field {
                        optional: !optional.is_empty(),
                        ..Field::new(name, label, FieldKind::parse(kind)?)
                    }),
                    _ => None,
                },
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        let cost = match cost {
            Value::Null => None,
            Value::Unsigned(at) => Some(fields.get(usize::try_from(*at).ok()?)?.name.clone()),
            _ => return None,
        };
        let parsed = Self::new(id, version, title, fields, cost.as_deref()).ok()?;
        (*parsed.descriptor == *descriptor).then_some(parsed)
    }

    /// The identifier of the type.
    #[must_use]
    pub const fn id(&self) -> &Id<OperationType> {
        &self.id
    }

    /// The version of the type.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The title of the type, which the card shows above the fields.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The fields of the type, in their order.
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// The cost field of the type, or `None`.
    #[must_use]
    pub fn cost(&self) -> Option<&Field> {
        self.cost.and_then(|at| self.fields.get(at))
    }

    /// The time that a request for an approval of its operation waits for the owner.
    #[must_use]
    pub const fn wait(&self) -> Duration {
        self.wait
    }

    /// The display descriptor: the canonical CBOR form `["rsauthnz.descriptor.1", title, [[name, label, kind], ...],
    /// index of the cost field or null]`. An optional field is `[name, label, kind, "optional"]`. A kind is
    /// `["amount", unit, decimals]`, `["count", unit, label]`, `["choice", [labels]]`, `["iban"]`, `["https"]`,
    /// `["resource"]`, `["time"]`, `["text", max]`, `["lines", max]`, or `["content"]`.
    #[must_use]
    pub fn descriptor(&self) -> &[u8] {
        &self.descriptor
    }

    /// The SHA-256 digest of the descriptor.
    #[must_use]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// The value of a field: a number for an amount, a count, a choice, and a time, and a text for each other kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldValue {
    /// A number.
    Number(u64),
    /// A text.
    Text(Box<str>),
    /// No value, for an [optional](Field::optional) field. The card says so, and a text with no character is another value.
    Absent,
}

impl FieldValue {
    /// The value of a [`FieldKind::Content`] for a content of `bytes` bytes with the SHA-256 digest `digest`: a text with the 64
    /// lowercase hexadecimal digits, `:`, and the number of bytes.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn content(digest: &[u8; 32], bytes: u64) -> Self {
        Self::Text(format!("{}:{bytes}", crypto::digest_hex(digest)).into())
    }
}

/// An operation of a type: one value of each field, in the order of the fields. Its canonical form ([`Self::form`]) is
/// the operation of an approval request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    kind: Type,
    values: Box<[FieldValue]>,
    form: Box<[u8]>,
}

impl Operation {
    /// The operation of the type `kind` with `values`, one for each field in their order. The route that executes an
    /// operation builds it from its own inputs.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The check of each value and one encoding.
    ///
    /// # Errors
    ///
    /// [`Error::Value`] with the index of the first value that is missing, extra, or outside the kind of its field,
    /// such as an IBAN with a wrong check digit, an `http` URL, or a text that fails the [text
    /// check](crate::text::check). [`Error::Form`] for a canonical form longer than [`OPERATION_BYTES_MAX`].
    pub fn new(kind: &Type, values: Vec<FieldValue>) -> Result<Self, Error> {
        let index = |at: usize| Error::Value(u8::try_from(at).unwrap_or(u8::MAX));
        if let Some(at) =
            kind.fields.iter().zip(&values).position(|(field, value)| {
                !(field.kind.admits(value) || field.optional && *value == FieldValue::Absent)
            })
        {
            return Err(index(at));
        }
        (values.len() == kind.fields.len()).ok_or_else(|| index(values.len().min(kind.fields.len())))?;
        let form = Value::Array(vec![
            Value::Text(FORM),
            kind.id.to_cbor(),
            Value::Unsigned(kind.version),
            Value::Bytes(&kind.digest),
            Value::Array(
                values
                    .iter()
                    .map(|value| match value {
                        FieldValue::Number(number) => Value::Unsigned(*number),
                        FieldValue::Text(text) => Value::Text(text),
                        FieldValue::Absent => Value::Null,
                    })
                    .collect(),
            ),
        ]);
        let form = cbor::encode(&form, Limits::default()).map_err(|_| Error::Form)?;
        (form.len() <= OPERATION_BYTES_MAX).ok_or(Error::Form)?;
        Ok(Self {
            kind: kind.clone(),
            values: values.into_boxed_slice(),
            form: form.into_boxed_slice(),
        })
    }

    /// The operation of the canonical form `form`, whose type `declared` gives for its identifier and its version, or
    /// `None` for bytes that are not the form of a valid operation of that type.
    pub(crate) fn parse(form: &[u8], declared: impl FnOnce(Id<OperationType>, u64) -> Option<Type>) -> Option<Self> {
        let value = cbor::decode(form, Limits::default()).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(FORM),
            id,
            Value::Unsigned(version),
            Value::Bytes(digest),
            Value::Array(values),
        ] = items.as_slice()
        else {
            return None;
        };
        let kind = declared(Id::from_cbor(id).ok()?, *version)?;
        (kind.digest == **digest).then_some(())?;
        let values = values
            .iter()
            .map(|value| match value {
                Value::Unsigned(number) => Some(FieldValue::Number(*number)),
                Value::Text(text) => Some(FieldValue::Text((*text).into())),
                Value::Null => Some(FieldValue::Absent),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        let operation = Self::new(&kind, values).ok()?;
        (*operation.form == *form).then_some(operation)
    }

    /// The type of the operation.
    #[must_use]
    pub const fn operation_type(&self) -> &Type {
        &self.kind
    }

    /// The values of the operation, in the order of the fields.
    #[must_use]
    pub fn values(&self) -> &[FieldValue] {
        &self.values
    }

    /// The canonical CBOR form `["rsauthnz.operation.1", type, version, descriptor digest, [values in field order]]`,
    /// with a number as an unsigned integer, a text as a text string, and an absent value as null.
    #[must_use]
    pub fn form(&self) -> &[u8] {
        &self.form
    }

    /// The cost of the operation: the unit of the cost field of its type and its value, or `None` for a type with no
    /// cost field. The route that executes the operation charges it ([`Granted::charge`](crate::authz::Granted::charge)).
    #[must_use]
    pub fn cost(&self) -> Option<(&Id<Unit>, u64)> {
        let at = self.kind.cost?;
        let unit = self.kind.fields.get(at)?.kind.unit()?;
        match self.values.get(at)? {
            FieldValue::Number(cost) => Some((unit, *cost)),
            FieldValue::Text(_) | FieldValue::Absent => None,
        }
    }
}

/// The cause of a refused declaration of a type ([`Type::new`], [`Type::with_wait`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Declaration {
    /// The type has more than [`FIELDS_MAX`] fields.
    Fields,
    /// A name of a field is not of its form, or another field has it.
    Name,
    /// The title or a label is empty, longer than [`LABEL_BYTES_MAX`], or fails the [text check](crate::text::check).
    Label,
    /// A kind is out of its bounds: an amount with more than [`DECIMALS_MAX`] decimals, a choice with no label, more
    /// than [`CHOICES_MAX`] labels, or two equal labels, or a text with a maximum of zero, over [`TEXT_BYTES_MAX`], or over
    /// [`LINES_BYTES_MAX`] for several lines.
    Kind,
    /// The cost names no field, an optional field, or a field that is not an amount or a count.
    Cost,
    /// The descriptor is longer than [`DESCRIPTOR_BYTES_MAX`].
    Size,
    /// The wait is less than one second, or more than [`WAIT_MAX`].
    Wait,
}

impl fmt::Display for Declaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fields => "the type has too many fields",
            Self::Name => "a field name is not valid or is not unique",
            Self::Label => "the title or a label is not valid",
            Self::Kind => "a kind of a field is out of its bounds",
            Self::Cost => "the cost names no amount or count that each operation has",
            Self::Size => "the descriptor is too long",
            Self::Wait => "the wait is less than one second or more than 24 hours",
        })
    }
}

impl core::error::Error for Declaration {}

/// Refuses a title or a label that is empty, longer than [`LABEL_BYTES_MAX`], or fails the text check.
fn label(text: &str) -> Result<(), Declaration> {
    let valid = (1..=LABEL_BYTES_MAX).contains(&text.len()) && text::check(text).is_ok();
    valid.ok_or(Declaration::Label)
}

/// Whether `name` is the name of a field: an ASCII letter, then ASCII letters, digits, `_`, and `-`.
fn name_valid(name: &str) -> bool {
    (1..=FIELD_NAME_BYTES_MAX).contains(&name.len())
        && name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Whether `text` is a text of several lines that a card can show, with no empty area that hides the part after it.
fn lines(text: &str) -> bool {
    let (mut breaks, mut blanks) = (0, 0);
    let gap = text.chars().any(|c| {
        (breaks, blanks) = if c.is_whitespace() {
            (breaks + usize::from(c == '\n'), blanks + 1)
        } else {
            (0, 0)
        };
        breaks > 3 || blanks > 80
    });
    !gap && text.split(['\n', '\t']).all(|part| text::check(part).is_ok())
}

/// Whether `text` is the one form of a content: its digest and its size ([`FieldValue::content`]).
fn content(text: &str) -> bool {
    let hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    text.split_once(':').is_some_and(|(digest, bytes)| {
        let size = bytes.parse::<u64>().is_ok_and(|size| size.to_string() == bytes);
        digest.len() == 64 && digest.bytes().all(hex) && size
    })
}

/// Whether `text` is an IBAN in its electronic form, whose rearranged digits are 1 modulo 97 (ISO 7064 MOD 97-10).
fn iban(text: &str) -> bool {
    let bytes = text.as_bytes();
    let form = (15..=34).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());
    let Some((head, tail)) = bytes.split_at_checked(4).filter(|_| form) else {
        return false;
    };
    let (country, check) = head.split_at(2);
    // Each letter is two digits, A = 10 to Z = 35. The remainder stays below 97, so no step overflows.
    let remainder = tail.iter().chain(head).fold(0_u32, |remainder, &byte| {
        if byte.is_ascii_digit() {
            (remainder * 10 + u32::from(byte - b'0')) % 97
        } else {
            (remainder * 100 + u32::from(byte - b'A') + 10) % 97
        }
    });
    country.iter().all(u8::is_ascii_uppercase) && check.iter().all(u8::is_ascii_digit) && remainder == 1
}

/// Whether `text` is an HTTPS URL that a card can show with its host: at most [`HTTPS_BYTES_MAX`] printable ASCII
/// bytes, `https://`, a domain name in lowercase with an optional port of 1 to 5 digits, and no user information or
/// fragment.
fn https(text: &str) -> bool {
    let printable = text.len() <= HTTPS_BYTES_MAX && text.bytes().all(|byte| byte.is_ascii_graphic());
    let Some(rest) = text
        .strip_prefix("https://")
        .filter(|_| printable && !text.contains('#'))
    else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let (host, port) = authority.split_once(':').unwrap_or((authority, "0"));
    passkey::domain(host) && (1..=5).contains(&port.len()) && port.bytes().all(|byte| byte.is_ascii_digit())
}
