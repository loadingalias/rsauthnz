//! The values of a query: its parameters, and the rows of its result, each in the binary format of PostgreSQL.

use core::ops::Range;

use crate::{Error, Limits, error::Bound, message::Reader};

/// The most parameters of one query: the count of the protocol is an Int16.
pub const PARAMETERS_MAX: usize = 65_535;

/// The type of a value: the OID of its type at the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Type(pub u32);

impl Type {
    /// `bool`.
    pub const BOOL: Self = Self(16);
    /// `bytea`.
    pub const BYTEA: Self = Self(17);
    /// `int8`, also `bigint`.
    pub const INT8: Self = Self(20);
    /// `int2`, also `smallint`.
    pub const INT2: Self = Self(21);
    /// `int4`, also `integer`.
    pub const INT4: Self = Self(23);
    /// `text`.
    pub const TEXT: Self = Self(25);
    /// `varchar`.
    pub const VARCHAR: Self = Self(1043);
}

/// A parameter of a query, `$1` for the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Param<'a> {
    /// NULL of this type.
    Null(Type),
    /// A `bool`.
    Bool(bool),
    /// An `int2`.
    I16(i16),
    /// An `int4`.
    I32(i32),
    /// An `int8`.
    I64(i64),
    /// A `bytea`.
    Bytes(&'a [u8]),
    /// A `text`.
    Text(&'a str),
}

impl Param<'_> {
    pub(crate) const fn kind(&self) -> Type {
        match self {
            Self::Null(kind) => *kind,
            Self::Bool(_) => Type::BOOL,
            Self::I16(_) => Type::INT2,
            Self::I32(_) => Type::INT4,
            Self::I64(_) => Type::INT8,
            Self::Bytes(_) => Type::BYTEA,
            Self::Text(_) => Type::TEXT,
        }
    }

    /// Appends the value: its Int32 length, -1 for NULL, and its binary format.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Null(_) => out.extend_from_slice(&(-1_i32).to_be_bytes()),
            Self::Bool(value) => crate::message::bytes(out, &[u8::from(*value)])?,
            Self::I16(value) => crate::message::bytes(out, &value.to_be_bytes())?,
            Self::I32(value) => crate::message::bytes(out, &value.to_be_bytes())?,
            Self::I64(value) => crate::message::bytes(out, &value.to_be_bytes())?,
            Self::Bytes(value) => crate::message::bytes(out, value)?,
            Self::Text(value) => crate::message::bytes(out, value.as_bytes())?,
        }
        Ok(())
    }
}

/// A value that a column decodes into. A type decodes only from the types of its column that hold it exactly.
pub trait Decode<'a>: Sized {
    /// The value of a column of type `kind` with `bytes` in the binary format, or `None` for NULL. Gives `None` when
    /// the type differs, the bytes do not fit it, or the column is NULL and the type has no NULL.
    fn decode(kind: Type, bytes: Option<&'a [u8]>) -> Option<Self>;
}

impl<'a, T: Decode<'a>> Decode<'a> for Option<T> {
    fn decode(kind: Type, bytes: Option<&'a [u8]>) -> Option<Self> {
        match bytes {
            None => Some(None),
            Some(_) => T::decode(kind, bytes).map(Some),
        }
    }
}

impl Decode<'_> for bool {
    fn decode(kind: Type, bytes: Option<&[u8]>) -> Option<Self> {
        match (kind, bytes?) {
            (Type::BOOL, [0]) => Some(false),
            (Type::BOOL, [1]) => Some(true),
            _ => None,
        }
    }
}

macro_rules! integer {
    ($($integer:ty = $kind:expr),*) => {$(
        impl Decode<'_> for $integer {
            fn decode(kind: Type, bytes: Option<&[u8]>) -> Option<Self> {
                (kind == $kind).then_some(())?;
                Some(<$integer>::from_be_bytes(bytes?.try_into().ok()?))
            }
        }
    )*};
}

integer!(i16 = Type::INT2, i32 = Type::INT4, i64 = Type::INT8);

impl<'a> Decode<'a> for &'a [u8] {
    fn decode(kind: Type, bytes: Option<&'a [u8]>) -> Option<Self> {
        (kind == Type::BYTEA).then_some(bytes?)
    }
}

impl<'a> Decode<'a> for &'a str {
    fn decode(kind: Type, bytes: Option<&'a [u8]>) -> Option<Self> {
        matches!(kind, Type::TEXT | Type::VARCHAR).then_some(())?;
        core::str::from_utf8(bytes?).ok()
    }
}

/// The rows of a result, with the type of each column.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rows {
    types: Vec<Type>,
    /// The values of each row, one after another.
    data: Vec<u8>,
    /// The range of each value in `data`, row by row, or `None` for NULL.
    cells: Vec<Option<Range<usize>>>,
    rows: usize,
}

impl Rows {
    /// The count of rows.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.rows
    }

    /// Whether the result has no row.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// The type of each column.
    #[must_use]
    pub fn types(&self) -> &[Type] {
        &self.types
    }

    /// The row at `index`, or `None` after the last.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<Row<'_>> {
        (index < self.rows).then_some(Row { rows: self, index })
    }

    /// Each row in order.
    pub fn iter(&self) -> impl Iterator<Item = Row<'_>> {
        (0..self.rows).map(|index| Row { rows: self, index })
    }

    /// Takes the types of the columns from a RowDescription. Each column must be in the binary format.
    pub(crate) fn describe(&mut self, body: &[u8]) -> Result<(), Error> {
        let mut reader = Reader::new(body);
        let count = usize::try_from(reader.i16()?).map_err(|_| Error::Protocol)?;
        let mut types = Vec::new();
        types
            .try_reserve_exact(count)
            .map_err(|_| Error::Bound(Bound::ResultBytes))?;
        for _ in 0..count {
            reader.text()?;
            reader.take(6)?;
            types.push(Type(reader.u32()?));
            reader.take(6)?;
            if reader.i16()? != 1 {
                return Err(Error::Protocol);
            }
        }
        reader.end()?;
        self.types = types;
        Ok(())
    }

    /// Adds the values of a DataRow, within `limits`.
    pub(crate) fn push(&mut self, body: &[u8], limits: &Limits) -> Result<(), Error> {
        if self.rows >= usize::try_from(limits.rows_max).unwrap_or(usize::MAX) {
            return Err(Error::Bound(Bound::Rows));
        }
        let mut reader = Reader::new(body);
        let count = usize::try_from(reader.i16()?).map_err(|_| Error::Protocol)?;
        if count != self.types.len() {
            return Err(Error::Protocol);
        }
        // The values are at most the body, so the bound holds before any copy.
        let bytes_max = usize::try_from(limits.result_bytes_max).unwrap_or(usize::MAX);
        if self.data.len().saturating_add(body.len()) > bytes_max {
            return Err(Error::Bound(Bound::ResultBytes));
        }
        self.cells
            .try_reserve(count)
            .map_err(|_| Error::Bound(Bound::ResultBytes))?;
        self.data
            .try_reserve(body.len())
            .map_err(|_| Error::Bound(Bound::ResultBytes))?;
        for _ in 0..count {
            let length = reader.i32()?;
            let cell = match length {
                -1 => None,
                _ => {
                    let value = reader.take(usize::try_from(length).map_err(|_| Error::Protocol)?)?;
                    let start = self.data.len();
                    self.data.extend_from_slice(value);
                    Some(start..self.data.len())
                }
            };
            self.cells.push(cell);
        }
        reader.end()?;
        self.rows += 1;
        Ok(())
    }
}

/// One row of [`Rows`].
#[derive(Clone, Copy, Debug)]
pub struct Row<'a> {
    rows: &'a Rows,
    index: usize,
}

impl<'a> Row<'a> {
    /// The value of the column at `column`, the first at 0.
    ///
    /// # Errors
    ///
    /// [`Error::Value`] when the row has no such column, its type differs from `T`, or it is NULL and `T` is not an
    /// `Option`.
    pub fn get<T: Decode<'a>>(&self, column: usize) -> Result<T, Error> {
        let rows = self.rows;
        let kind = *rows.types.get(column).ok_or(Error::Value)?;
        // `index` is below the rows and `column` below the columns, so the sum is below `cells.len()`.
        let cell = rows
            .cells
            .get(self.index * rows.types.len() + column)
            .ok_or(Error::Value)?;
        let bytes = cell.as_ref().map(|range| &rows.data[range.clone()]);
        T::decode(kind, bytes).ok_or(Error::Value)
    }
}
