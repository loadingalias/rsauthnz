//! The messages of protocol 3: the encoding of each message of the client, and a bounded reader of the messages of
//! the server.

use crate::Error;

/// The protocol version 3.0 in the StartupMessage.
const VERSION: i32 = 196_608;

/// The bytes of the type and the length that start each message of the server.
pub(crate) const HEADER: usize = 5;

/// Appends one message of the client: its type, its length, and the body that `body` writes.
pub(crate) fn frame(
    out: &mut Vec<u8>,
    kind: u8,
    body: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>,
) -> Result<(), Error> {
    out.push(kind);
    length(out, |out| body(out))
}

/// Appends the StartupMessage, which has no type.
pub(crate) fn startup(out: &mut Vec<u8>, parameters: &[(&str, &str)]) -> Result<(), Error> {
    length(out, |out| {
        out.extend_from_slice(&VERSION.to_be_bytes());
        for (name, value) in parameters {
            text(out, name)?;
            text(out, value)?;
        }
        out.push(0);
        Ok(())
    })
}

/// Appends the length of the body that `body` writes, and the body.
fn length(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>) -> Result<(), Error> {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    body(out)?;
    let length = i32::try_from(out.len() - start).map_err(|_| Error::Request)?;
    out[start..start + 4].copy_from_slice(&length.to_be_bytes());
    Ok(())
}

/// Appends `value` as a C string. Refuses a NUL in it.
pub(crate) fn text(out: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    if value.as_bytes().contains(&0) {
        return Err(Error::Request);
    }
    out.extend_from_slice(value.as_bytes());
    out.push(0);
    Ok(())
}

/// Appends `value` as an Int32 length and its bytes.
pub(crate) fn bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), Error> {
    out.extend_from_slice(&i32::try_from(value.len()).map_err(|_| Error::Request)?.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// A reader of the body of one message of the server. Each read past the end refuses with [`Error::Protocol`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(body: &'a [u8]) -> Self {
        Self(body)
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.0.split_at_checked(count).ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(taken)
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Error> {
        let (&byte, rest) = self.0.split_first().ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(byte)
    }

    pub(crate) fn i16(&mut self) -> Result<i16, Error> {
        Ok(i16::from_be_bytes(self.array()?))
    }

    pub(crate) fn i32(&mut self) -> Result<i32, Error> {
        Ok(i32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (array, rest) = self.0.split_first_chunk::<N>().ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(*array)
    }

    /// A C string, with no NUL.
    pub(crate) fn text(&mut self) -> Result<&'a [u8], Error> {
        let (text, rest) = self.0.split_once(|&byte| byte == 0).ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(text)
    }

    /// The rest of the body.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }

    /// Refuses unless the body ended.
    pub(crate) fn end(self) -> Result<(), Error> {
        self.0.is_empty().then_some(()).ok_or(Error::Protocol)
    }
}
