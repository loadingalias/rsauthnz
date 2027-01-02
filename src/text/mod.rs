//! Text shown to a person: the check that keeps a text of another party from changing what a person sees around it.
//!
//! A page shows text that a party other than the application gives: the `Text` field of a typed operation, the labels
//! of a type, a display name, the name of an agent, the name of a passkey, the name of a CLI, and the verified workload
//! of a hosted agent. [`check`] admits such a text only when each of these is true:
//!
//! - The text is in NFC (Unicode Normalization Form C). The check is exact: a text that the quick check of UAX #15
//!   marks "Maybe" is normalized and compared.
//! - The text holds no character of the general category C (control, format, surrogate, private use, and unassigned,
//!   with the noncharacters), no line separator (U+2028), and no paragraph separator (U+2029). The format characters
//!   hold each bidirectional control.
//! - The text holds no character that a page shows as nothing or as a blank: each code point with the property
//!   `Default_Ignorable_Code_Point`, such as U+3164, and the blank Braille pattern (U+2800). Two texts that look the same
//!   can else have another meaning. The one exception is a variation selector directly after a character that is not
//!   ASCII, because it selects the form of that character, as in "❤️" or in a kanji of a family name.
//! - The text is in the Stream-Safe Text Format of UAX #15: its NFKD form holds no run of more than
//!   [`NON_STARTERS_MAX`] non-starters. A non-starter is a code point with a canonical combining class other than 0,
//!   such as a combining accent. So each later normalization of the text, also NFKC, works in a fixed buffer.
//!
//! The check refuses. It never maps or repairs a text, so the caller gives the text in NFC. The tables of the check are
//! of one Unicode version, [`UNICODE_VERSION`]. A character of a later version is unassigned in them, so it refuses.
//!
//! ```
//! use rsauthnz::text::{self, Error};
//!
//! assert_eq!(text::check("Ana María"), Ok(()));
//! // A right-to-left override reverses the text after it on the page.
//! assert_eq!(text::check("invoice\u{202E}fdp.exe"), Err(Error::Character('\u{202E}')));
//! // "e" and a combining acute accent is "é" in NFD, not in NFC.
//! assert_eq!(text::check("Jose\u{301}"), Err(Error::Nfc));
//! ```

mod tables;

use core::fmt;
use core::str::Chars;

pub use tables::UNICODE_VERSION;

/// The most non-starters in a run of the NFKD form of a text: the bound of the Stream-Safe Text Format of UAX #15. No
/// written language needs a longer run.
pub const NON_STARTERS_MAX: usize = 30;

/// The cause of a refused text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The text holds this character, which a page does not show: a character of the general category C, U+2028, U+2029,
    /// or one that shows nothing or a blank.
    Character(char),
    /// The text is not in NFC.
    Nfc,
    /// The NFKD form of the text holds a run of more than [`NON_STARTERS_MAX`] non-starters.
    NonStarters,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Character(c) => write!(f, "the text holds U+{:04X}, which a page does not show", u32::from(*c)),
            Self::Nfc => f.write_str("the text is not in NFC"),
            Self::NonStarters => write!(f, "the text holds a run of more than {NON_STARTERS_MAX} non-starters"),
        }
    }
}

impl core::error::Error for Error {}

/// Checks a text that a page shows to a person, before any other work on it. The module documentation gives the rules.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). The work is in proportion to the length of the text, and the
/// check allocates nothing.
///
/// # Errors
///
/// [`Error::Character`] refuses a character that a page does not show, and names it. [`Error::Nfc`] refuses a text that
/// is not in NFC, and [`Error::NonStarters`] a text that is not in the Stream-Safe Text Format.
pub fn check(text: &str) -> Result<(), Error> {
    let mut maybe = false;
    let (mut previous_ccc, mut run) = (0, 0);
    // Whether the previous character can have a variation selector.
    let mut selects = false;
    for c in text.chars() {
        let (class, ccc) = properties(u32::from(c));
        let selector =
            matches!(c, '\u{180B}'..='\u{180D}' | '\u{180F}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}');
        match class {
            Class::Refused if selector && selects => {}
            Class::Refused => return Err(Error::Character(c)),
            Class::No => return Err(Error::Nfc),
            Class::Maybe => maybe = true,
            Class::Yes => {}
        }
        selects = !c.is_ascii() && !selector;
        // The quick check of UAX #15: the non-starters of a run are in canonical order.
        if ccc != 0 && previous_ccc > ccc {
            return Err(Error::Nfc);
        }
        previous_ccc = ccc;
        // The Stream-Safe Text Format counts the non-starters of the NFKD form. A starter sets the count to the
        // non-starters at the end of its NFKD form. The generator checks that no NFKD form of a starter starts with a
        // non-starter, but one that is a non-starter.
        let trailing = if ccc == 0 { trailing(u32::from(c)) } else { NON_STARTER };
        if trailing == NON_STARTER {
            run += 1;
            if run > NON_STARTERS_MAX {
                return Err(Error::NonStarters);
            }
        } else {
            run = usize::from(trailing);
        }
    }
    if maybe && !is_nfc(text) {
        return Err(Error::Nfc);
    }
    Ok(())
}

/// The NFC quick check of a code point, or its refusal.
#[derive(Clone, Copy)]
enum Class {
    Yes = 0,
    Maybe = 1,
    No = 2,
    Refused = 3,
}

/// One entry of [`tables::PROPERTIES`]: the first code point of a range (21 bits), its class (2 bits), and its
/// canonical combining class (8 bits).
const fn entry(first: u32, class: Class, ccc: u8) -> u32 {
    first << 11 | (class as u32) << 8 | ccc as u32
}

/// One entry of [`tables::PAIRS`]: a primary composite and its canonical decomposition, 21 bits each.
const fn pair(composite: u32, first: u32, second: u32) -> u64 {
    (composite as u64) << 42 | (first as u64) << 21 | second as u64
}

/// One entry of [`tables::STREAM_SAFE`]: the first code point of a range (21 bits), and the non-starters at the end of
/// the NFKD form of each starter in it, or [`NON_STARTER`] (3 bits).
const fn stream_safe(first: u32, trailing: u8) -> u32 {
    first << 3 | trailing as u32
}

/// The value of [`tables::STREAM_SAFE`] for a starter whose NFKD form is one non-starter, such as U+FF9E.
const NON_STARTER: u8 = 7;

/// The bits of one code point in an entry of [`tables::PAIRS`].
const CODE_POINT: u64 = (1 << 21) - 1;

// The first entry of each table of ranges is U+0000, so a search for a code point finds an entry.
const _: () = assert!(tables::PROPERTIES[0] >> 11 == 0 && tables::STREAM_SAFE[0] >> 3 == 0);

/// The class and the canonical combining class of a code point.
fn properties(cp: u32) -> (Class, u8) {
    let entry = tables::PROPERTIES[tables::PROPERTIES.partition_point(|&entry| entry >> 11 <= cp) - 1];
    let class = match entry >> 8 & 3 {
        0 => Class::Yes,
        1 => Class::Maybe,
        2 => Class::No,
        _ => Class::Refused,
    };
    (class, (entry & 0xFF) as u8)
}

/// The non-starters at the end of the NFKD form of a starter, or [`NON_STARTER`].
fn trailing(cp: u32) -> u8 {
    let entry = tables::STREAM_SAFE[tables::STREAM_SAFE.partition_point(|&entry| entry >> 3 <= cp) - 1];
    (entry & 7) as u8
}

/// The canonical decomposition of a primary composite.
fn decomposition(cp: u32) -> Option<(u32, u32)> {
    let at = tables::PAIRS
        .binary_search_by_key(&u64::from(cp), |&pair| pair >> 42)
        .ok()?;
    let pair = tables::PAIRS[at];
    Some(((pair >> 21 & CODE_POINT) as u32, (pair & CODE_POINT) as u32))
}

// The Hangul syllables and jamo, which compose and decompose by the arithmetic of the Unicode Standard, section 3.12.
const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// The primary composite of two code points.
fn composite(first: u32, second: u32) -> Option<u32> {
    if let (Some(l), Some(v)) = (first.checked_sub(L_BASE), second.checked_sub(V_BASE))
        && l < L_COUNT
        && v < V_COUNT
    {
        return Some(S_BASE + (l * V_COUNT + v) * T_COUNT);
    }
    if let (Some(s), Some(t)) = (first.checked_sub(S_BASE), second.checked_sub(T_BASE))
        && s < S_COUNT
        && s % T_COUNT == 0
        && (1..T_COUNT).contains(&t)
    {
        return Some(first + t);
    }
    let key = u64::from(first) << 21 | u64::from(second);
    let at = tables::COMPOSITIONS
        .binary_search_by_key(&key, |&at| tables::PAIRS[usize::from(at)] & ((1 << 42) - 1))
        .ok()?;
    Some((tables::PAIRS[usize::from(tables::COMPOSITIONS[at])] >> 42) as u32)
}

/// Whether a text equals its NFC. The check decomposes, orders, and composes the text, one run at a time, in a fixed
/// buffer, and compares each code point of the result with the next code point of the text. The generator checks that
/// the NFD form of each code point has no more non-starters at each end than its NFKD form, so each run of the NFD
/// form of an admitted text fits the buffer.
fn is_nfc(text: &str) -> bool {
    let mut run = Run {
        starter: None,
        non_starters: [(0, 0); NON_STARTERS_MAX],
        len: 0,
        text: text.chars(),
    };
    text.chars().all(|c| run.decompose(u32::from(c))) && run.end()
}

/// The canonical decomposition of a text after its last starter, until the next starter composes it.
struct Run<'a> {
    /// The last starter, or the composite that it makes. A text that starts with a non-starter has none.
    starter: Option<u32>,
    /// The non-starters after the starter, with their canonical combining classes.
    non_starters: [(u32, u8); NON_STARTERS_MAX],
    len: usize,
    /// The code points of the text that the result has not compared yet.
    text: Chars<'a>,
}

impl Run<'_> {
    /// Adds the canonical decomposition of a code point. The generator of the tables checks that only the first code
    /// point of a pair has a decomposition, and that each decomposition ends.
    fn decompose(&mut self, cp: u32) -> bool {
        if let Some(s) = cp.checked_sub(S_BASE)
            && s < S_COUNT
        {
            let t = s % T_COUNT;
            return self.push(L_BASE + s / N_COUNT)
                && self.push(V_BASE + s % N_COUNT / T_COUNT)
                && (t == 0 || self.push(T_BASE + t));
        }
        match decomposition(cp) {
            Some((first, second)) => self.decompose(first) && self.push(second),
            None => self.push(cp),
        }
    }

    /// Adds one code point of the decomposition. A starter composes the run. Then the starter joins the composite of
    /// the run, or it starts the next run.
    fn push(&mut self, cp: u32) -> bool {
        let (_, ccc) = properties(cp);
        if ccc != 0 {
            assert!(
                self.len < NON_STARTERS_MAX,
                "the Stream-Safe count refuses a longer run"
            );
            self.non_starters[self.len] = (cp, ccc);
            self.len += 1;
            return true;
        }
        self.compose();
        if self.len == 0
            && let Some(composite) = self.starter.and_then(|starter| composite(starter, cp))
        {
            self.starter = Some(composite);
            return true;
        }
        let same = self.compare();
        self.starter = Some(cp);
        self.len = 0;
        same
    }

    /// Puts the non-starters in canonical order, and composes each one that is not blocked with the starter.
    fn compose(&mut self) {
        let non_starters = &mut self.non_starters[..self.len];
        // A stable insertion sort by canonical combining class: the canonical order of UAX #15.
        for at in 1..non_starters.len() {
            let mut to = at;
            while to > 0 && non_starters[to - 1].1 > non_starters[to].1 {
                non_starters.swap(to - 1, to);
                to -= 1;
            }
        }
        let Some(mut starter) = self.starter else {
            return;
        };
        let mut kept = 0;
        for at in 0..self.len {
            let (cp, ccc) = self.non_starters[at];
            // A kept non-starter with the same or a higher class blocks this one. The order puts the highest kept
            // class last.
            let blocked = kept > 0 && self.non_starters[kept - 1].1 >= ccc;
            if !blocked && let Some(composite) = composite(starter, cp) {
                starter = composite;
            } else {
                self.non_starters[kept] = (cp, ccc);
                kept += 1;
            }
        }
        self.starter = Some(starter);
        self.len = kept;
    }

    /// Whether the composed run equals the next code points of the text.
    fn compare(&mut self) -> bool {
        let non_starters = self.non_starters[..self.len].iter().map(|&(cp, _)| cp);
        self.starter
            .into_iter()
            .chain(non_starters)
            .all(|cp| self.text.next().map(u32::from) == Some(cp))
    }

    /// Composes and compares the last run. The text then has no more code points.
    fn end(mut self) -> bool {
        self.compose();
        self.compare() && self.text.next().is_none()
    }
}
