//! `cargo xtask unicode <ucd-dir>`: writes the tables of the text check, `src/text/tables.rs`, from one version of the
//! Unicode Character Database, and copies the conformance file of that version to `tests/unicode/`.
//!
//! The directory holds these files of `https://www.unicode.org/Public/<version>/ucd/`: `UnicodeData.txt`,
//! `DerivedNormalizationProps.txt`, `NormalizationTest.txt`, and `extracted/DerivedGeneralCategory.txt`. The command
//! refuses files of two versions. It also refuses data that breaks a rule that the check relies on, and writes nothing.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::{Failure, Repo};

/// The number of code points.
const CODE_POINTS: usize = 0x11_0000;

/// The tables that the command writes.
const TABLES: &str = "src/text/tables.rs";

/// The conformance file that the command copies.
const CONFORMANCE: &str = "tests/unicode/NormalizationTest.txt";

impl Repo {
    /// Writes the tables of the text check from the Unicode Character Database in the directory `args[0]`.
    pub(super) fn unicode(&self, args: &[String]) -> Result<(), Failure> {
        let [dir] = args else {
            return Err(Failure::new("usage: cargo xtask unicode <ucd-dir>".to_owned()));
        };
        let dir = Path::new(dir);
        let normalization = read(&dir.join("DerivedNormalizationProps.txt"))?;
        let categories = read(&dir.join("extracted/DerivedGeneralCategory.txt"))?;
        let conformance = read(&dir.join("NormalizationTest.txt"))?;
        let unicode_data = read(&dir.join("UnicodeData.txt"))?;
        let version = version_of(&normalization, "DerivedNormalizationProps")?;
        for (text, name) in [
            (&categories, "DerivedGeneralCategory"),
            (&conformance, "NormalizationTest"),
        ] {
            let other = version_of(text, name)?;
            if other != version {
                return Err(Failure::new(format!(
                    "{name}.txt is of Unicode {other}, and DerivedNormalizationProps.txt is of Unicode {version}"
                )));
            }
        }
        let tables = Data::read(&unicode_data, &categories, &normalization)?.tables(version)?;
        for (path, text) in [(TABLES, &tables), (CONFORMANCE, &conformance)] {
            let path = self.root.join(path);
            fs::write(&path, text).map_err(|error| Failure::new(format!("{}: {error}", path.display())))?;
        }
        eprintln!("wrote {TABLES} and {CONFORMANCE} for Unicode {version}");
        Ok(())
    }
}

/// The properties of each code point that the check needs.
struct Data<'a> {
    /// The general category of each code point, from `DerivedGeneralCategory.txt`.
    category: Vec<&'a str>,
    /// The canonical combining class of each code point.
    ccc: Vec<u8>,
    /// The canonical decomposition mapping of each code point that has one, but the Hangul syllables.
    decomposition: BTreeMap<usize, Vec<usize>>,
    /// The NFC quick check of each code point: `Y`, `M`, or `N`.
    quick_check: Vec<&'a str>,
    /// Whether each code point has the property `Full_Composition_Exclusion`.
    excluded: Vec<bool>,
}

impl<'a> Data<'a> {
    fn read(unicode_data: &'a str, categories: &'a str, normalization: &'a str) -> Result<Self, Failure> {
        let mut data = Self {
            category: vec!["Cn"; CODE_POINTS],
            ccc: vec![0; CODE_POINTS],
            decomposition: BTreeMap::new(),
            quick_check: vec!["Y"; CODE_POINTS],
            excluded: vec![false; CODE_POINTS],
        };
        for (first, last, fields) in ranges(categories)? {
            let [category] = fields[..] else {
                return Err(Failure::new(format!(
                    "DerivedGeneralCategory.txt: U+{first:04X} has no one category"
                )));
            };
            data.category[first..=last].fill(category);
        }
        for (first, last, fields) in ranges(normalization)? {
            match fields[..] {
                ["NFC_QC", value @ ("M" | "N")] => data.quick_check[first..=last].fill(value),
                ["Full_Composition_Exclusion"] => data.excluded[first..=last].fill(true),
                _ => {}
            }
        }
        // UnicodeData.txt has no version line. Its categories must equal those of DerivedGeneralCategory.txt, so a file
        // of another version refuses.
        let mut assigned = vec!["Cn"; CODE_POINTS];
        let mut range_first = None;
        for line in unicode_data.lines() {
            let fields: Vec<&str> = line.split(';').collect();
            let [point, name, category, ccc, _, decomposition, ..] = fields[..] else {
                return Err(Failure::new(format!("UnicodeData.txt: `{line}` has too few fields")));
            };
            let last = code_point(point)?;
            let ccc = ccc
                .parse()
                .map_err(|error| Failure::new(format!("UnicodeData.txt: U+{last:04X}: {error}")))?;
            if name.ends_with(", First>") {
                range_first = Some(last);
                continue;
            }
            let first = if name.ends_with(", Last>") {
                range_first
                    .take()
                    .ok_or_else(|| Failure::new(format!("UnicodeData.txt: U+{last:04X} ends no range")))?
            } else {
                last
            };
            assigned[first..=last].fill(category);
            data.ccc[first..=last].fill(ccc);
            if !decomposition.is_empty() && !decomposition.starts_with('<') {
                let mapping = decomposition.split(' ').map(code_point).collect::<Result<_, _>>()?;
                data.decomposition.insert(last, mapping);
            }
        }
        if let Some(at) = (0..CODE_POINTS).find(|&at| assigned[at] != data.category[at]) {
            return Err(Failure::new(format!(
                "U+{at:04X} has the category {} in UnicodeData.txt and {} in DerivedGeneralCategory.txt: the files are \
                 of two versions",
                assigned[at], data.category[at]
            )));
        }
        Ok(data)
    }

    /// The text of `src/text/tables.rs`. It refuses data that breaks a rule that the check relies on.
    fn tables(&self, version: &str) -> Result<String, Failure> {
        let broken = |cp: usize, rule: &str| Failure::new(format!("U+{cp:04X} breaks a rule of the check: {rule}"));
        // Each primary composite, with its decomposition: the check refuses each other code point with a decomposition
        // (quick check No), so these pairs decompose each text that the quick check admits.
        let mut pairs = Vec::new();
        for (&cp, mapping) in &self.decomposition {
            if self.excluded[cp] != (self.quick_check[cp] == "N") {
                return Err(broken(cp, "an excluded composition has the quick check No"));
            }
            if self.excluded[cp] {
                continue;
            }
            let [first, second] = mapping[..] else {
                return Err(broken(cp, "an admitted decomposition has two code points"));
            };
            if self.ccc[cp] != 0 {
                return Err(broken(cp, "an admitted non-starter has no decomposition"));
            }
            pairs.push((cp, first, second));
        }
        let pair_of: BTreeMap<usize, (usize, usize)> =
            pairs.iter().map(|&(cp, first, second)| (cp, (first, second))).collect();
        let mut trailing_max = 0;
        for &(cp, first, second) in &pairs {
            // The check decomposes the first code point again, and never the second.
            if self.decomposition.contains_key(&second) {
                return Err(broken(cp, "the second code point of a pair has no decomposition"));
            }
            let mut decomposed = vec![second];
            let mut root = first;
            while let Some(&(first, second)) = pair_of.get(&root) {
                decomposed.push(second);
                root = first;
            }
            if self.decomposition.contains_key(&root) || self.ccc[root] != 0 {
                return Err(broken(
                    cp,
                    "a decomposition starts with a starter that has no decomposition",
                ));
            }
            let trailing = decomposed.iter().take_while(|&&cp| self.ccc[cp] != 0).count();
            trailing_max = trailing_max.max(trailing);
        }
        let mut compositions: Vec<usize> = (0..pairs.len()).collect();
        compositions.sort_by_key(|&at| (pairs[at].1, pairs[at].2));
        if let Some([_, twice]) = compositions
            .array_windows()
            .find(|[a, b]| (pairs[*a].1, pairs[*a].2) == (pairs[*b].1, pairs[*b].2))
        {
            return Err(broken(pairs[*twice].0, "each pair composes to one code point"));
        }
        if u16::try_from(pairs.len()).is_err() {
            return Err(Failure::new(format!(
                "{} pairs do not fit an index of 16 bits",
                pairs.len()
            )));
        }

        let mut properties = String::new();
        let mut entries = 0;
        let mut previous = None;
        for cp in 0..CODE_POINTS {
            let category = self.category[cp];
            let property = if category.starts_with('C') || matches!(category, "Zl" | "Zp") {
                ("R", 0)
            } else {
                (self.quick_check[cp], self.ccc[cp])
            };
            if previous != Some(property) {
                properties += &format!("    e(0x{cp:04X}, {}, {}),\n", property.0, property.1);
                entries += 1;
                previous = Some(property);
            }
        }
        let pair_lines: String = pairs
            .iter()
            .map(|(cp, first, second)| format!("    p(0x{cp:04X}, 0x{first:04X}, 0x{second:04X}),\n"))
            .collect();
        let composition_lines: String = compositions
            .chunks(16)
            .map(|chunk| {
                format!(
                    "    {},\n",
                    chunk.iter().map(usize::to_string).collect::<Vec<_>>().join(", ")
                )
            })
            .collect();
        let count = pairs.len();
        Ok(format!(
            "//! Generated by `cargo xtask unicode` from the Unicode Character Database {version}. Do not edit.

use super::Class::{{Maybe as M, No as N, Refused as R, Yes as Y}};
use super::{{entry as e, pair as p}};

/// The version of the Unicode Character Database of the check.
pub const UNICODE_VERSION: &str = \"{version}\";

/// The most non-starters at the end of the canonical decomposition of a code point that the quick check admits.
pub(super) const TRAILING_NON_STARTERS_MAX: usize = {trailing_max};

/// The class and the canonical combining class of each code point. An entry gives the first code point of a range,
/// and the range ends before the next entry.
pub(super) const PROPERTIES: [u32; {entries}] = [
{properties}];

/// The primary composites, in the order of the composite: each entry gives a composite and its canonical decomposition
/// of two code points.
pub(super) const PAIRS: [u64; {count}] = [
{pair_lines}];

/// The indices of [`PAIRS`], in the order of the decomposition.
#[rustfmt::skip]
pub(super) const COMPOSITIONS: [u16; {count}] = [
{composition_lines}];
"
        ))
    }
}

/// Reads a file of the Unicode Character Database.
fn read(path: &Path) -> Result<String, Failure> {
    fs::read_to_string(path).map_err(|error| Failure::new(format!("{}: {error}", path.display())))
}

/// The version of a file whose first line is `# <name>-<version>.txt`.
fn version_of<'a>(text: &'a str, name: &str) -> Result<&'a str, Failure> {
    text.lines()
        .next()
        .and_then(|line| {
            line.strip_prefix("# ")?
                .strip_prefix(name)?
                .strip_prefix('-')?
                .strip_suffix(".txt")
        })
        .ok_or_else(|| Failure::new(format!("{name}.txt has no version line")))
}

/// A line `XXXX[..YYYY] ; field[ ; field] # comment` of a file: the first and the last code point, and the fields.
type Line<'a> = (usize, usize, Vec<&'a str>);

/// The lines of a file that give properties of code points.
fn ranges(text: &str) -> Result<Vec<Line<'_>>, Failure> {
    let mut ranges = Vec::new();
    for line in text.lines() {
        let data = line.split('#').next().unwrap_or_default().trim();
        let Some((points, fields)) = data.split_once(';') else {
            continue;
        };
        let points = points.trim();
        let (first, last) = points.split_once("..").unwrap_or((points, points));
        ranges.push((
            code_point(first)?,
            code_point(last)?,
            fields.split(';').map(str::trim).collect(),
        ));
    }
    Ok(ranges)
}

fn code_point(hex: &str) -> Result<usize, Failure> {
    usize::from_str_radix(hex, 16)
        .ok()
        .filter(|&cp| cp < CODE_POINTS)
        .ok_or_else(|| Failure::new(format!("`{hex}` is not a code point")))
}
