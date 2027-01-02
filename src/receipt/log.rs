//! The records of the log in the store of its site: the head, and the tiles that hold the hashes of the tree.
//!
//! A tile holds 256 hashes side by side. The hashes of a tile of the level 0 are leaves, and each hash of a tile above
//! covers one complete tile of the level below. A complete tile never changes, and the head holds the tile of each level
//! that is not complete. Thus one record has all that an append changes, and a proof reads at most two tiles of a level.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::ops::Range;
use core::time::Duration;

use super::tree::{self, Hash};
use super::{CONSISTENCY, Checkpoint, Error, INCLUSION, Signed, TreeProof, commit, entry, tree_proof};
use crate::cbor::{self, Value};
use crate::limits::Limits;
use crate::store::{self, Kind, Record, Store};
use crate::transition::Key;

/// The cause of a refused read of the log.
type Failure<S> = store::Failure<Error, S>;

/// The name of the form of the head, and the domain of its key.
const HEAD: &str = "rsauthnz.site.log.1";

/// The name of the form of a tile.
const TILE: &str = "rsauthnz.site.tile.1";

/// The hashes of a complete tile.
const HASHES: u64 = 256;

/// The levels of the tree that a tile spans.
const LEVELS: u32 = HASHES.ilog2();

/// The most audit records at one position of the audit log that the search of a commit reads.
const PAGE: NonZeroUsize = NonZeroUsize::new(256).expect("256 is not zero");

/// The place of a tile: its level, and its index in the level.
type Place = (u32, u64);

/// Tiles by their place.
pub(crate) type Tiles = BTreeMap<Place, Tile>;

/// A tile of the hashes of the tree.
#[derive(Debug)]
pub(crate) struct Tile {
    /// The audit record that started the tile: for the level 0, the record of its first leaf.
    first: Key,
    hashes: Vec<Hash>,
}

impl Tile {
    /// The key of the record of the complete tile at the level `level` and the index `index`.
    pub(crate) fn key((level, index): Place) -> Key {
        let id = [&level.to_be_bytes()[..], &index.to_be_bytes()].concat();
        Kind::Tile.key(&id).expect("a key of 13 bytes is valid")
    }

    /// The record form of the tile.
    pub(crate) fn form(&self) -> Box<[u8]> {
        let [first, hashes] = self.items();
        cbor::form([Value::Text(TILE), first, hashes])
    }

    fn items(&self) -> [Value<'_>; 2] {
        [
            Value::Bytes(self.first.as_bytes()),
            Value::Bytes(self.hashes.as_flattened()),
        ]
    }

    fn read(record: &Record) -> Result<Self, Error> {
        let form = cbor::decode(&record.data, Limits::default());
        let Ok(Value::Array(items)) = form else {
            return Err(Error::Record);
        };
        let [Value::Text(TILE), Value::Bytes(first), Value::Bytes(hashes)] = items.as_slice() else {
            return Err(Error::Record);
        };
        Self::of(first, hashes).ok_or(Error::Record)
    }

    fn of(first: &[u8], hashes: &[u8]) -> Option<Self> {
        let (hashes, []) = hashes.as_chunks() else {
            return None;
        };
        Some(Self {
            first: Key::new(first).ok()?,
            hashes: hashes.to_vec(),
        })
    }
}

/// The place of the tile that covers the complete subtree at `level` and `index`, and the hashes of the subtree in it.
fn place(level: u32, index: u64) -> (Place, Range<usize>) {
    let height = level % LEVELS;
    let hash = index << height;
    // The low byte of the index of a hash in its level is its place in the tile.
    let at = usize::from(hash.to_le_bytes()[0]);
    ((level / LEVELS, hash / HASHES), at..at + (1 << height))
}

/// The hash over `hashes`: 1 to 256 hashes, a power of two.
fn over(hashes: &[Hash]) -> Hash {
    if let [hash] = hashes {
        return *hash;
    }
    let (left, right) = hashes.split_at(hashes.len() / 2);
    tree::node(&over(left), &over(right))
}

/// The hash over `leaves` from the tiles that `tile` finds, or `None` for a tile or a hash that is not there.
fn hash<'a>(leaves: &Range<u64>, tile: impl Fn(&Place) -> Option<&'a Tile>) -> Option<Hash> {
    tree::hash(leaves, |level, index| {
        let (place, hashes) = place(level, index);
        Some(over(tile(&place)?.hashes.get(hashes)?))
    })
}

/// The head of the log: all that the next append changes.
#[derive(Debug, Default)]
pub(crate) struct Head {
    /// The name of the log ([`Checkpoint::log`]).
    log: String,
    /// The number of records in the log.
    size: u64,
    /// The last audit record in the log, or `None` for an empty log.
    pub(crate) cursor: Option<Key>,
    /// The latest end of an audit record in the log, in whole seconds since the Unix epoch.
    end: u64,
    /// The tile of each level that has a hash and is not complete.
    tiles: Tiles,
    /// The last checkpoint.
    pub(crate) signed: Option<Signed>,
}

impl Head {
    /// The key of the head.
    pub(crate) fn key() -> Key {
        Kind::Site.form_key([Value::Text(HEAD)])
    }

    /// The head of the record `record`, or the empty log for no record.
    pub(crate) fn read(record: Option<&Record>) -> Result<Self, Error> {
        let Some(record) = record else {
            return Ok(Self::default());
        };
        Self::decode(&record.data).ok_or(Error::Record)
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let Ok(Value::Array(items)) = cbor::decode(data, Limits::default()) else {
            return None;
        };
        let [
            Value::Text(HEAD),
            Value::Text(log),
            Value::Unsigned(size),
            Value::Bytes(cursor),
            Value::Unsigned(end),
            Value::Array(tiles),
            signed,
        ] = items.as_slice()
        else {
            return None;
        };
        let tiles = tiles.iter().map(|tile| {
            let Value::Array(tile) = tile else { return None };
            let [
                Value::Unsigned(level),
                Value::Unsigned(index),
                Value::Bytes(first),
                Value::Bytes(hashes),
            ] = tile.as_slice()
            else {
                return None;
            };
            Some(((u32::try_from(*level).ok()?, *index), Tile::of(first, hashes)?))
        });
        let signed = match signed {
            Value::Null => None,
            Value::Array(signed) => {
                let [Value::Bytes(header), Value::Bytes(root), Value::Bytes(signature)] = signed.as_slice() else {
                    return None;
                };
                let Ok(Value::Map(claims)) = cbor::decode(header, Limits::default()) else {
                    return None;
                };
                Some(Signed {
                    checkpoint: Checkpoint::read(&claims, root)?.0,
                    header: (*header).into(),
                    signature: (*signature).into(),
                })
            }
            _ => return None,
        };
        Some(Self {
            log: (*log).into(),
            size: *size,
            cursor: Some(Key::new(cursor).ok()?),
            end: *end,
            tiles: tiles.collect::<Option<_>>()?,
            signed,
        })
    }

    /// The record form of the head. An empty log has none.
    pub(crate) fn form(&self) -> Box<[u8]> {
        let tiles = self.tiles.iter().map(|((level, index), tile)| {
            let [first, hashes] = tile.items();
            let place = [Value::Unsigned(u64::from(*level)), Value::Unsigned(*index)];
            Value::Array(place.into_iter().chain([first, hashes]).collect())
        });
        let signed = self.signed.as_ref().map_or(Value::Null, |signed| {
            Value::Array(vec![
                Value::Bytes(&signed.header),
                Value::Bytes(&signed.checkpoint.root),
                Value::Bytes(&signed.signature),
            ])
        });
        cbor::form([
            Value::Text(HEAD),
            Value::Text(&self.log),
            Value::Unsigned(self.size),
            Value::Bytes(self.cursor.as_ref().map_or(&[], Key::as_bytes)),
            Value::Unsigned(self.end),
            Value::Array(tiles.collect()),
            signed,
        ])
    }

    /// Appends the audit record `record` at `key`, and moves each tile that it completes to `complete`. `lost` tells that
    /// the site lost records before it, so the log gets a new name.
    pub(crate) fn append(&mut self, key: &Key, record: &Record, lost: bool, complete: &mut Tiles) {
        if lost || self.cursor.is_none() {
            self.log = commit(key);
        }
        let mut hash = tree::leaf(&entry(key, &record.data));
        let (mut level, mut index) = (0, self.size / HASHES);
        loop {
            let tile = self.tiles.entry((level, index)).or_insert_with(|| Tile {
                first: key.clone(),
                hashes: Vec::new(),
            });
            tile.hashes.push(hash);
            if (tile.hashes.len() as u64) < HASHES {
                break;
            }
            hash = over(&tile.hashes);
            complete.extend(self.tiles.remove_entry(&(level, index)));
            (level, index) = (level + 1, index / HASHES);
        }
        self.size += 1;
        self.cursor = Some(key.clone());
        let end = record.end.map_or(u64::MAX, |end| end.as_secs().saturating_add(1));
        self.end = self.end.max(end);
    }

    /// The end of each tile that is complete now: no audit record in the log ends later. A tile thus lives as long as
    /// each record that it covers.
    pub(crate) const fn end(&self) -> Duration {
        Duration::from_secs(self.end)
    }

    /// Whether the log has a record that no checkpoint covers.
    pub(crate) fn uncovered(&self) -> bool {
        let covered = self.signed.as_ref().map_or(0, |signed| signed.checkpoint.size);
        covered < self.size
    }

    /// The checkpoint of the log at `time`, or `None` for an empty log.
    pub(crate) fn checkpoint(&self, time: Duration) -> Option<Checkpoint> {
        Some(Checkpoint {
            log: self.log.clone(),
            size: self.size,
            root: hash(&(0..self.size), |place| self.tiles.get(place))?,
            time: Duration::from_secs(time.as_secs()),
        })
    }

    /// The last checkpoint. For a number `first` of records of an earlier one, it has the consistency proof, unless the
    /// retention ended a tile of the proof.
    pub(crate) async fn extending<S: Store>(
        &self,
        store: &mut S,
        first: Option<u64>,
    ) -> Result<Vec<u8>, Failure<S::Error>> {
        let signed = self.signed.as_ref().ok_or(Error::Early)?;
        let growth = self.growth(store, first, signed.checkpoint.size).await?;
        Ok(signed.extending(growth.as_slice()))
    }

    /// The consistency proof from the first `first` records to the checkpoint with `size` records, or `None` for a number
    /// that needs no proof, and when the retention ended a tile of the proof.
    async fn growth<S: Store>(
        &self,
        store: &mut S,
        first: Option<u64>,
        size: u64,
    ) -> Result<Option<TreeProof>, Failure<S::Error>> {
        let Some(first) = first.filter(|first| (1..size).contains(first)) else {
            return Ok(None);
        };
        let path = self.hashes(store, &tree::consistency(first, size)).await?;
        Ok(path.map(|path| tree_proof(CONSISTENCY, [first, size], &path)))
    }

    /// The receipt of the commit with the name `name` ([`commit`]). For a number `first` of records of an earlier
    /// checkpoint, it also has the consistency proof of [`Self::extending`].
    pub(crate) async fn receipt<S: Store>(
        &self,
        store: &mut S,
        name: &str,
        first: Option<u64>,
    ) -> Result<Vec<u8>, Failure<S::Error>> {
        let position = name.get(..32).and_then(|hex| u128::from_str_radix(hex, 16).ok());
        let prefix = store::prefix(Kind::Audit, &position.ok_or(Error::Unknown)?.to_be_bytes());
        let records = store.range(&prefix, None, PAGE).await.map_err(Failure::Store)?;
        let mut records = records.into_iter();
        let (key, record) = records.find(|(key, _)| commit(key) == name).ok_or(Error::Unknown)?;
        (Some(&key) <= self.cursor.as_ref()).ok_or(Error::Early)?;
        let entry = entry(&key, &record.data);
        let index = self.index(store, &key, &tree::leaf(&entry)).await?;
        let signed = self.signed.as_ref();
        let covers = signed.filter(|signed| index < signed.checkpoint.size);
        let signed = covers.ok_or(Error::Early)?;
        let size = signed.checkpoint.size;
        let path = self.hashes(store, &tree::inclusion(index, size)).await?;
        let mut proofs = vec![tree_proof(INCLUSION, [size, index], &path.ok_or(Error::Unknown)?)];
        proofs.extend(self.growth(store, first, size).await?);
        Ok(signed.receipt(&entry, &proofs))
    }

    /// The index of the leaf `leaf` of the audit record at `key`: a search for the last tile that starts at or before
    /// `key`. The retention ends the first tiles, so a tile that is not there is before each record of the store.
    async fn index<S: Store>(&self, store: &mut S, key: &Key, leaf: &Hash) -> Result<u64, Failure<S::Error>> {
        let (mut low, mut high) = (0, self.size / HASHES);
        let last = self.tiles.get(&(0, high)).filter(|tile| tile.first <= *key);
        let mut read = None;
        while last.is_none() && low < high {
            let middle = low + (high - low) / 2;
            let record = store.read(&Tile::key((0, middle))).await.map_err(Failure::Store)?;
            let tile = record.as_ref().map(Tile::read).transpose()?;
            if tile.as_ref().is_some_and(|tile| tile.first > *key) {
                high = middle;
            } else {
                (low, read) = (middle + 1, tile);
            }
        }
        let (index, tile) = match last {
            Some(tile) => (high, tile),
            None => (low.saturating_sub(1), read.as_ref().ok_or(Error::Unknown)?),
        };
        let place = (0..).zip(&tile.hashes).find(|(_, hash)| *hash == leaf);
        let (place, _) = place.ok_or(Error::Record)?;
        Ok(index * HASHES + place)
    }

    /// The hash over each range of `path`, or `None` when the retention ended a tile of one.
    async fn hashes<S: Store>(
        &self,
        store: &mut S,
        path: &[Range<u64>],
    ) -> Result<Option<Vec<Hash>>, Failure<S::Error>> {
        let places = path
            .iter()
            .flat_map(tree::subtrees)
            .map(|(level, index)| place(level, index).0);
        let places: BTreeSet<Place> = places.filter(|place| !self.tiles.contains_key(place)).collect();
        let keys: Vec<Key> = places.iter().map(|place| Tile::key(*place)).collect();
        let keys: Vec<&Key> = keys.iter().collect();
        let records = store::read_many(store, &keys).await.map_err(Failure::Store)?;
        let mut tiles = Tiles::new();
        for (place, record) in places.into_iter().zip(records) {
            let Some(record) = record else {
                return Ok(None);
            };
            tiles.insert(place, Tile::read(&record)?);
        }
        let tile = |place: &Place| tiles.get(place).or_else(|| self.tiles.get(place));
        Ok(path.iter().map(|leaves| hash(leaves, tile)).collect())
    }
}
