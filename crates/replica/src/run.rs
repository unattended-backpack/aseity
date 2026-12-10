//! Runs: the messages a settlement consumes, as `Hub.stage` takes them and its `Staged` log gives them back.
//!
//! A run starts where a machine's last settled run ended (its accumulator and queue position) and chains the
//! commitment of each entry: a queued message's from the queue, a whole or witnessed one's from the bytes the
//! run carries. [`stages`] cuts a run into `Hub.stage` calls, each under a calldata limit, each extending the key
//! the last one recorded; [`decode_staged`] reads one call's log back.

use crate::Word;

/// `Hub.stage`.
pub const STAGE: &str = "stage(uint256,bytes32,uint256,bytes32,uint256,bool,(uint8,bytes,bytes)[])";
/// `Hub.Staged`.
pub const STAGED: &str = "Staged(uint256,bytes32,uint256,bytes32,uint256,bool,bytes32,uint256,bool,(uint8,bytes,bytes)[])";
/// `Hub.Skipped`.
pub const SKIPPED: &str = "Skipped(uint256,bytes32,uint256)";

/// The kinds of an entry, as `Hub.sol` numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Queued,
    Whole,
    Witnessed,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Queued => 0,
            Kind::Whole => 1,
            Kind::Witnessed => 2,
        }
    }

    pub fn of(code: u64) -> Option<Self> {
        match code {
            0 => Some(Kind::Queued),
            1 => Some(Kind::Whole),
            2 => Some(Kind::Witnessed),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Queued => "queued",
            Kind::Whole => "whole",
            Kind::Witnessed => "witnessed",
        }
    }
}

/// One entry of a run as the chain carries it: a queued one carries no bytes, a witnessed one its first stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    pub first: Vec<u8>,
    pub second: Vec<u8>,
}

impl Entry {
    pub fn queued() -> Self {
        Self { kind: Kind::Queued, first: Vec::new(), second: Vec::new() }
    }

    pub fn whole(first: &[u8], second: &[u8]) -> Self {
        Self { kind: Kind::Whole, first: first.to_vec(), second: second.to_vec() }
    }

    pub fn witnessed(first: &[u8]) -> Self {
        Self { kind: Kind::Witnessed, first: first.to_vec(), second: Vec::new() }
    }

    /// The bytes it takes in calldata, near enough: its kind, its two offsets and lengths, its padded streams.
    fn size(&self) -> usize {
        32 * 6 + self.first.len().div_ceil(32) * 32 + self.second.len().div_ceil(32) * 32
    }
}

/// Where a run stands: its accumulator, its queue position, whether it holds an entry that was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Point {
    pub accumulator: Word,
    pub queue: u64,
    pub batched: bool,
}

impl Point {
    /// Where a machine's next run starts.
    pub fn start(accumulator: Word, queue: u64) -> Self {
        Self { accumulator, queue, batched: false }
    }

    /// Past an entry whose commitment is `commitment`.
    pub fn after(self, kind: Kind, commitment: &Word) -> Self {
        Self {
            accumulator: coins::hash(&self.accumulator, commitment),
            queue: self.queue + u64::from(kind == Kind::Queued),
            batched: self.batched || kind != Kind::Queued,
        }
    }
}

fn number(n: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    word
}

/// `Hub.runKey`: `keccak256(abi.encode(machine, from, fromQueue, reached, reachedQueue, batched))`.
pub fn run_key(machine: u64, from: &Point, reached: &Point) -> Word {
    let mut data = Vec::with_capacity(6 * 32);
    data.extend(number(machine));
    data.extend(from.accumulator);
    data.extend(number(from.queue));
    data.extend(reached.accumulator);
    data.extend(number(reached.queue));
    data.extend(number(u64::from(reached.batched)));
    keccak256::hash(&data)
}

/// One `Hub.stage` call: its calldata, and the key it records.
#[derive(Clone, Debug)]
pub struct Staging {
    pub data: Vec<u8>,
    pub key: Word,
    pub reached: Point,
}

fn padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(number(bytes.len() as u64));
    out.extend(bytes);
    out.resize(out.len() + bytes.len().div_ceil(32) * 32 - bytes.len(), 0);
}

/// The ABI encoding of `(uint8,bytes,bytes)[]`, from its length word on.
fn entries_abi(entries: &[Entry]) -> Vec<u8> {
    let tuples: Vec<Vec<u8>> = entries
        .iter()
        .map(|entry| {
            let mut tuple = Vec::new();
            tuple.extend(number(u64::from(entry.kind.code())));
            tuple.extend(number(96));
            tuple.extend(number((96 + 32 + entry.first.len().div_ceil(32) * 32) as u64));
            padded(&mut tuple, &entry.first);
            padded(&mut tuple, &entry.second);
            tuple
        })
        .collect();
    let mut out = number(entries.len() as u64).to_vec();
    let mut offset = 32 * entries.len();
    for tuple in &tuples {
        out.extend(number(offset as u64));
        offset += tuple.len();
    }
    for tuple in tuples {
        out.extend(tuple);
    }
    out
}

/// The calldata of `Hub.stage(machine, from, at, entries)`.
pub fn stage_calldata(machine: u64, from: &Point, at: &Point, entries: &[Entry]) -> Vec<u8> {
    let mut out = crate::topic(STAGE)[..4].to_vec();
    out.extend(number(machine));
    out.extend(from.accumulator);
    out.extend(number(from.queue));
    out.extend(at.accumulator);
    out.extend(number(at.queue));
    out.extend(number(u64::from(at.batched)));
    out.extend(number(7 * 32));
    out.extend(entries_abi(entries));
    out
}

/// A run of `machine` from `from`, each entry with its commitment, cut into `Hub.stage` calls of at most about
/// `limit` bytes of calldata each (an entry larger than that is a call of its own). A run of no entry needs no
/// call. Returns the calls and where the run ends.
pub fn stages(machine: u64, from: Point, entries: &[(Entry, Word)], limit: usize) -> (Vec<Staging>, Point) {
    let mut calls = Vec::new();
    let mut at = from;
    let mut start = 0;
    while start < entries.len() {
        let mut size = 4 + 8 * 32;
        let mut end = start;
        while end < entries.len() && (end == start || size + entries[end].0.size() <= limit) {
            size += entries[end].0.size();
            end += 1;
        }
        let mut reached = at;
        for (entry, commitment) in &entries[start..end] {
            reached = reached.after(entry.kind, commitment);
        }
        let chunk: Vec<Entry> = entries[start..end].iter().map(|(entry, _)| entry.clone()).collect();
        calls.push(Staging {
            data: stage_calldata(machine, &from, &at, &chunk),
            key: run_key(machine, &from, &reached),
            reached,
        });
        at = reached;
        start = end;
    }
    (calls, at)
}

/// One `Staged` log: the run's start, where it stood before the call, where the call took it, and its entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    pub machine: u64,
    pub from: Point,
    pub at: Point,
    pub reached: Point,
    pub entries: Vec<Entry>,
}

fn word_at(data: &[u8], at: usize) -> Option<Word> {
    data.get(at..at.checked_add(32)?)?.try_into().ok()
}

fn number_at(data: &[u8], at: usize) -> Option<u64> {
    let word = word_at(data, at)?;
    word[..24].iter().all(|b| *b == 0).then(|| u64::from_be_bytes(word[24..].try_into().unwrap()))
}

fn flag_at(data: &[u8], at: usize) -> Option<bool> {
    match number_at(data, at)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn bytes_in(data: &[u8], base: usize, at: usize) -> Option<Vec<u8>> {
    let offset = base.checked_add(usize::try_from(number_at(data, at)?).ok()?)?;
    let len = usize::try_from(number_at(data, offset)?).ok()?;
    Some(data.get(offset + 32..(offset + 32).checked_add(len)?)?.to_vec())
}

/// The `(uint8,bytes,bytes)[]` whose length word is at `array`.
fn decode_entries(data: &[u8], array: usize) -> Option<Vec<Entry>> {
    let count = usize::try_from(number_at(data, array)?).ok()?;
    let base = array + 32;
    if count > data.len() / 32 {
        return None;
    }
    (0..count)
        .map(|k| {
            let tuple = base.checked_add(usize::try_from(number_at(data, base + 32 * k)?).ok()?)?;
            let kind = Kind::of(number_at(data, tuple)?)?;
            Some(Entry { kind, first: bytes_in(data, tuple, tuple + 32)?, second: bytes_in(data, tuple, tuple + 64)? })
        })
        .collect()
}

/// A `Staged` log of `machine`, from its data.
pub fn decode_staged(machine: u64, data: &[u8]) -> Option<Staged> {
    let point = |k: usize| -> Option<Point> {
        Some(Point { accumulator: word_at(data, 32 * k)?, queue: number_at(data, 32 * k + 32)?, batched: false })
    };
    let from = point(0)?;
    let at = Point { batched: flag_at(data, 32 * 4)?, ..point(2)? };
    let reached = Point { batched: flag_at(data, 32 * 7)?, ..point(5)? };
    let array = usize::try_from(number_at(data, 32 * 8)?).ok()?;
    Some(Staged { machine, from, at, reached, entries: decode_entries(data, array)? })
}

/// The entries of a `Hub.stage` call, from its calldata: what a page that sent one shows of it.
pub fn decode_stage_call(data: &[u8]) -> Option<(u64, Staged)> {
    let body = data.get(4..)?;
    let machine = number_at(body, 0)?;
    let from = Point::start(word_at(body, 32)?, number_at(body, 64)?);
    let at = Point { accumulator: word_at(body, 96)?, queue: number_at(body, 128)?, batched: flag_at(body, 160)? };
    let array = usize::try_from(number_at(body, 192)?).ok()?;
    let entries = decode_entries(body, array)?;
    Some((machine, Staged { machine, from, at, reached: at, entries }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_staging_reads_back_as_it_was_written() {
        let entries = vec![
            (Entry::queued(), [7u8; 32]),
            (Entry::whole(b"first", &[9u8; 70]), coins::commitment(b"first", &[9u8; 70])),
            (Entry::witnessed(&[3u8; 160]), coins::witnessed_commitment(&[3u8; 160])),
        ];
        let from = Point::start([1u8; 32], 4);
        let (calls, reached) = stages(2, from, &entries, 400);
        assert!(calls.len() >= 2, "cut under the limit");
        assert_eq!(reached.queue, 5);
        assert!(reached.batched);
        assert_eq!(calls.last().unwrap().key, run_key(2, &from, &reached));
        let mut at = from;
        let mut read = Vec::new();
        for call in &calls {
            let (machine, staged) = decode_stage_call(&call.data).unwrap();
            assert_eq!((machine, staged.from, staged.at), (2, from, at));
            read.extend(staged.entries);
            at = call.reached;
        }
        assert_eq!(read, entries.iter().map(|(entry, _)| entry.clone()).collect::<Vec<_>>());
    }
}
