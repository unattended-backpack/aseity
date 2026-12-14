//! Runs: the messages a settlement consumes, as `Hub.stage` takes them. Its `Staged` log says where a call took a
//! run; the entries are in the call's calldata, which a reader fetches beside the log ([`stage_calls`]) and knows
//! for the call's by the accumulator they reach ([`entries_of`]).
//!
//! A run starts where a machine's last settled run ended (its accumulator and queue position) and chains the
//! commitment of each entry: a queued message's from the queue, a whole or witnessed one's from the bytes the
//! run carries. [`stages`] cuts a run into `Hub.stage` calls, each under a calldata limit, each extending the key
//! the last one recorded; [`decode_staged`] reads one call's log back, without its entries.

use crate::Word;
use serde_json::Value;

/// `Hub.stage`.
pub const STAGE: &str = "stage(uint256,bytes32,uint256,bytes32,uint256,bool,(uint8,bytes,bytes)[])";
/// `Hub.Staged`.
/// `Hub.stageUnder`: a staged run keyed again by the inbox word it reaches under a verdict chain.
pub const STAGE_UNDER: &str = "stageUnder(uint256,bytes32,uint256,bytes32,uint256,bool,bytes32)";
pub const STAGED: &str = "Staged(uint256,bytes32,uint256,bytes32,uint256,bool,bytes32,uint256,bool)";

/// The selector of `Hub.stage`.
pub fn stage_selector() -> [u8; 4] {
    crate::topic(STAGE)[..4].try_into().unwrap()
}

/// `Hub.Skipped`.
pub const SKIPPED: &str = "Skipped(uint256,bytes32,uint256)";

/// The kinds of an entry, as `Hub.sol` numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Queued,
    Whole,
    Witnessed,
    Reveal,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Queued => 0,
            Kind::Whole => 1,
            Kind::Witnessed => 2,
            Kind::Reveal => 3,
        }
    }

    pub fn of(code: u64) -> Option<Self> {
        match code {
            0 => Some(Kind::Queued),
            1 => Some(Kind::Whole),
            2 => Some(Kind::Witnessed),
            3 => Some(Kind::Reveal),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Queued => "queued",
            Kind::Whole => "whole",
            Kind::Witnessed => "witnessed",
            Kind::Reveal => "reveal",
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
            accumulator: aseity::h(&self.accumulator, commitment),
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

/// The calldata of `Hub.stageUnder(machine, from, reached, vacc)`: the run from `from` to `reached`, staged, keyed
/// again by its inbox word under the verdict chain `vacc` (a step after a walk that crossed batches in the same
/// settlement is settled under the chain that walk leaves).
pub fn stage_under_calldata(machine: u64, from: &Point, reached: &Point, vacc: &Word) -> Vec<u8> {
    let mut out = crate::topic(STAGE_UNDER)[..4].to_vec();
    out.extend(number(machine));
    out.extend(from.accumulator);
    out.extend(number(from.queue));
    out.extend(reached.accumulator);
    out.extend(number(reached.queue));
    out.extend(number(u64::from(reached.batched)));
    out.extend(vacc);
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

/// One `Staged` log: the run's start, where it stood before the call, where the call took it, and its entries (none,
/// as the log gives it: they come from the call).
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

/// A `Staged` log of `machine`, from its data: where the run starts, stood and reached, with no entries.
pub fn decode_staged(machine: u64, data: &[u8]) -> Option<Staged> {
    if data.len() != 32 * 8 {
        return None;
    }
    let point = |k: usize| -> Option<Point> {
        Some(Point { accumulator: word_at(data, 32 * k)?, queue: number_at(data, 32 * k + 32)?, batched: false })
    };
    let from = point(0)?;
    let at = Point { batched: flag_at(data, 32 * 4)?, ..point(2)? };
    let reached = Point { batched: flag_at(data, 32 * 7)?, ..point(5)? };
    Some(Staged { machine, from, at, reached, entries: Vec::new() })
}

/// The entries of the `Hub.stage` call a `Staged` log is of, among the calls `calls` of its transaction: the call
/// of the log's machine that starts where the log does and whose entries reach where it says. `queued` gives the
/// commitment of the queue's message at a position.
pub fn entries_of(staged: &Staged, calls: &[Vec<u8>], queued: impl Fn(u64) -> Option<Word>) -> Option<Vec<Entry>> {
    calls.iter().find_map(|call| {
        let (machine, candidate) = decode_stage_call(call)?;
        if machine != staged.machine || candidate.from != staged.from || candidate.at != staged.at {
            return None;
        }
        let mut reached = candidate.at;
        for entry in &candidate.entries {
            let commitment = match entry.kind {
                Kind::Queued => queued(reached.queue)?,
                Kind::Whole => aseity::commitment(&entry.first, &entry.second),
                Kind::Witnessed => aseity::witnessed_commitment(&entry.first),
                Kind::Reveal => {
                    let (c, index) = aseity::reveal_of(&entry.second)?;
                    aseity::Entry::Reveal { c, index }.commitment(&aseity::flat(&entry.first), &aseity::ZERO)
                }
            };
            reached = reached.after(entry.kind, &commitment);
        }
        (reached == staged.reached).then_some(candidate.entries)
    })
}

/// The `Hub.stage` calls carried inside a transaction's input as ABI `bytes`: a smart account's own calls are, in its
/// `executeSigned` and in an EntryPoint operation's call data, each the call's calldata whole, after the word that
/// says its length. Every place the selector starts a run of bytes so prefixed, and that reads as a stage call, is a
/// candidate. Nothing here says the hub ran it: `entries_of` takes only the candidate whose entries reach where the
/// hub's own `Staged` log says, which no other bytes can.
pub fn carried_stage_calls(input: &[u8]) -> Vec<Vec<u8>> {
    let selector = stage_selector();
    let mut found: Vec<Vec<u8>> = Vec::new();
    for at in 32..input.len().saturating_sub(3) {
        if input[at..at + 4] != selector {
            continue;
        }
        let Some(length) = number_at(input, at - 32).and_then(|n| usize::try_from(n).ok()) else { continue };
        let Some(call) = at.checked_add(length).and_then(|end| input.get(at..end)) else { continue };
        if decode_stage_call(call).is_some() && !found.iter().any(|f| f == call) {
            found.push(call.to_vec());
        }
    }
    found
}

/// The `Hub.stage` calls to `hub` in a transaction: its own input if it is one; else those its input carries (a smart
/// account's, `carried_stage_calls`), and every such call a trace of it (`debug_traceTransaction` with the call
/// tracer) shows, made from inside other contracts. Calldata in hex.
pub fn stage_calls(hub: &[u8; 20], transaction: &Value, trace: Option<&Value>) -> Vec<Vec<u8>> {
    let selector = stage_selector();
    let to_hub = |call: &Value| call["to"].as_str().and_then(|to| crate::unhex(to).ok()).is_some_and(|to| to == hub);
    let input = |call: &Value, key: &str| -> Option<Vec<u8>> {
        call[key].as_str().and_then(|text| crate::unhex(text).ok()).filter(|bytes| bytes.starts_with(&selector))
    };
    if to_hub(transaction)
        && let Some(own) = input(transaction, "input")
    {
        return vec![own];
    }
    let mut found = transaction["input"].as_str().and_then(|text| crate::unhex(text).ok()).map(|input| carried_stage_calls(&input)).unwrap_or_default();
    // A frame that reverted emitted no log, and neither did anything under it; only a plain call runs the hub's own
    // storage (a delegate call runs another's, a static call cannot stage).
    let mut stack: Vec<&Value> = trace.into_iter().filter(|call| call.get("error").is_none()).collect();
    while let Some(call) = stack.pop() {
        let plain = call["type"].as_str().is_none_or(|kind| kind.eq_ignore_ascii_case("CALL"));
        if plain
            && to_hub(call)
            && let Some(bytes) = input(call, "input")
        {
            found.push(bytes);
        }
        stack.extend(call["calls"].as_array().into_iter().flatten().filter(|inner| inner.get("error").is_none()));
    }
    found
}

/// Whether a transaction's stage calls are read without a trace: its own input is a call of `Hub.stage` to `hub`, or
/// carries such calls (`carried_stage_calls`). If not, only a trace shows them.
pub fn stages_directly(hub: &[u8; 20], transaction: &Value) -> bool {
    !stage_calls(hub, transaction, None).is_empty()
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
            (Entry::whole(b"first", &[9u8; 70]), aseity::commitment(b"first", &[9u8; 70])),
            (Entry::witnessed(&[3u8; 160]), aseity::witnessed_commitment(&[3u8; 160])),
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

    #[test]
    fn a_staged_log_takes_its_entries_from_its_call() {
        let entries = vec![
            (Entry::queued(), [7u8; 32]),
            (Entry::witnessed(&[3u8; 160]), aseity::witnessed_commitment(&[3u8; 160])),
        ];
        let from = Point::start([1u8; 32], 4);
        let (calls, reached) = stages(2, from, &entries, 100_000);
        let call = calls[0].data.clone();
        let log = Staged { machine: 2, from, at: from, reached, entries: Vec::new() };
        let queued = |position: u64| (position == 4).then_some([7u8; 32]);
        // The call among others of its transaction; one of another machine, and one that reaches elsewhere, are not.
        let (other, _) = stages(3, from, &entries, 100_000);
        let mut wrong = call.clone();
        let last = wrong.len() - 1;
        wrong[last] ^= 1;
        let found = entries_of(&log, &[other[0].data.clone(), wrong, call.clone()], queued).unwrap();
        assert_eq!(found, entries.iter().map(|(entry, _)| entry.clone()).collect::<Vec<_>>());
        assert_eq!(entries_of(&log, &[], queued), None);
        assert_eq!(entries_of(&log, &[call.clone()], |_| Some([8u8; 32])), None, "the queue's commitment is the log's");

        // Read from the transaction's input, or from a trace when a contract made the call.
        let hub = [0x11u8; 20];
        let direct = serde_json::json!({ "to": crate::hex(&hub), "input": crate::hex(&call) });
        assert_eq!(stage_calls(&hub, &direct, None), vec![call.clone()]);
        assert!(stages_directly(&hub, &direct));
        let account = serde_json::json!({ "to": crate::hex(&[0x22u8; 20]), "input": "0x1234" });
        assert!(!stages_directly(&hub, &account));
        let trace = serde_json::json!({
            "to": crate::hex(&[0x22u8; 20]), "input": "0x1234",
            "calls": [
                { "to": crate::hex(&[0x33u8; 20]), "input": crate::hex(&call) },
                { "to": crate::hex(&[0x44u8; 20]), "input": "0x", "calls": [{ "type": "CALL", "to": crate::hex(&hub), "input": crate::hex(&call) }] },
                { "type": "CALL", "to": crate::hex(&hub), "input": crate::hex(&other[0].data), "error": "execution reverted" },
                { "type": "CALL", "to": crate::hex(&[0x55u8; 20]), "error": "execution reverted",
                  "calls": [{ "type": "CALL", "to": crate::hex(&hub), "input": crate::hex(&other[0].data) }] },
                { "type": "DELEGATECALL", "to": crate::hex(&hub), "input": crate::hex(&other[0].data) },
                { "type": "STATICCALL", "to": crate::hex(&hub), "input": crate::hex(&other[0].data) }
            ]
        });
        assert_eq!(stage_calls(&hub, &account, Some(&trace)), vec![call.clone()]);

        // Carried in a smart account's input, as ABI bytes at any depth: read without a trace, and only the call
        // whose entries reach where the log says is taken.
        let bytes = |data: &[u8]| {
            let mut out = (data.len() as u128).to_be_bytes().to_vec();
            out.splice(0..0, [0u8; 16]);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(32) * 32, 0);
            out
        };
        let mut inner = vec![0xab, 0xcd, 0xef, 0x01];
        inner.extend([0u8; 64]);
        inner.extend(bytes(&call));
        inner.extend(bytes(&wrong_copy(&call)));
        let mut outer = vec![0x12, 0x34, 0x56, 0x78];
        outer.extend([7u8; 96]);
        outer.extend(bytes(&inner));
        let carried = serde_json::json!({ "to": crate::hex(&[0x22u8; 20]), "input": crate::hex(&outer) });
        assert!(stages_directly(&hub, &carried));
        let read = stage_calls(&hub, &carried, None);
        assert!(read.contains(&call));
        assert_eq!(entries_of(&log, &read, queued).unwrap(), entries.iter().map(|(entry, _)| entry.clone()).collect::<Vec<_>>());
    }

    /// A stage call with its last byte changed: it decodes, and its entries reach elsewhere.
    fn wrong_copy(call: &[u8]) -> Vec<u8> {
        let mut wrong = call.to_vec();
        let last = wrong.len() - 1;
        wrong[last] ^= 1;
        wrong
    }
}
