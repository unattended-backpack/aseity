//! Facts: what fact programs' proofs make, stated by the hub for any contract to read (`Hub.settleTree`, `Hub.isFact`).
//!
//! An operator takes a fact as a fact node: a proof of the hub's own join, made by whoever holds the fact program's
//! proof (`hub::prove_fact`), so the operator needs neither the program nor its proof, only the join it verifies
//! every node against. A fact is about no machine and no history: any operator may settle any fact it holds, in any
//! order, beside any machines, and two operators that hold the same fact settle the same thing. So facts are pooled
//! as they come, passed between operators on a gossip topic of their own, and every pooled fact goes into the next
//! settlement asked for, whatever machines it moves.

use crate::{Shared, hex, lock, say, unhex};
use hubsettle::{Claim, NodeProof, Word};
use serde_json::json;

/// The facts an operator pools, and settles in one root, at most.
pub const MAX_FACTS: usize = 256;

/// A fact node's bytes, at most: a node's proof is about 300 KB.
pub const MAX_FACT_BYTES: usize = 2 * 1024 * 1024;

/// A fact held for the next settlement: what it states, the node that proves it, and for a payment the machine its
/// settlement routes it to and the fact entry's first stream (`Hub.route`, `docs/contention.md`).
#[derive(Clone)]
pub struct Held {
    pub program: Word,
    pub fact: Word,
    pub node: NodeProof,
    pub route: Option<(u64, Vec<u8>)>,
}

/// What a fact's bytes start with when they carry a route: these ten bytes, the machine in eight, the first stream's
/// length in four, the first stream, then the node's bytes.
const ROUTE: &[u8; 10] = b"pcs/route\0";

/// A fact node's bytes `node` with the route to `machine` of the fact entry whose first stream is `first`: what the
/// pool keeps and a peer is sent.
#[allow(dead_code, reason = "the payment fact's route, which step 6e retires")]
pub fn routed_bytes(machine: u64, first: &[u8], node: &[u8]) -> Vec<u8> {
    let mut out = ROUTE.to_vec();
    out.extend_from_slice(&machine.to_be_bytes());
    out.extend_from_slice(&(first.len() as u32).to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(node);
    out
}

/// A fact's bytes read as their route, if they carry one, and the node's bytes.
fn split_route(bytes: &[u8]) -> Option<(Option<(u64, Vec<u8>)>, &[u8])> {
    let Some(rest) = bytes.strip_prefix(ROUTE.as_slice()) else { return Some((None, bytes)) };
    let machine = u64::from_be_bytes(rest.get(..8)?.try_into().ok()?);
    let length = u32::from_be_bytes(rest.get(8..12)?.try_into().ok()?) as usize;
    let first = rest.get(12..12usize.checked_add(length)?)?;
    Some((Some((machine, first.to_vec())), &rest[12 + length..]))
}

/// Whether `route` routes the fact `fact` of `program`: the machine takes that program's facts (`Accepts`), and the
/// entry's first stream is of a payment whose fact on that machine is `fact`.
fn routes(shared: &Shared, program: &Word, fact: &Word, (machine, first): &(u64, Vec<u8>)) -> Result<(), String> {
    let state = lock(shared);
    let followed = state.replica.machines.get(*machine as usize).ok_or("the route names no machine")?;
    if followed.facts != Some(*program) {
        return Err("the machine the route names takes no facts of this program".to_string());
    }
    // The one routed fact was a shielded payment's, a posted entry since step 6b of `docs/posted-batches.md`.
    let _ = (fact, first);
    Err("no machine takes routed facts: the payment fact is retired".to_string())
}

impl Held {
    /// The fact's word (`Hub.factWord`): what names it here, on the network, and in a settlement's set.
    pub fn word(&self) -> Word {
        hub::word_fact(&self.program, &self.fact)
    }
}

/// Where the pooled facts are kept, a file each, so a restart keeps them.
fn folder(shared: &Shared) -> std::path::PathBuf {
    shared.settings.data.join("facts")
}

pub fn path(shared: &Shared, word: &Word) -> std::path::PathBuf {
    folder(shared).join(format!("{}.node", &hex(word)[2..]))
}

/// Why a fact was not taken.
pub enum Refused {
    /// It is no proof of a fact: whoever sent it sent something false, or no node at all.
    Invalid(String),
    /// It is a fact, but is not taken now: the pool is full.
    Not(String),
}

impl Refused {
    pub fn text(&self) -> &str {
        match self {
            Refused::Invalid(text) | Refused::Not(text) => text,
        }
    }
}

/// Take a fact node's bytes (`ws::node_bytes`) into the pool, after checking that it proves a fact under the join.
/// Returns the fact's word and whether it is new here. A new fact is kept on disk and announced to the peers.
pub fn take(shared: &Shared, bytes: &[u8]) -> Result<(Word, bool), Refused> {
    if bytes.len() > MAX_FACT_BYTES {
        return Err(Refused::Invalid("a fact node is at most 2 MiB".to_string()));
    }
    let (route, node) = split_route(bytes).ok_or_else(|| Refused::Invalid("a route that does not read".to_string()))?;
    let node = crate::ws::node_of(node).ok_or_else(|| Refused::Invalid("these bytes are no node".to_string()))?;
    let Claim::Fact { program, fact } = node.claim else {
        return Err(Refused::Invalid("the node claims no fact".to_string()));
    };
    if let Some(route) = &route {
        routes(shared, &program, &fact, route).map_err(Refused::Invalid)?;
    }
    let held = Held { program, fact, node, route };
    let word = held.word();
    {
        // A fact pooled with no route takes the route a later copy brings.
        let mut state = lock(shared);
        if let Some(pooled) = state.facts.iter_mut().find(|f| f.word() == word) {
            let routed = pooled.route.is_none() && held.route.is_some();
            if routed {
                pooled.route = held.route.clone();
                crate::project_routes(shared, &mut state);
                drop(state);
                let _ = std::fs::write(path(shared, &word), bytes);
            }
            return Ok((word, routed));
        }
    }
    // A node's own verification: the join's bytecode, and the claim it defers. A second or so, outside the lock.
    if !held.node.verify() {
        return Err(Refused::Invalid("the node does not prove its fact".to_string()));
    }
    {
        let mut state = lock(shared);
        if state.facts.iter().any(|f| f.word() == word) {
            return Ok((word, false));
        }
        if state.facts.len() >= MAX_FACTS {
            return Err(Refused::Not(format!("this operator holds {MAX_FACTS} facts already")));
        }
        let routed = held.route.is_some();
        state.facts.push(held);
        // A payment is in its machine's run from now on, as the route the next settlement makes: a wallet sees it
        // there at once, and may spend what it pays once it lands.
        if routed {
            crate::project_routes(shared, &mut state);
        }
    }
    let _ = std::fs::create_dir_all(folder(shared));
    let _ = std::fs::write(path(shared, &word), bytes);
    say(&format!("fact {} of program {} taken into the pool", hex(&word), hex(&program)));
    if let Some(gossip) = &shared.gossip {
        gossip.announce_fact(&word);
    }
    Ok((word, true))
}

/// The bytes of a pooled fact's node, as a peer is sent them.
pub fn bytes_of(shared: &Shared, word: &Word) -> Option<Vec<u8>> {
    std::fs::read(path(shared, word)).ok().filter(|bytes| bytes.len() <= MAX_FACT_BYTES)
}

/// Whether the pool holds the fact of `word`.
pub fn holds(shared: &Shared, word: &Word) -> bool {
    lock(shared).facts.iter().any(|f| f.word() == *word)
}

/// The words of the pooled facts.
pub fn words(shared: &Shared) -> Vec<Word> {
    lock(shared).facts.iter().map(Held::word).collect()
}

/// At start: the facts a previous run kept, each checked again.
pub fn restore(shared: &Shared) {
    let Ok(entries) = std::fs::read_dir(folder(shared)) else { return };
    let mut taken = 0;
    for entry in entries.flatten() {
        let Ok(bytes) = std::fs::read(entry.path()) else { continue };
        match take(shared, &bytes) {
            Ok(_) => taken += 1,
            Err(refused) => {
                say(&format!("a kept fact {} was dropped: {}", entry.path().display(), refused.text()));
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    if taken > 0 {
        say(&format!("{taken} kept facts taken back into the pool"));
    }
}

/// The Merkle root a settlement keeps of its facts (`Hub.factRoot`): the facts' words, zeros up to the next power
/// of two, each pair hashed a level at a time.
#[cfg(test)]
pub fn root(stated: &[(Word, Word)]) -> Word {
    hubsettle::fact_root(&stated.iter().map(|(program, fact)| hub::word_fact(program, fact)).collect::<Vec<_>>())
}

/// Where the hub last stated that `program` made `fact`, and the path `Hub.isFact` takes there: the set's root, the
/// fact's place in it, and the siblings. The `Stated` logs of the program are read from the newest block back, a
/// `log_range` at a time; the set's other facts are logged in the same block, under its root.
pub fn path_of(shared: &Shared, program: &Word, fact: &Word) -> Result<(Word, u64, Vec<Word>), String> {
    let settings = &shared.settings;
    let rpc = crate::chain::Rpc::new(&settings.rpc);
    let topic = hex(&keccak256::hash(b"Stated(bytes32,bytes32,bytes32,uint256)"));
    let word_at = |data: &[u8], k: usize| -> Option<Word> { data.get(32 * k..32 * k + 32)?.try_into().ok() };
    let mut to = rpc.block_number()?;
    let found = loop {
        let from = to.saturating_sub(settings.log_range - 1).max(settings.from_block);
        let logs = rpc.logs_topics(&settings.hub, from, to, json!([topic, hex(program)]))?;
        let hit = logs.iter().rev().find_map(|log| {
            let data = unhex(log["data"].as_str()?).ok()?;
            (word_at(&data, 0)? == *fact).then(|| Some((word_of(log["topics"][2].as_str()?)?, crate::chain::quantity(&log["blockNumber"]).ok()?)))?
        });
        if let Some(hit) = hit {
            break hit;
        }
        if from <= settings.from_block {
            return Err("the hub has stated no such fact".to_string());
        }
        to = from - 1;
    };
    let (root, block) = found;
    let mut set: Vec<(u64, Word)> = rpc
        .logs_topics(&settings.hub, block, block, json!([topic, null, hex(&root)]))?
        .iter()
        .filter_map(|log| {
            let data = unhex(log["data"].as_str()?).ok()?;
            let index = u64::from_be_bytes(word_at(&data, 1)?[24..].try_into().ok()?);
            Some((index, hub::word_fact(&word_of(log["topics"][1].as_str()?)?, &word_at(&data, 0)?)))
        })
        .collect();
    set.sort_by_key(|entry| entry.0);
    set.dedup_by_key(|entry| entry.0);
    let words: Vec<Word> = set.iter().map(|entry| entry.1).collect();
    if set.iter().enumerate().any(|(k, entry)| entry.0 != k as u64) || hubsettle::fact_root(&words) != root {
        return Err("the hub's logs of that set do not add up to its root".to_string());
    }
    let index = words.iter().position(|word| *word == hub::word_fact(program, fact)).expect("the fact is in its set");
    Ok((root, index as u64, hubsettle::fact_path(&words, index)))
}

/// The words of the facts that `Hub.Stated` logs among `logs` name: `program` is the first indexed topic, and
/// `fact` the data's first word.
pub fn stated_in(logs: &[serde_json::Value]) -> Vec<Word> {
    let topic = hex(&keccak256::hash(b"Stated(bytes32,bytes32,bytes32,uint256)"));
    logs.iter()
        .filter(|log| log["topics"][0].as_str().is_some_and(|t| t.eq_ignore_ascii_case(&topic)))
        .filter_map(|log| {
            let program = word_of(log["topics"][1].as_str()?)?;
            let data = unhex(log["data"].as_str()?).ok()?;
            let fact: Word = data.get(..32)?.try_into().ok()?;
            Some(hub::word_fact(&program, &fact))
        })
        .collect()
}

/// Whether the hub has stated a settlement's facts: `Hub.factSets` of the root of each set it states them in, `sets`
/// holding how many facts each takes, in order (each part of a settlement states its own; none means one set of
/// all). No facts are stated already.
pub fn stated_on_chain(rpc: &crate::chain::Rpc, hub: &str, stated: &[(Word, Word)], sets: &[usize]) -> bool {
    let whole = [stated.len()];
    let sets = if sets.is_empty() { &whole[..] } else { sets };
    // A leaf under the batch fact program stands for the batch fact the hub recorded for the batch (`Hub._leafWord`).
    let words: Option<Vec<Word>> = stated
        .iter()
        .map(|(program, fact)| {
            if *program == hub::posted::BATCH_FACT {
                rpc.call_words(hub, "batchFacts(bytes32)", &[*fact]).ok()?.get(..32)?.try_into().ok()
            } else {
                Some(hub::word_fact(program, fact))
            }
        })
        .collect();
    let Some(words) = words else { return false };
    let mut at = 0;
    sets.iter().all(|&n| {
        let set = &words[at.min(words.len())..(at + n).min(words.len())];
        at += n;
        set.is_empty()
            || rpc
                .call_words(hub, "factSets(bytes32)", &[hubsettle::fact_root(set)])
                .is_ok_and(|count| count.iter().any(|&byte| byte != 0))
    })
}

/// A fact as a page or a peer names it: its word in hex.
pub fn word_of(text: &str) -> Option<Word> {
    unhex(text).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    /// The root of a set of facts is `Hub.factRoot`'s: one fact is its own; two are hashed as a pair.
    #[test]
    fn the_root_of_a_set_of_facts() {
        let a = ([1; 32], [2; 32]);
        let b = ([3; 32], [4; 32]);
        assert_eq!(super::root(&[a]), hub::word_fact(&a.0, &a.1));
        assert_eq!(
            super::root(&[a, b]),
            keccak256::hash_pair(&hub::word_fact(&a.0, &a.1), &hub::word_fact(&b.0, &b.1))
        );
        let c = ([5; 32], [6; 32]);
        let left = keccak256::hash_pair(&hub::word_fact(&a.0, &a.1), &hub::word_fact(&b.0, &b.1));
        let right = keccak256::hash_pair(&hub::word_fact(&c.0, &c.1), &[0; 32]);
        assert_eq!(super::root(&[a, b, c]), keccak256::hash_pair(&left, &right));
    }
}
