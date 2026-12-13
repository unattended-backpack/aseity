//! Posted batches (`docs/posted-batches.md`, step 2): payments posted to the hub in L1's order before anything about
//! them is settled, and an aggregate proof of their facts uploaded beside them.
//!
//! Posting. Asked to post, the operator takes its pooled payments whose entries no queue holds yet, proves their fact
//! nodes' aggregate (the canonical list tree, its top at the posted rate), and makes the transactions a page sends:
//! the aggregate's bytes appended to an upload in whole blocks (`Uploads.append`), the upload closed, and the batch
//! posted (`Hub.postBatch`). The batch's entries take their queue places when it lands, so every operator folds them
//! the same way, and no leaf is proven twice for ordering.
//!
//! Checking. Every batch the replica reads (`Batch`), whoever posted it, is checked once: its upload's bytes are read
//! back from the transactions that appended them, held to the fingerprint the hub logged, and the aggregate they hold
//! is verified natively against the word the hub computed from the entries. A landing that folds a batch's entries
//! takes its aggregate as a child of its root, which states the facts the fold needs.

use crate::chain::{Rpc, selector};
use crate::{Shared, hex, lock, say, unhex};
use hubsettle::{NodeProof, Plan, Report, Word};
use replica::PostedBatch;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The bytes the hub takes a block at a time (`Uploads.BLOCK`).
pub const BLOCK: usize = 4096;

/// The bytes one append carries: whole blocks, inside the 131,072 bytes a transaction the public pool takes.
pub const CHUNK: usize = 24 * BLOCK;

/// The entries one batch holds, at most (`Hub.MAX_BATCH`).
pub const MAX_BATCH: usize = 256;

/// `Uploads.Appended`.
const APPENDED: &str = "Appended(bytes32,address,uint256)";

/// A batch as this operator judged it: its aggregate, which verified, or why it is refused.
#[derive(Clone)]
pub enum Checked {
    Valid(NodeProof),
    Invalid(String),
}

/// `Uploads.fingerprint` of `bytes`: the chain of their blocks' hashes, and their length.
pub fn fingerprint(bytes: &[u8]) -> Word {
    let mut chain = [0u8; 32];
    for block in bytes.chunks(BLOCK) {
        chain = keccak256::hash(&[&chain[..], &keccak256::hash(block)[..]].concat());
    }
    let mut tag = [0u8; 32];
    tag[..10].copy_from_slice(b"pcs/upload");
    keccak256::hash(&[&tag[..], &chain[..], &word_of(bytes.len() as u64)[..]].concat())
}

fn word_of(n: u64) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    word
}

/// The uploads contract the hub deployed (`Hub.uploads`).
pub fn uploads_of(rpc: &Rpc, hub: &str) -> Result<String, String> {
    let word = rpc.call_word(hub, "uploads()")?;
    Ok(hex(&word[12..]))
}

/// An upload's bytes, read back from the `append` calls its `Appended` logs point at, in order. Each must call the
/// uploads contract directly: an append made from inside another contract is not read here.
pub fn fetch(rpc: &Rpc, uploads: &str, id: &Word, from: u64, log_range: u64) -> Result<Vec<u8>, String> {
    let topic = hex(&keccak256::hash(APPENDED.as_bytes()));
    let head = rpc.block_number()?;
    let mut logs = Vec::new();
    let mut at = from;
    while at <= head {
        let to = (at + log_range - 1).min(head);
        logs.extend(rpc.logs_topics(uploads, at, to, json!([topic, hex(id)]))?);
        at = to + 1;
    }
    let append = selector("append(uint256,bytes)");
    let mut bytes = Vec::new();
    for log in &logs {
        let hash = log["transactionHash"].as_str().ok_or("an Appended log has no transaction")?;
        let tx = rpc.request("eth_getTransactionByHash", json!([hash]))?;
        if !tx["to"].as_str().is_some_and(|to| to.eq_ignore_ascii_case(uploads)) {
            return Err(format!("upload {} was appended to from inside a contract ({hash})", hex(id)));
        }
        let input = unhex(tx["input"].as_str().ok_or("a transaction has no input")?)?;
        if input.get(..4) != Some(&append[..]) {
            return Err(format!("{hash} is no append"));
        }
        let length = input.get(4 + 64..4 + 96).map(|w| u64::from_be_bytes(w[24..].try_into().unwrap()) as usize);
        let chunk = length.and_then(|n| input.get(4 + 96..4 + 96 + n)).ok_or("an append's bytes do not read")?;
        bytes.extend_from_slice(chunk);
        let logged = unhex(log["data"].as_str().unwrap_or("0x"))?;
        if logged.get(24..32).map(|w| u64::from_be_bytes(w.try_into().unwrap())) != Some(bytes.len() as u64) {
            return Err(format!("upload {}: the appends do not add up to the lengths logged", hex(id)));
        }
    }
    Ok(bytes)
}

/// Whether `bytes` are the upload of `batch` and hold an aggregate that proves the batch's word, inside the caps.
pub fn check(batch: &PostedBatch, bytes: &[u8]) -> Result<NodeProof, String> {
    if bytes.len() as u64 != batch.length || fingerprint(bytes) != batch.fingerprint {
        return Err("the bytes read back are not the upload the hub fingerprinted".to_string());
    }
    let node = hubsettle::node_of(bytes).ok_or("the upload holds no node")?;
    if node.claim.word() != batch.word {
        return Err("the aggregate claims another word than the batch's entries make".to_string());
    }
    hub::check_node(&node).map_err(|why| format!("the aggregate is outside the caps: {why:?}"))?;
    if !node.verify() {
        return Err("the aggregate does not verify".to_string());
    }
    Ok(node)
}

/// Where checked aggregates are kept, a file each, so a restart reads none back from the chain.
fn folder(shared: &Shared) -> std::path::PathBuf {
    shared.settings.data.join("batches")
}

/// Check, once each, every batch the replica has read: run beside the watcher.
pub fn watch(shared: Arc<Shared>) {
    let rpc = Rpc::new(&shared.settings.rpc);
    let mut uploads: Option<String> = None;
    loop {
        let next = {
            let state = lock(&shared);
            state.replica.batches.iter().find(|b| !state.batches.contains_key(&b.id)).cloned()
        };
        let Some(batch) = next else {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        };
        let kept = folder(&shared).join(format!("{}.node", &hex(&batch.id)[2..]));
        let bytes = match std::fs::read(&kept) {
            Ok(bytes) => Ok(bytes),
            Err(_) => {
                if uploads.is_none() {
                    uploads = uploads_of(&rpc, &shared.settings.hub).ok();
                }
                match &uploads {
                    Some(address) => fetch(&rpc, address, &batch.upload, shared.settings.from_block, shared.settings.log_range),
                    None => Err("the hub names no uploads contract".to_string()),
                }
            }
        };
        let checked = match bytes {
            // The node may not be reachable now: try again later, without a verdict.
            Err(error) if error.contains("eth_") => {
                say(&format!("batch {}: its upload could not be read now: {error}", hex(&batch.id)));
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
            Err(error) => Checked::Invalid(error),
            Ok(bytes) => match check(&batch, &bytes) {
                Ok(node) => {
                    let _ = std::fs::create_dir_all(folder(&shared));
                    let _ = std::fs::write(&kept, &bytes);
                    Checked::Valid(node)
                }
                Err(error) => Checked::Invalid(error),
            },
        };
        match &checked {
            Checked::Valid(_) => say(&format!("batch {}: {} entries, its aggregate verifies", hex(&batch.id), batch.entries.len())),
            Checked::Invalid(why) => say(&format!("batch {} is refused here: {why}", hex(&batch.id))),
        }
        lock(&shared).batches.insert(batch.id, checked);
    }
}

/// The ABI encoding of `append(nonce, chunk)`.
fn append_call(nonce: u64, chunk: &[u8]) -> Vec<u8> {
    let mut data = selector("append(uint256,bytes)");
    data.extend(word_of(nonce));
    data.extend(word_of(64));
    data.extend(word_of(chunk.len() as u64));
    data.extend(chunk);
    while (data.len() - 4) % 32 != 0 {
        data.push(0);
    }
    data
}

/// The ABI encoding of `postBatch(nonce, entries)`, each entry `(machine, program, fact, first)`.
fn post_call(nonce: u64, entries: &[(u64, Word, Word, Vec<u8>)]) -> Vec<u8> {
    let mut data = selector("postBatch(uint256,(uint256,bytes32,bytes32,bytes)[])");
    data.extend(word_of(nonce));
    data.extend(word_of(64));
    data.extend(word_of(entries.len() as u64));
    let tuples: Vec<Vec<u8>> = entries
        .iter()
        .map(|(machine, program, fact, first)| {
            let mut t = word_of(*machine).to_vec();
            t.extend(program);
            t.extend(fact);
            t.extend(word_of(128));
            t.extend(word_of(first.len() as u64));
            t.extend(first);
            t.resize(t.len().div_ceil(32) * 32, 0);
            t
        })
        .collect();
    let mut offset = 32 * entries.len() as u64;
    for t in &tuples {
        data.extend(word_of(offset));
        offset += t.len() as u64;
    }
    for t in tuples {
        data.extend(t);
    }
    data
}

/// Post the pool's payments as one batch, or those of them `only` names by word: prove their aggregate and make the
/// transactions that upload it and post the batch. Returns the frame a page is sent: the transactions, in order, and
/// what the batch holds.
pub fn post(shared: &Shared, only: Option<&[Word]>) -> Result<Value, String> {
    let held: Vec<crate::facts::Held> = {
        let state = lock(shared);
        state
            .facts
            .iter()
            .filter(|f| only.is_none_or(|words| words.contains(&f.word())))
            .filter(|f| {
                let Some((machine, first)) = &f.route else { return false };
                let commitment = aseity::fact_commitment(&aseity::flat(first), &f.word());
                state.replica.machines.get(*machine as usize).is_some_and(|followed| {
                    followed.facts == Some(f.program) && !followed.queue.iter().any(|q| q.commitment == commitment)
                })
            })
            .take(MAX_BATCH)
            .cloned()
            .collect()
    };
    if held.is_empty() {
        return Err("this operator holds no payment to post".to_string());
    }
    let uploads = uploads_of(&Rpc::new(&shared.settings.rpc), &shared.settings.hub)?;
    let began = Instant::now();
    let mut report = Report::default();
    let nodes: Vec<NodeProof> = held.iter().map(|f| f.node.clone()).collect();
    let plan: Plan = shared.settings.plan;
    let aggregate = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hubsettle::prove_aggregate(&nodes, &plan, &mut report)))
        .map_err(|_| "the aggregate did not prove: see the operator's log".to_string())?;
    let bytes = hubsettle::node_bytes(&aggregate);
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    let mut transactions: Vec<Value> =
        bytes.chunks(CHUNK).map(|chunk| json!({ "to": uploads, "data": hex(&append_call(nonce, chunk)) })).collect();
    let mut close = selector("close(uint256)");
    close.extend(word_of(nonce));
    transactions.push(json!({ "to": uploads, "data": hex(&close) }));
    let entries: Vec<(u64, Word, Word, Vec<u8>)> = held
        .iter()
        .map(|f| {
            let (machine, first) = f.route.clone().expect("a posted payment has its route");
            (machine, f.program, f.fact, first)
        })
        .collect();
    transactions.push(json!({ "to": shared.settings.hub, "data": hex(&post_call(nonce, &entries)) }));
    say(&format!(
        "batch of {} payments: aggregate {} bytes in {:.1} s, {} transactions",
        held.len(),
        bytes.len(),
        began.elapsed().as_secs_f64(),
        transactions.len()
    ));
    Ok(json!({
        "type": "batch", "entries": held.len(), "bytes": bytes.len(), "seconds": began.elapsed().as_secs_f64(),
        "fingerprint": hex(&fingerprint(&bytes)), "transactions": transactions,
    }))
}

/// The batches a landing must take as children of its root: each that holds an entry of a run it folds, `runs`
/// naming per machine the queue places `from..to` its step consumes. Their aggregates, with the facts each states.
pub fn for_landing(shared: &Shared, runs: &[(u64, u64, u64)]) -> Result<Vec<(NodeProof, Vec<(Word, Word)>)>, String> {
    let state = lock(shared);
    let mut out = Vec::new();
    for batch in &state.replica.batches {
        let folded = batch
            .entries
            .iter()
            .any(|e| runs.iter().any(|&(machine, from, to)| e.machine == machine && (from..to).contains(&e.index)));
        if !folded {
            continue;
        }
        match state.batches.get(&batch.id) {
            Some(Checked::Valid(node)) => out.push((node.clone(), batch.facts())),
            Some(Checked::Invalid(why)) => return Err(format!("batch {} folded here is refused: {why}", hex(&batch.id))),
            None => return Err(format!("batch {} is not checked yet", hex(&batch.id))),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fingerprint is `Uploads.fingerprint`'s, whatever the length's last block.
    #[test]
    fn a_fingerprint_chains_whole_blocks_and_one_short_one() {
        let bytes: Vec<u8> = (0..3 * BLOCK + 100).map(|k| k as u8).collect();
        let mut chain = [0u8; 32];
        for block in [&bytes[..BLOCK], &bytes[BLOCK..2 * BLOCK], &bytes[2 * BLOCK..3 * BLOCK], &bytes[3 * BLOCK..]] {
            chain = keccak256::hash(&[&chain[..], &keccak256::hash(block)[..]].concat());
        }
        let mut tag = [0u8; 32];
        tag[..10].copy_from_slice(b"pcs/upload");
        assert_eq!(fingerprint(&bytes), keccak256::hash(&[&tag[..], &chain[..], &word_of(bytes.len() as u64)[..]].concat()));
    }

    /// The calls are ABI-encoded: words after the selector.
    #[test]
    fn the_calls_are_whole_words() {
        assert_eq!((append_call(7, &[1, 2, 3]).len() - 4) % 32, 0);
        let post = post_call(7, &[(1, [2; 32], [3; 32], vec![4; 33]), (5, [6; 32], [7; 32], vec![])]);
        assert_eq!((post.len() - 4) % 32, 0);
        assert_eq!(&post[4 + 64..4 + 96], &word_of(2));
    }
}
