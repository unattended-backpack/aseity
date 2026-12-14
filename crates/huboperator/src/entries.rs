//! Posted entries (plan v4, step 6d of `docs/posted-batches.md`): a message handed over with its credential's proof
//! is checked here as the hub checks it at append, its message node is proven, and it waits in the pool of entries.
//! [`post`] proves the pool's aggregate and makes the transactions that upload it, append each entry, close the
//! upload and post the batch (`Hub.postMessages`), the aggregate's deferred claim beside it. A landing that crosses a
//! batch's marker states the batch's fact by a batch node over the aggregate ([`for_landing`]), which records the
//! batch as accepted before any step crosses it.

use crate::batches::uploads_of;
use crate::chain::Rpc;
use crate::{Shared, hex, lock, say};
use aseity::posted::{Entry, Outputs};
use hubsettle::{App, NodeProof, Plan, Report, Word};
use lean_vm_core::StableProver;
use serde_json::{Value, json};
use std::time::Instant;

/// The most entries a batch holds (`Uploads.MAX_ENTRIES`).
pub const MAX_ENTRIES: usize = 256;

/// An entry in the pool: the entry, its message node, and its message word.
#[derive(Clone)]
pub struct Pooled {
    pub entry: Entry,
    pub node: NodeProof,
    pub word: Word,
}

/// The credential program a machine of the kind named `kind` fixes for messages of kind `message`, if any.
pub fn credential(kind: &str, message: u64) -> Option<&'static App> {
    match (kind, message) {
        ("brainfuck", machine::KIND_MESSAGE) => Some(hubsettle::bf_credential()),
        ("coins", coins::SPEND) => Some(coinsapp::spend_program()),
        ("shielded", shielded::SPEND) => Some(shieldedapp::spend_program()),
        ("shielded", shielded::REVEAL) => Some(shieldedapp::reveal_program()),
        _ => None,
    }
}

/// Take an entry handed over with its credential's proof (`proof`, the VM proof's bytes) into the pool: the hub's
/// checks at append (the machine fixed the program for the kind; the outputs read, name this chain, hub and machine,
/// and sign the payload), the credential's proof, then its message node. Returns the message word.
pub fn take(shared: &Shared, entry: Entry, proof: Vec<u8>) -> Result<Word, String> {
    let (kind, spent) = {
        let state = lock(shared);
        let followed = state.replica.machines.get(entry.machine as usize).ok_or("no such machine")?;
        let kind = followed.kind().ok_or("this operator does not follow the machine")?;
        // A tag the machine's run has spent: the entry can never apply (a repeatable machine records none).
        let spent = Outputs::read(&entry.outputs).is_some_and(|o| {
            followed.follow.as_ref().is_some_and(|f| o.tags.iter().any(|t| f.standard().tags.contains(t)))
        });
        (kind, spent)
    };
    if spent {
        return Err("a tag of this entry is spent in the machine's run: it does not apply".to_string());
    }
    let app = credential(kind, entry.kind).ok_or("the machine takes no message of this kind")?;
    if entry.pid != app.id() {
        return Err("the machine fixed another program for this kind".to_string());
    }
    let outputs = Outputs::read(&entry.outputs).ok_or("the outputs do not read")?;
    let hub: [u8; 20] = crate::unhex(&shared.settings.hub)?.try_into().map_err(|_| "the hub is no address")?;
    if outputs.chain != shared.settings.chain_id || outputs.hub != hub || outputs.machine != entry.machine {
        return Err("the outputs are for another chain, hub or machine".to_string());
    }
    if outputs.msg_hash != keccak256::hash(&entry.payload) || entry.payload.len() > aseity::posted::MAX_STREAM {
        return Err("the outputs do not sign the payload".to_string());
    }
    let word = aseity::posted::message_word(entry.machine, entry.kind, &entry.pid, &entry.outputs);
    if lock(shared).entries.iter().any(|p| p.word == word && p.entry == entry) {
        return Ok(word);
    }
    let credential = hub::CredentialProof { program: entry.pid, outputs: keccak256::hash(&entry.outputs), proof };
    if !credential.verify(app) {
        return Err("the credential's proof does not verify".to_string());
    }
    let at = Instant::now();
    let (node, _) = hub::prove_message::<StableProver>(app, &credential, entry.machine, entry.kind, hub::caps::LOG_INV_RATE)
        .map_err(|e| format!("the message node does not prove: {e:?}"))?;
    say(&format!("entry for machine {}: message node in {:.1} s", entry.machine, at.elapsed().as_secs_f64()));
    let mut state = lock(shared);
    if state.entries.len() >= MAX_ENTRIES * 4 {
        return Err("the pool of entries is full".to_string());
    }
    state.entries.push(Pooled { entry, node, word });
    Ok(word)
}

/// A Brainfuck program and its input handed over whole: made an entry under a credential of this operator's own, a
/// fresh secret and nonce, and taken into the pool. Brainfuck carries the credential and ignores it but for its
/// expiry (plan v4, decision 19), so whoever proves it, the message is the same. The expiry is the furthest the
/// machine's window allows, its latest batch end's epoch plus the lifetime; a machine that has ended no batch yet,
/// or none for longer than the lifetime, has no window, and its next batch refuses the entry and opens one. Returns
/// the message word, and whether the entry falls in the window now.
pub fn brainfuck(shared: &Shared, machine: u64, program: &[u8], input: &[u8]) -> Result<(Word, bool), String> {
    if program.len() > machine::MAX_BYTES || input.len() > machine::MAX_BYTES {
        return Err("a Brainfuck program and its input are each at most 32,767 bytes".to_string());
    }
    let end = {
        let state = lock(shared);
        let followed = state.replica.machines.get(machine as usize).ok_or("no such machine")?;
        if followed.kind() != Some("brainfuck") {
            return Err("a message reaches this machine through its vault, or as an entry with its credential's proof".to_string());
        }
        followed.follow.as_ref().map_or(0, |f| f.standard().end)
    };
    let rules = &machine::RULES;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) >> rules.epoch_log;
    let expiry = end + rules.life;
    let hub: [u8; 20] = crate::unhex(&shared.settings.hub)?.try_into().map_err(|_| "the hub is no address")?;
    let place = aseity::posted::Place { chain: shared.settings.chain_id, hub, machine };
    let (entry, proof) = bf_entry(&place, machine::payload(program, input), expiry)?;
    Ok((take(shared, entry, proof)?, expiry >= now))
}

/// A Brainfuck entry of `payload` under a credential of this operator's own, a fresh secret and nonce, good until
/// the epoch `expiry`: the entry and its credential's proof.
fn bf_entry(place: &aseity::posted::Place, payload: Vec<u8>, expiry: u64) -> Result<(Entry, Vec<u8>), String> {
    let (secret, x): (Word, Word) = (rand::random(), rand::random());
    let outputs = machine::credential(place, &secret, &x, expiry, &payload);
    let entry = Entry {
        machine: place.machine,
        kind: machine::KIND_MESSAGE,
        pid: hubsettle::bf_credential().id(),
        outputs: outputs.bytes(),
        payload,
    };
    let streams = hubsettle::bf_credential_streams(place, &secret, &x, expiry, &outputs.msg_hash);
    let proof = hubsettle::prove_credential(hubsettle::bf_credential(), &keccak256::hash(&entry.outputs), streams, &mut rand::rng())
        .map_err(|e| format!("the credential does not prove: {e}"))?;
    Ok((entry, proof.proof))
}

/// The rules a machine of the kind named `kind` fixes for posted batches.
pub fn rules_of(kind: &str) -> Option<aseity::Rules> {
    match kind {
        "brainfuck" => Some(machine::RULES),
        "coins" => Some(coins::RULES),
        "shielded" => Some(shielded::RULES),
        _ => None,
    }
}

/// The epoch the clock is in now, by `rules`.
pub fn epoch_now(rules: &aseity::Rules) -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) >> rules.epoch_log
}

/// Whether a machine whose latest batch end is in epoch `end` needs priming: an entry a batch posted now (or within
/// the epoch) carries could not apply, its expiry past the window `end + life` (on a machine with anchors, past the
/// newest anchor's). A fresh machine's `end` is 0, so it needs priming until a batch ends on it.
pub fn stale(end: u64, rules: &aseity::Rules) -> bool {
    end + rules.life < epoch_now(rules) + 1
}

/// Prime every machine that needs it (`stale`) and has a kind this operator follows: a primer for each, an entry
/// under a fresh credential of this operator's own that the machine's next batch refuses (expired, or a spend under
/// an anchor no batch end records), posted together as one batch. The batch's close records a batch end on each
/// machine, and the window opens for the entries after it. Returns the frame a page is sent, as [`post`] does; the
/// pool's other entries stay for the next post, which then applies them.
pub fn prime(shared: &Shared) -> Result<Value, String> {
    let hub: [u8; 20] = crate::unhex(&shared.settings.hub)?.try_into().map_err(|_| "the hub is no address")?;
    let wanting: Vec<(u64, &'static str)> = {
        let state = lock(shared);
        state
            .replica
            .machines
            .iter()
            .enumerate()
            .filter_map(|(index, m)| {
                let kind = m.kind()?;
                let rules = rules_of(kind)?;
                let end = m.follow.as_ref().map_or(0, |f| f.standard().end);
                stale(end, &rules).then_some((index as u64, kind))
            })
            .collect()
    };
    if wanting.is_empty() {
        return Err("no machine needs priming: a batch has ended on each within its lifetime".to_string());
    }
    let mut words = Vec::new();
    for (machine, kind) in wanting {
        let place = aseity::posted::Place { chain: shared.settings.chain_id, hub, machine };
        let (entry, proof) = match kind {
            "brainfuck" => bf_entry(&place, machine::payload(b"", b""), 0)?,
            "coins" => {
                let place = coins::Place { chain: place.chain, hub, machine };
                let (entry, proof) = coinsapp::entry_of(&place, &rand::random(), &[], 0, &mut rand::rng())?;
                (entry, proof.proof)
            }
            _ => {
                let made = shieldedwallet::primer(place, &rand::random(), &mut rand::rng())?;
                parse(&made.body).ok_or("the primer does not read")?
            }
        };
        let word = take(shared, entry, proof)?;
        say(&format!("primer for machine {machine} ({kind}) pooled"));
        words.push(word);
    }
    let primers: Vec<Pooled> = lock(shared).entries.iter().filter(|p| words.contains(&p.word)).cloned().collect();
    post_these(shared, primers)
}

/// An entry and its credential's proof as a page or a wallet hands them over: `{entry: {machine, kind, pid, outputs,
/// payload}, proof}`, the streams and the proof in hex.
pub fn parse(body: &Value) -> Option<(Entry, Vec<u8>)> {
    let e = &body["entry"];
    let stream = |v: &Value| v.as_str().map(crate::unhex).transpose().ok().flatten();
    let entry = Entry {
        machine: e["machine"].as_u64()?,
        kind: e["kind"].as_u64()?,
        pid: stream(&e["pid"])?.try_into().ok()?,
        outputs: stream(&e["outputs"])?,
        payload: stream(&e["payload"])?,
    };
    Some((entry, stream(&body["proof"])?))
}

/// An aggregate from its upload (the VM proof's bytes), its header's cells and its message words in posted order:
/// what a lander rebuilds from the chain. `None` if the header does not read.
pub fn aggregate_of(proof: Vec<u8>, header: &[u8], words: &[Word]) -> Option<NodeProof> {
    if header.len() < 16 || !header.len().is_multiple_of(16) {
        return None;
    }
    let limbs: Vec<[u64; 2]> = header
        .chunks(16)
        .map(|c| [u64::from_le_bytes(c[..8].try_into().unwrap()), u64::from_le_bytes(c[8..].try_into().unwrap())])
        .collect();
    let (point, value) = limbs.split_at(limbs.len() - 1);
    let claim = if words.len() <= 16 {
        hub::Claim::List(words.to_vec())
    } else {
        hub::Claim::List(words.chunks(16).map(hub::word_list).collect())
    };
    NodeProof::from_parts(claim, point, value[0], proof)
}

/// The entries an accepted batch carried already: a pooled one among them is not posted again.
pub fn carried(replica: &replica::Replica) -> Vec<Entry> {
    replica
        .machines
        .iter()
        .flat_map(|m| {
            m.queue
                .iter()
                .filter_map(|q| q.batch.as_ref())
                .filter(|b| b.verdict == aseity::posted::Verdict::Accepted)
                .flat_map(|b| b.entries.clone())
        })
        .collect()
}

/// Post the pool's entries as one batch: prove their aggregate and make the transactions, in order, that upload its
/// proof, append each entry, close the upload and post the batch. Returns the frame a page is sent. The aggregate is
/// kept, by its upload's fingerprint, for the landing that states the batch's fact.
pub fn post(shared: &Shared) -> Result<Value, String> {
    let pooled: Vec<Pooled> = {
        let mut state = lock(shared);
        // An entry a batch carried already (posted by another operator that held it too) is not posted again; one a
        // rejected batch carried did nothing, and is reposted verbatim.
        let carried = carried(&state.replica);
        state.entries.retain(|p| !carried.contains(&p.entry));
        state.entries.iter().take(MAX_ENTRIES).cloned().collect()
    };
    if pooled.is_empty() {
        return Err("this operator holds no entry to post".to_string());
    }
    post_these(shared, pooled)
}

/// Post `pooled` as one batch: prove their aggregate and make the transactions; they leave the pool.
fn post_these(shared: &Shared, pooled: Vec<Pooled>) -> Result<Value, String> {
    let uploads = uploads_of(&Rpc::new(&shared.settings.rpc), &shared.settings.hub)?;
    let began = Instant::now();
    let mut report = Report::default();
    let nodes: Vec<NodeProof> = pooled.iter().map(|p| p.node.clone()).collect();
    let plan: Plan = shared.settings.plan;
    let aggregate = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hubsettle::prove_aggregate(&nodes, &plan, &mut report)))
        .map_err(|_| "the aggregate did not prove: see the operator's log".to_string())?;
    let words: Vec<Word> = pooled.iter().map(|p| p.word).collect();
    if aggregate.claim.word() != hub::posted::aggregate_word(&words) {
        return Err("the aggregate claims another word than its entries'".to_string());
    }
    let bytes = aggregate.proof.clone();
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    let entries: Vec<Entry> = pooled.iter().map(|p| p.entry.clone()).collect();
    let (to_uploads, to_hub) = hubsettle::posting::calls(&aggregate, &entries, &words, nonce);
    let mut transactions: Vec<Value> =
        to_uploads.iter().map(|data| json!({ "to": uploads, "data": hex(data) })).collect();
    transactions.push(json!({ "to": shared.settings.hub, "data": hex(&to_hub) }));
    let fingerprint = hub::posted::fingerprint(&bytes);
    {
        let mut state = lock(shared);
        state.aggregates.insert(fingerprint, aggregate);
        state.entries.retain(|e| !pooled.iter().any(|p| p.word == e.word && p.entry == e.entry));
    }
    say(&format!(
        "batch of {} entries: aggregate {} bytes in {:.1} s, {} transactions",
        pooled.len(),
        bytes.len(),
        began.elapsed().as_secs_f64(),
        transactions.len()
    ));
    Ok(json!({
        "type": "batch", "entries": pooled.len(), "bytes": bytes.len(), "seconds": began.elapsed().as_secs_f64(),
        "fingerprint": hex(&fingerprint), "transactions": transactions,
    }))
}

/// The batch nodes a landing states: one for each batch whose marker a run it folds crosses, `runs` naming per
/// machine the queue places `from..to` its step consumes. Each is proven over the batch's aggregate, the one this
/// operator posted or the one it rebuilt from the chain (`batches::watch`).
pub fn for_landing(shared: &Shared, runs: &[(u64, u64, u64)], plan: &Plan, report: &mut Report) -> Result<Vec<NodeProof>, String> {
    let wanted: Vec<(Word, Word)> = {
        let state = lock(shared);
        let mut out: Vec<(Word, Word)> = Vec::new();
        for &(machine, from, to) in runs {
            let Some(followed) = state.replica.machines.get(machine as usize) else { continue };
            for queued in followed.queue.iter().filter(|q| (from..to).contains(&q.index)) {
                let Some(b) = &queued.batch else { continue };
                // A batch the hub has judged needs no node: a landing or the L1 judge recorded its verdict.
                if state.replica.verdicts.contains_key(&b.batch) {
                    continue;
                }
                let posted = state.replica.messages.iter().find(|m| m.id == b.batch).ok_or("a crossed batch was never logged")?;
                if !out.iter().any(|(id, _)| *id == b.batch) {
                    out.push((b.batch, posted.fingerprint));
                }
            }
        }
        out
    };
    let mut nodes = Vec::new();
    for (batch, fingerprint) in wanted {
        let aggregate = lock(shared)
            .aggregates
            .get(&fingerprint)
            .cloned()
            .ok_or_else(|| format!("batch {}'s aggregate is not at hand yet", hex(&batch)))?;
        let at = Instant::now();
        let (node, stats) = hub::prove_batch::<StableProver>(&aggregate, batch, plan.inner_rate)
            .map_err(|e| format!("batch {}'s node does not prove: {e:?}", hex(&batch)))?;
        report.add("batch node", stats.cycles, node.proof.len(), at);
        nodes.push(node);
    }
    Ok(nodes)
}

/// The message words of the upload `upload`, in posted order: the `Entry` logs of `uploads` from block `from` on.
fn words_of(rpc: &Rpc, uploads: &str, upload: &Word, from: u64, log_range: u64) -> Result<Vec<Word>, String> {
    let topic = hex(&replica::topic("Entry(bytes32,uint256,uint256,uint256,bytes32)"));
    let head = rpc.block_number()?;
    let mut logs = Vec::new();
    let mut at = from;
    while at <= head {
        let to = (at + log_range - 1).min(head);
        logs.extend(rpc.logs_topics(uploads, at, to, json!([topic, hex(upload)]))?);
        at = to + 1;
    }
    logs.iter()
        .map(|log| {
            let data = crate::unhex(log["data"].as_str().ok_or("an Entry log has no data")?)?;
            data.get(64..96).and_then(|w| w.try_into().ok()).ok_or_else(|| "an Entry log holds no word".to_string())
        })
        .collect()
}

/// Rebuild, once each, the aggregate of every batch of posted messages the replica has read and this operator did
/// not post: its proof from the upload, its deferred claim from the `Messages` log, its claim from the upload's
/// message words. One that does not verify is refused, and never landed here. Run beside the watcher.
pub fn watch(shared: std::sync::Arc<Shared>) {
    let rpc = Rpc::new(&shared.settings.rpc);
    let mut refused: std::collections::HashSet<Word> = Default::default();
    loop {
        let next = {
            let state = lock(&shared);
            state
                .replica
                .messages
                .iter()
                .find(|m| !state.aggregates.contains_key(&m.fingerprint) && !refused.contains(&m.id))
                .cloned()
        };
        let Some(batch) = next else {
            std::thread::sleep(std::time::Duration::from_millis(500));
            continue;
        };
        let rebuilt = (|| -> Result<NodeProof, String> {
            let uploads = uploads_of(&rpc, &shared.settings.hub)?;
            let bytes = crate::batches::fetch(&rpc, &uploads, &batch.upload, shared.settings.from_block, shared.settings.log_range)?;
            if bytes.len() as u64 != batch.length || hub::posted::fingerprint(&bytes) != batch.fingerprint {
                return Err("the upload is not the one the batch names".to_string());
            }
            let words = words_of(&rpc, &uploads, &batch.upload, shared.settings.from_block, shared.settings.log_range)?;
            if words.len() as u64 != batch.count || hub::posted::aggregate_word(&words) != batch.word {
                return Err("the upload's words are not the batch's".to_string());
            }
            if keccak256::hash(&batch.header_cells) != batch.header {
                return Err("the logged header is not the batch's".to_string());
            }
            let node = aggregate_of(bytes, &batch.header_cells, &words).ok_or("the header does not read")?;
            // The caps, as the hub checks them at upload: one outside them is never posted, so this is a guard.
            hub::check_node(&node).map_err(|why| format!("the aggregate is outside the caps: {why:?}"))?;
            if !node.verify() {
                return Err("the aggregate does not verify".to_string());
            }
            Ok(node)
        })();
        match rebuilt {
            Ok(node) => {
                say(&format!("batch of messages {}: {} entries, its aggregate verifies", hex(&batch.id), batch.count));
                lock(&shared).aggregates.insert(batch.fingerprint, node);
            }
            Err(error) if error.contains("eth_") => {
                say(&format!("batch of messages {}: its upload could not be read now: {error}", hex(&batch.id)));
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            Err(error) => {
                say(&format!("batch of messages {} is refused here: {error}", hex(&batch.id)));
                refused.insert(batch.id);
            }
        }
    }
}
