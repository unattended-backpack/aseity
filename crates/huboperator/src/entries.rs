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
use std::sync::Arc;
use std::time::Instant;

/// The most entries a batch holds (`Uploads.MAX_ENTRIES`).
pub const MAX_ENTRIES: usize = 256;

/// An entry in the pool: the entry, its message word, its credential's proof (checked), and its message node once
/// the prover has made it ([`prover`]): an entry is taken as soon as its proof checks, and its node is proven after,
/// before a batch carries it.
#[derive(Clone)]
pub struct Pooled {
    pub entry: Entry,
    pub node: Option<NodeProof>,
    pub word: Word,
    pub proof: Vec<u8>,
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
/// and sign the payload), then the credential's proof. Returns the message word at once: the entry's message node,
/// seconds of proving, is the prover's to make after ([`prover`]), and a post waits for it.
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
    let mut state = lock(shared);
    if state.entries.len() >= MAX_ENTRIES * 4 {
        return Err("the pool of entries is full".to_string());
    }
    state.entries.push(Pooled { entry, node: None, word, proof: credential.proof });
    Ok(word)
}

/// The pool's prover: makes the message node of each entry taken without one, in the order taken, one at a time (a
/// node is seconds of proving, and many at once would starve the run's own proving). An entry whose node does not
/// prove leaves the pool. Runs for as long as the operator does.
pub fn prover(shared: Arc<Shared>) {
    loop {
        let next = {
            let state = lock(&shared);
            state.entries.iter().find(|p| p.node.is_none()).map(|p| (p.entry.clone(), p.word, p.proof.clone()))
        };
        let Some((entry, word, proof)) = next else {
            std::thread::sleep(std::time::Duration::from_millis(200));
            continue;
        };
        let kind = {
            let state = lock(&shared);
            state.replica.machines.get(entry.machine as usize).and_then(|m| m.kind())
        };
        let Some(app) = kind.and_then(|kind| credential(kind, entry.kind)) else {
            // Its machine is no longer one this operator follows: the entry cannot be proven here.
            lock(&shared).entries.retain(|p| !(p.word == word && p.entry == entry));
            continue;
        };
        let credential = hub::CredentialProof { program: entry.pid, outputs: keccak256::hash(&entry.outputs), proof };
        let at = Instant::now();
        let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hub::prove_message::<StableProver>(app, &credential, entry.machine, entry.kind, hub::caps::LOG_INV_RATE)
        }));
        let mut state = lock(&shared);
        let at_pool = state.entries.iter().position(|p| p.word == word && p.entry == entry);
        match (made, at_pool) {
            (Ok(Ok((node, _))), Some(k)) => {
                say(&format!("entry for machine {}: message node in {:.1} s", entry.machine, at.elapsed().as_secs_f64()));
                state.entries[k].node = Some(node);
            }
            (_, None) => {}
            (failed, Some(k)) => {
                let why = match failed {
                    Ok(Err(e)) => format!("{e:?}"),
                    _ => "the prover panicked".to_string(),
                };
                say(&format!("entry for machine {}: its message node does not prove ({why}); it leaves the pool", entry.machine));
                state.entries.remove(k);
            }
        }
    }
}

/// A Brainfuck program and its input handed over whole: made an entry under a credential of this operator's own, a
/// fresh secret and nonce, and taken into the pool. Brainfuck carries the credential and ignores it (plan v4,
/// decision 19), so whoever proves it, the message is the same. Returns the message word.
pub fn brainfuck(shared: &Shared, machine: u64, program: &[u8], input: &[u8]) -> Result<Word, String> {
    if program.len() > machine::MAX_BYTES || input.len() > machine::MAX_BYTES {
        return Err("a Brainfuck program and its input are each at most 32,767 bytes".to_string());
    }
    {
        let state = lock(shared);
        let followed = state.replica.machines.get(machine as usize).ok_or("no such machine")?;
        if followed.kind() != Some("brainfuck") {
            return Err("a message reaches this machine through its vault, or as an entry with its credential's proof".to_string());
        }
    }
    let hub: [u8; 20] = crate::unhex(&shared.settings.hub)?.try_into().map_err(|_| "the hub is no address")?;
    let place = aseity::posted::Place { chain: shared.settings.chain_id, hub, machine };
    let (entry, proof) = bf_entry(&place, machine::payload(program, input))?;
    take(shared, entry, proof)
}

/// A Brainfuck entry of `payload` under a credential of this operator's own, a fresh secret and nonce: the entry and
/// its credential's proof.
fn bf_entry(place: &aseity::posted::Place, payload: Vec<u8>) -> Result<(Entry, Vec<u8>), String> {
    let (secret, x): (Word, Word) = (rand::random(), rand::random());
    let outputs = machine::credential(place, &secret, &x, &payload);
    let entry = Entry {
        machine: place.machine,
        kind: machine::KIND_MESSAGE,
        pid: hubsettle::bf_credential().id(),
        outputs: outputs.bytes(),
        payload,
    };
    let streams = hubsettle::bf_credential_streams(place, &secret, &x, &outputs.msg_hash);
    let proof = hubsettle::prove_credential(hubsettle::bf_credential(), &keccak256::hash(&entry.outputs), streams, &mut rand::rng())
        .map_err(|e| format!("the credential does not prove: {e}"))?;
    Ok((entry, proof.proof))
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
    // Words of 24 bytes, then zeros to a whole 16-byte cell (`hubsettle::header_cells`).
    let words = header.len() / 24;
    if words == 0 || header.len() != (24 * words).next_multiple_of(16) || header[24 * words..].iter().any(|&b| b != 0) {
        return None;
    }
    let limb = |c: &[u8]| u64::from_le_bytes(c.try_into().unwrap());
    let limbs: Vec<[u64; 3]> = header[..24 * words]
        .chunks(24)
        .map(|c| [limb(&c[..8]), limb(&c[8..16]), limb(&c[16..])])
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
    // The prover may not have made every node yet: wait for each, as long as it is in the pool.
    let waited = Instant::now();
    let pooled = loop {
        let state = lock(shared);
        let now: Vec<Pooled> = pooled
            .iter()
            .filter_map(|p| state.entries.iter().find(|q| q.word == p.word && q.entry == p.entry).cloned())
            .collect();
        if now.is_empty() {
            return Err("no entry of this batch could be proven: none is left to post".to_string());
        }
        if now.iter().all(|p| p.node.is_some()) {
            break now;
        }
        drop(state);
        if waited.elapsed() > std::time::Duration::from_secs(900) {
            return Err("the operator's prover has not made every entry's message node in fifteen minutes".to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
    if waited.elapsed().as_secs_f64() > 0.5 {
        say(&format!("waited {:.1} s for the pool's message nodes before posting", waited.elapsed().as_secs_f64()));
    }
    post_these(shared, pooled)
}

/// Post `pooled` as one batch: prove their aggregate and make the transactions; they leave the pool.
fn post_these(shared: &Shared, pooled: Vec<Pooled>) -> Result<Value, String> {
    let uploads = uploads_of(&Rpc::new(&shared.settings.rpc), &shared.settings.hub)?;
    let began = Instant::now();
    let mut report = Report::default();
    let nodes: Vec<NodeProof> = pooled.iter().map(|p| p.node.clone().expect("a post waits for every node")).collect();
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
    let (to_uploads, to_hub) = hubsettle::posting::calls(&aggregate, &entries, &words, nonce, shared.settings.tx_bytes);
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
