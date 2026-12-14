//! What a page asks of an operator that holds no keys, over a WebSocket.
//!
//! Frames are JSON text, each with a `type`.
//!
//! The operator sends:
//! - `hello`, once: the protocol's version, the chain, the hub, the apps' ids, whether it holds keys.
//! - `status`, on connecting and whenever it changes: how far each machine is settled and proven, every message
//!   not yet settled with where it stands (`posted`, `proving`, `proven`), and the settlement asked for, if any.
//! - `proof`: one message's proof, a node of the hub's proof tree whose claim is that the machine went from the
//!   configuration before the message to the one after it. To the page that said it posted the message, or asked.
//! - `root`: a settlement's root proof, the steps it proves, the transactions that land it, in order, and what
//!   proving it took (`stats`: machines, messages, leaves, joins, the root's cycles and bytes, seconds).
//! - `error`: what could not be done, and about which request.
//!
//! A page sends:
//! - `posted {tx}`: it sent `Hub.post` in that transaction. The operator looks at the chain now, and sends the
//!   proof of each message that transaction posted when it has one.
//! - `submit {machine, first, second, witnessed}`: take this message into the pool, which the next seal takes into
//!   its machine's run, for a settlement to carry. The operator answers `submitted {machine, id}`, or an error if the message fails the checks a relay
//!   makes. A witnessed message's signature never reaches the chain: the proof answers for it. Nothing binds the
//!   operator to settle it: `Hub.post` is the path no operator can refuse. With `node` (hex), the message is brought
//!   proven: its poster's node of the run that takes it, which the operator checks and settles in the place of a
//!   leaf (a private message's segments, lifted and chained).
//! - `proof {machine, id}`: send that message's proof (`id` is `q<index>` for a queued message, or the message's
//!   commitment).
//! - `settle {}`: prove a root over every message not settled and every fact pooled, and send it with its
//!   transactions.
//! - `fact {node}`: a fact node (`node_bytes`, in hex), proven by whoever holds a fact program's proof
//!   (`hub::prove_fact`). The operator checks it under the join, pools it, passes it to its peers, and states it in
//!   the next settlement. It answers `fact {word, new}`, or an error.
//! - `path {program, fact}`: where the hub last stated that `program` made `fact`. The operator answers
//!   `path {program, fact, root, index, path}`, what `Hub.isFact`, `Hub.record` and a consumer such as
//!   `FactVault.pay` take, or an error. It reads the chain for it and holds nothing.
//! - `plan {id}`: send root `id` again, with the transactions still to send as the chain now stands.
//! - `state {}`: send `state {state}`, what `/api/state` answers: the hub's machines, every message of each run
//!   with what it published, the pool. A wallet that proves on its reader's computer rebuilds its machine from it, and
//!   checks it against the configuration it claims.
//!
//! The operator sends no transaction and holds no key for this: the page's own account sends a root's
//! transactions, one at a time, each after the last is mined. No contract reads who sends, so any account may
//! send any of them, and one page can finish what another began.

use super::*;
use std::collections::HashSet;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicUsize;
use tungstenite::Message as Frame;

/// The protocol's version, in `hello`: 2 brought `submit`, and messages named by id.
const PROTOCOL: u64 = 2;
/// The pages served at once.
const MAX_CLIENTS: usize = 64;
/// What one page may have waiting: transactions it announced, proofs it asked for.
const MAX_WAITING: usize = 256;
/// The address a root's transactions are worked out for. Nothing in the contracts reads who sends.
const PLANNER: &str = "0x000000000000000000000000000000000000dEaD";

static CLIENTS: AtomicUsize = AtomicUsize::new(0);

pub use hubsettle::{node_bytes, node_of};

/// The proof kept of a message, if one is and its file is a node's. Nothing of it is checked here.
pub fn kept_node(shared: &Shared, machine: u64, index: &str) -> Option<NodeProof> {
    node_in(&std::fs::read(proof_path(shared, machine, index)).ok()?)
}

/// The node in a proof's frame, as it is kept and as a peer sends it. Nothing of it is checked here.
pub fn node_in(bytes: &[u8]) -> Option<NodeProof> {
    let frame: Value = serde_json::from_slice(bytes).ok()?;
    node_of(&unhex(frame["node"].as_str()?).ok()?)
}

/// A proof kept turned out to be none of its message: its file is removed.
pub fn forget(shared: &Shared, machine: u64, index: &str) {
    let _ = std::fs::remove_file(proof_path(shared, machine, index));
}

/// Where a span of a machine from `before` to `after` is kept: one node proving a stretch of its run, made by
/// joining leaves for a settlement, or taken from a peer.
pub fn span_path(shared: &Shared, machine: u64, before: &[u8; 32], after: &[u8; 32]) -> PathBuf {
    let name = |word: &[u8; 32]| hex(word)[2..].to_string();
    shared.settings.data.join("spans").join(format!("{machine}-{}-{}.json", name(before), name(after)))
}

/// Keep a span, for a peer that comes to the same run to take instead of proving it.
pub fn keep_span(shared: &Shared, machine: u64, node: &NodeProof) {
    let hubsettle::Claim::One { ends, .. } = &node.claim else { return };
    let frame = json!({ "type": "span", "machine": machine, "before": hex(&ends.before), "after": hex(&ends.after), "inbox": hex(&ends.inbox), "node": hex(&node_bytes(node)) });
    let path = span_path(shared, machine, &ends.before, &ends.after);
    let part = path.with_extension("json.part");
    let written = std::fs::create_dir_all(path.parent().unwrap())
        .and_then(|()| std::fs::write(&part, frame.to_string()))
        .and_then(|()| std::fs::rename(&part, &path));
    if let Err(error) = written {
        say(&format!("machine {machine}: a span could not be kept: {error}"));
    }
}

pub fn proof_path(shared: &Shared, machine: u64, id: &str) -> PathBuf {
    // An id is `q<index>` or a commitment in hex: either is a name a file may have.
    let name: String = id.chars().filter(char::is_ascii_alphanumeric).take(80).collect();
    shared.settings.data.join("proofs").join(format!("{machine}-{name}.json"))
}

/// Keep a message's proof, as the frame a page is sent.
pub fn publish(shared: &Shared, machine: u64, index: &str, node: &NodeProof) {
    let hubsettle::Claim::One { program, domain, ends } = &node.claim else { return };
    let queued = index.strip_prefix('q').and_then(|n| n.parse::<u64>().ok());
    let frame = json!({
        "type": "proof", "machine": machine, "id": index, "queued": queued, "app": hex(program), "domain": hex(domain),
        "before": hex(&ends.before), "after": hex(&ends.after), "inbox": hex(&ends.inbox),
        "node": hex(&node_bytes(node)),
    });
    let path = proof_path(shared, machine, index);
    // Written whole under another name first: a peer or a page reading it meanwhile finds the old file or none.
    let part = path.with_extension("json.part");
    let written = std::fs::create_dir_all(path.parent().unwrap())
        .and_then(|()| std::fs::write(&part, frame.to_string()))
        .and_then(|()| std::fs::rename(&part, &path));
    match written {
        Err(error) => say(&format!("machine {machine}: the proof of message {index} could not be kept: {error}")),
        // Peers that need this proof ask for it rather than prove the message again.
        Ok(()) => {
            if let Some(gossip) = &shared.gossip {
                gossip.announce(crate::gossip::Announce::Proven { machine, id: index.to_string(), before: hex(&ends.before) });
            }
        }
    }
}

/// Work out the transactions that land a root, as the chain now stands, and put them with the root in the frame
/// a page is sent. Nothing is sent and no key is used: the landing script is run for an address that need hold
/// nothing, and what it would have sent is read back.
fn plan(shared: &Shared, record: &Record) -> Result<String, String> {
    let settings = &shared.settings;
    let _one = shared.planning.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let rpc = Rpc::new(&settings.rpc);
    if hub_stands(&rpc, &settings.hub, record, true) {
        return Err("settled: the hub already holds what this root proves".to_string());
    }
    // The hub applies the steps that still start where their machines stand: a root is stale once none does.
    if !hub_applies(&rpc, &settings.hub, record) {
        return Err("stale: other settlements moved every machine first".to_string());
    }
    let root = settings.data.join("roots").join(&record.name);
    drop_routed(shared, &root.with_extension("land.json"))?;
    // What the script would have sent is written under this operator's own folder: the contracts' own is shared
    // by every operator and sender that runs from this tree.
    let broadcast = settings.data.join("broadcast");
    let planned = broadcast.join(format!("HubLand.s.sol/{}/dry-run/run-latest.json", settings.chain_id));
    let _ = std::fs::remove_file(&planned);
    let began = Instant::now();
    let output = Command::new("forge")
        .current_dir(&settings.contracts)
        // The node is named, and its address given by the environment: it may hold a key, and a command line
        // is read by anyone on the machine (`rpc_endpoints` in the contracts' foundry.toml).
        .args(["script", "script/HubLand.s.sol:HubLand", "--rpc-url", "node", "--sender", PLANNER])
        .env("ETH_RPC_URL", &settings.rpc)
        .env("FOUNDRY_BROADCAST", &broadcast)
        // Each transaction is run against the chain once more after the script has cut the verification into
        // them: that is where its gas comes from, which a page shows as the cost before it sends anything.
        // (Skipping it left every transaction's gas empty, and saved no time.)
        .args(["--non-interactive", "--gas-estimate-multiplier", "110"])
        .env("HUB", &settings.hub)
        .env("ROOT", &root)
        .env("FOUNDRY_SCRIPT_EXECUTION_PROTECTION", "false")
        .env("FOUNDRY_DISABLE_NIGHTLY_WARNING", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("forge did not start: {error}"))?;
    if !output.status.success() {
        let said = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        let errors: Vec<&str> = said.lines().filter(|l| l.contains("Error") || l.contains("revert")).take(3).map(str::trim).collect();
        return Err(format!("the transactions could not be worked out: {}", errors.join(" | ")));
    }
    let read = |path: &std::path::Path| -> Result<Value, String> {
        let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
    };
    let run = read(&planned)?;
    let transactions: Vec<Value> = run["transactions"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .map(|entry| {
            let transaction = &entry["transaction"];
            let data = if transaction["input"].is_string() { &transaction["input"] } else { &transaction["data"] };
            json!({ "to": transaction["to"], "data": data, "gas": transaction["gas"] })
        })
        .collect();
    if transactions.is_empty() || transactions.iter().any(|t| !t["to"].is_string() || !t["data"].is_string() || !t["gas"].is_string()) {
        return Err("the transactions could not be worked out: the landing script planned none".to_string());
    }
    let land = read(&root.with_extension("land.json"))?;
    let proof = std::fs::read(root.with_extension("proof")).map_err(|error| format!("the root's proof: {error}"))?;
    let steps: Vec<Value> = record
        .moves
        .iter()
        .enumerate()
        .map(|(k, m)| {
            json!({
                "machine": m.machine, "before": hex(&m.before), "after": hex(&m.after), "inbox": land["inbox"][k],
                "queue": land["queue"][k], "batched": land["batched"][k],
                "target": m.target,
            })
        })
        .collect();
    say(&format!(
        "root {}: {} transactions worked out in {:.1} s",
        record.name,
        transactions.len(),
        began.elapsed().as_secs_f64()
    ));
    Ok(json!({
        "type": "root", "id": record.name, "steps": steps, "public_input": land["public_input"], "claim": land["claim"],
        "facts": record.facts.iter().map(|(program, fact)| json!({ "program": hex(program), "fact": hex(fact) })).collect::<Vec<_>>(),
        "shape": land["shape"],
        "proof": hex(&proof), "transactions": transactions, "stats": record.stats.json(),
    })
    .to_string())
}

/// After a root a page asked for is proven: work its transactions out and hold both for whoever asks.
pub fn prepare(shared: Arc<Shared>, record: Record) {
    match plan(&shared, &record) {
        Ok(frame) => {
            let mut state = lock(&shared);
            if let Some(landing) = &mut state.landing {
                landing.stage = Stage::Ready;
                landing.note = "the root and its transactions are ready for a page to send".to_string();
                landing.id = Some(record.name.clone());
                landing.finished = Some(now());
            }
            state.prepared = Some(Prepared { record, frame: Arc::new(frame) });
        }
        Err(error) => fail(&shared, error),
    }
}

/// A root's frame again, with the transactions still to send.
fn replan(shared: &Shared, id: &str) -> Result<Arc<String>, String> {
    let held = lock(shared).prepared.as_ref().filter(|prepared| prepared.record.name == id).map(|prepared| prepared.record.clone());
    let record = held
        .or_else(|| {
            let text = std::fs::read_to_string(shared.settings.data.join("landing.json")).ok()?;
            Record::of(&serde_json::from_str(&text).ok()?).filter(|record| record.name == id)
        })
        .ok_or("unknown: this operator holds no root of that name")?;
    // Pages that ask while a plan is being made share the next one made, and no more are made than that: a plan
    // takes most of a minute, and one is made at a time.
    let asked = Instant::now();
    let frame = {
        let mut last = shared.plans.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*last {
            Some((name, began, frame)) if name == id && *began >= asked => frame.clone(),
            _ => {
                let began = Instant::now();
                let frame = Arc::new(plan(shared, &record)?);
                *last = Some((id.to_string(), began, frame.clone()));
                frame
            }
        }
    };
    let mut state = lock(shared);
    if let Some(prepared) = state.prepared.as_mut().filter(|prepared| prepared.record.name == id) {
        prepared.frame = frame.clone();
    }
    Ok(frame)
}

/// Take out of a root's landing the routes whose entries a queue holds already: another settlement routed the same
/// payment first. Routes are no part of the proof, so the root lands the same without them; routed twice, the copy
/// would be folded as a payment refused for its spent nullifiers.
fn drop_routed(shared: &Shared, land: &std::path::Path) -> Result<(), String> {
    let text = std::fs::read_to_string(land).map_err(|error| format!("{}: {error}", land.display()))?;
    let mut json: Value = serde_json::from_str(&text).map_err(|error| format!("{}: {error}", land.display()))?;
    let Some(routes) = json["routes"].as_array().cloned() else { return Ok(()) };
    let words = |key: &str| -> Vec<Option<Word>> {
        json[key].as_array().into_iter().flatten().map(|w| w.as_str().and_then(crate::facts::word_of)).collect()
    };
    let (programs, facts) = (words("fact_programs"), words("facts"));
    let state = lock(shared);
    let kept: Vec<Value> = routes
        .into_iter()
        .filter(|route| {
            let held = (|| {
                let k = route["fact"].as_u64()? as usize;
                let word = hub::word_fact(&(*programs.get(k)?)?, &(*facts.get(k)?)?);
                let first = unhex(route["first"].as_str()?).ok()?;
                let commitment = aseity::fact_commitment(&aseity::flat(&first), &word);
                let followed = state.replica.machines.get(route["machine"].as_u64()? as usize)?;
                Some(followed.queue.iter().any(|q| q.commitment == commitment))
            })();
            held != Some(true)
        })
        .collect();
    drop(state);
    if kept.len() == json["route_count"].as_u64().unwrap_or(0) as usize {
        return Ok(());
    }
    let dropped = json["route_count"].as_u64().unwrap_or(0) as usize - kept.len();
    say(&format!("{dropped} routes of {} dropped: another settlement routed them first", land.display()));
    json["route_count"] = json!(kept.len());
    json["routes"] = Value::Array(kept);
    std::fs::write(land, serde_json::to_string_pretty(&json).unwrap()).map_err(|error| format!("{}: {error}", land.display()))
}

/// The watcher has read the chain: a root a page was given is settled once the hub holds its ends or states its
/// facts, and of no use once its machines have moved elsewhere and it states no fact.
pub fn settlement_seen(shared: &Shared) {
    // Whether the hub states the root's facts is asked of the node, outside the lock.
    let (stated_facts, sets) = lock(shared)
        .prepared
        .as_ref()
        .map(|prepared| (prepared.record.facts.clone(), prepared.record.fact_sets.clone()))
        .unwrap_or_default();
    let stated = !stated_facts.is_empty()
        && crate::facts::stated_on_chain(&crate::chain::Rpc::new(&shared.settings.rpc), &shared.settings.hub, &stated_facts, &sets);
    let mut state = lock(shared);
    let Some(prepared) = &state.prepared else { return };
    // A settlement applies the steps that still start where their machines stand: a root of machines landed if any
    // did, and a root of facts once the hub states them. A root with both needs both: applied in parts, its facts
    // come in its first parts (the tree lists them first, so their routes land before the steps that fold them), so
    // a root whose facts are stated is still to be sent until its machines move, and one whose machines moved keeps
    // its facts until they are stated. Stated alone by another operator, they do not hold the root back: its
    // machines then decide.
    let at = |m: &Move, after: bool| {
        state.replica.machines.get(m.machine as usize).is_some_and(|f| f.settled == if after { m.after } else { m.before })
    };
    let record = &prepared.record;
    let facts_done = record.facts.is_empty() || (stated && record.facts == stated_facts);
    // A machine cut at a checkpoint is landed once it stands where its last move leaves it: a rival that landed the
    // prefix leaves the rest to apply, and the root is still to be sent.
    let landed = (record.moves.is_empty() || record.lasts().iter().any(|m| at(m, true))) && facts_done;
    let applies = record.moves.iter().any(|m| at(m, false)) || (!record.facts.is_empty() && !stated);
    if !landed && applies {
        return;
    }
    let record = prepared.record.clone();
    state.prepared = None;
    let _ = std::fs::remove_file(shared.settings.data.join("landing.json"));
    if landed {
        say(&format!(
            "root {} was landed by a page's sender: {} machines settled, {} facts stated",
            record.name,
            record.lasts().len(),
            record.facts.len()
        ));
        state.facts.retain(|f| !record.facts.contains(&(f.program, f.fact)));
        for (program, fact) in &record.facts {
            let _ = std::fs::remove_file(crate::facts::path(shared, &hub::word_fact(program, fact)));
        }
        let mut finished = record.json();
        finished["finished"] = json!(now());
        state.landings.push(finished);
        let _ = std::fs::write(shared.settings.data.join("landings.json"), Value::Array(state.landings.clone()).to_string());
    }
    if let Some(landing) = state.landing.as_mut().filter(|landing| landing.id.as_deref() == Some(record.name.as_str())) {
        landing.stage = if landed { Stage::Done } else { Stage::Failed };
        landing.note = if landed { "settled".to_string() } else { String::new() };
        landing.error = (!landed).then(|| "other settlements moved every machine first".to_string());
        landing.finished = Some(now());
    }
}

/// The machine and id of each message a transaction posted, as far as the chain has been read.
fn posted_in(state: &State, tx: &str) -> Vec<(u64, String)> {
    let mut found = Vec::new();
    for followed in &state.replica.machines {
        let here = followed.records.iter().filter(|m| m.taken.at.tx.eq_ignore_ascii_case(tx));
        found.extend(here.map(|m| (followed.index, m.taken.id())));
    }
    found
}

/// Whether the hub is settled past a message, or it is in no run and no pool.
fn settled_past(state: &State, machine: u64, id: &str) -> bool {
    let Some(followed) = state.replica.machines.get(machine as usize) else { return true };
    let Some(position) = followed.position else { return true };
    if state.pool.iter().any(|p| p.machine == machine && p.taken.id() == id) {
        return false;
    }
    followed.records.iter().find(|m| m.taken.id() == id).is_none_or(|m| position >= m.end)
}

fn status(shared: &Shared) -> String {
    let state = lock(shared);
    let mut machines = Vec::new();
    let mut messages = Vec::new();
    for followed in &state.replica.machines {
        let progress = state.progress.get(followed.index as usize);
        machines.push(json!({
            "index": followed.index, "kind": followed.kind(), "posted": followed.posted,
            "settled": followed.position, "tip": followed.tip(),
            "proven": progress.filter(|p| p.anchored).map(|p| p.proven),
            "broken": progress.and_then(|p| p.broken.clone()),
        }));
        let Some(position) = followed.position else { continue };
        let spans: Vec<(String, Option<u64>, u64, u64)> =
            followed.records.iter().map(|m| (m.taken.id(), m.taken.source.queued(), m.start, m.end)).collect();
        for (id, index, start, end) in spans.into_iter().filter(|span| span.3 > position) {
            messages.push(json!({
                "machine": followed.index, "id": id, "queued": index, "status": status_of(&state, followed.index, start, end),
            }));
        }
    }
    messages.extend(state.pool.iter().map(pending_json));
    let request = state.landing.as_ref().map(|landing| {
        json!({
            "stage": landing.stage.name(), "id": landing.id, "error": landing.error, "note": landing.note,
            "machines": landing.steps.iter().map(|step| step.0).collect::<Vec<_>>(),
        })
    });
    json!({
        "type": "status", "head": state.head, "synced": state.synced, "busy": state.busy,
        "machines": machines, "messages": messages, "request": request,
        "network": shared.gossip.as_ref().map(crate::gossip::Gossip::summary),
    })
    .to_string()
}

fn client(shared: &Arc<Shared>, stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(mut socket) = tungstenite::accept(stream) else { return };
    let _ = socket.get_ref().set_read_timeout(Some(Duration::from_millis(200)));
    let settings = &shared.settings;
    let apps = lock(shared).replica.settings.clone();
    let hello = json!({
        "type": "hello", "protocol": PROTOCOL, "chain": settings.chain_id, "hub": settings.hub,
        "apps": crate::apps_json(&apps),
        "from": settings.from_block, "confirmations": settings.confirmations,
    });
    if socket.send(Frame::Text(hello.to_string())).is_err() {
        return;
    }
    let error = |about: &str, message: &str| {
        Frame::Text(json!({ "type": "error", "about": about, "message": scrub(settings, message) }).to_string())
    };
    // What this page waits for: the proofs of what it posted, the proofs it asked for, the root it asked for.
    let mut announced: HashSet<String> = HashSet::new();
    let mut wanted: Vec<(u64, String)> = Vec::new();
    let mut submitted = 0usize;
    let mut wants_root = false;
    let (mut last, mut last_at) = (String::new(), Instant::now() - Duration::from_secs(1));
    loop {
        let mut out: Vec<Frame> = Vec::new();
        match socket.read() {
            Ok(Frame::Text(text)) => {
                let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                match body["type"].as_str() {
                    Some("posted") => match body["tx"].as_str().filter(|tx| tx.len() == 66 && announced.len() < MAX_WAITING) {
                        Some(tx) => {
                            announced.insert(tx.to_lowercase());
                            shared.nudge.store(true, Ordering::Relaxed);
                        }
                        None => out.push(error("posted", "a transaction is named by its hash")),
                    },
                    Some("proof") => {
                        let id = body["id"].as_str().map(str::to_string).or_else(|| body["index"].as_u64().map(|n| format!("q{n}")));
                        match (body["machine"].as_u64(), id) {
                            (Some(machine), Some(id)) if wanted.len() < MAX_WAITING => wanted.push((machine, id)),
                            _ => out.push(error("proof", "a message is named by its machine and its id")),
                        }
                    }
                    Some("submit") => {
                        let stream = |name: &str| body[name].as_str().map(unhex).transpose().ok().flatten();
                        let asked = (body["machine"].as_u64(), stream("first"), stream("second").or(Some(Vec::new())));
                        match asked {
                            _ if submitted >= MAX_WAITING => out.push(error("submit", "this page has handed over enough messages")),
                            (Some(machine), Some(first), Some(second)) => {
                                let witnessed = body["witnessed"].as_bool().unwrap_or(false);
                                // A node with it: the message brought proven by its poster (`bring`).
                                let node = body["node"].as_str().map(unhex);
                                // With `reveal` (hex) and `entry`, the message reveals the commitment it opens and
                                // names the escrow's entry it claims.
                                let reveal = body["reveal"].as_str().and_then(|t| replica::unhex_word(t).ok()).zip(body["entry"].as_u64());
                                let taken = match node {
                                    _ if reveal.is_none() && !body["reveal"].is_null() => {
                                        Err("a reveal names its commitment, 32 bytes in hex, and its entry, a number".to_string())
                                    }
                                    Some(Ok(node)) => crate::bring(shared, machine, &first, &second, witnessed, &node, reveal),
                                    Some(Err(_)) => Err("a node is its bytes, in hex".to_string()),
                                    None => submit(shared, machine, &first, &second, witnessed, reveal),
                                };
                                match taken {
                                    Ok(id) => {
                                        submitted += 1;
                                        out.push(Frame::Text(json!({ "type": "submitted", "machine": machine, "id": id }).to_string()));
                                        if wanted.len() < MAX_WAITING {
                                            wanted.push((machine, id));
                                        }
                                    }
                                    Err(message) => out.push(error("submit", &message)),
                                }
                            }
                            _ => out.push(error("submit", "a message is its machine and its streams, in hex")),
                        }
                    }
                    Some("state") => {
                        out.push(Frame::Text(json!({ "type": "state", "state": crate::state_json(shared) }).to_string()))
                    }
                    // Post the pooled payments as one batch (`batches::post`): the aggregate is proven here, and
                    // the transactions that upload it and post the batch come back for the page to send.
                    Some("post") => match crate::batches::post(
                        shared,
                        body["only"].as_array().map(|words| words.iter().filter_map(|w| w.as_str().and_then(crate::facts::word_of)).collect::<Vec<_>>()).as_deref(),
                    ) {
                        Ok(frame) => out.push(Frame::Text(frame.to_string())),
                        Err(message) => out.push(error("post", &message)),
                    },
                    // A posted entry with its credential's proof: `{entry: {machine, kind, pid, outputs, payload},
                    // proof}`, the streams and the proof in hex (`entries::take`).
                    Some("entry") => {
                        let e = &body["entry"];
                        let stream = |v: &Value| v.as_str().map(unhex).transpose().ok().flatten();
                        let entry = (|| {
                            Some(aseity::posted::Entry {
                                machine: e["machine"].as_u64()?,
                                kind: e["kind"].as_u64()?,
                                pid: stream(&e["pid"])?.try_into().ok()?,
                                outputs: stream(&e["outputs"])?,
                                payload: stream(&e["payload"])?,
                            })
                        })();
                        match (entry, stream(&body["proof"])) {
                            _ if submitted >= MAX_WAITING => out.push(error("entry", "this page has handed over enough")),
                            (Some(entry), Some(proof)) => match crate::entries::take(shared, entry, proof) {
                                Ok(word) => {
                                    submitted += 1;
                                    out.push(Frame::Text(json!({ "type": "entry", "word": hex(&word) }).to_string()));
                                }
                                Err(message) => out.push(error("entry", &message)),
                            },
                            _ => out.push(error("entry", "an entry is its machine, kind, program, outputs and payload, with its credential's proof, in hex")),
                        }
                    }
                    // Post the pooled entries as one batch of posted messages (`entries::post`).
                    Some("post-entries") => match crate::entries::post(shared) {
                        Ok(frame) => out.push(Frame::Text(frame.to_string())),
                        Err(message) => out.push(error("post-entries", &message)),
                    },
                    Some("settle") => match ask(shared) {
                        Ok(_) => wants_root = true,
                        // One is under way, asked for by this page or another: its root is this page's too.
                        Err(message) if message.contains("under way") => wants_root = true,
                        Err(message) => out.push(error("settle", &message)),
                    },
                    // A shielded payment as a fact: `{machine, first, proof, staged}`, the fact entry's first stream
                    // and the payment fact program's proof in hex (`pay`).
                    Some("payment") => {
                        let stream = |name: &str| body[name].as_str().map(unhex).transpose().ok().flatten();
                        match (body["machine"].as_u64(), stream("first"), stream("proof")) {
                            _ if submitted >= MAX_WAITING => out.push(error("payment", "this page has handed over enough")),
                            (Some(machine), Some(first), Some(proof)) => {
                                let staged = body["staged"].as_bool().unwrap_or(false);
                                match crate::pay(shared, machine, &first, proof, staged) {
                                    Ok((word, commitment)) => {
                                        submitted += 1;
                                        out.push(Frame::Text(
                                            json!({ "type": "payment", "machine": machine, "word": hex(&word), "commitment": hex(&commitment), "staged": staged })
                                                .to_string(),
                                        ));
                                    }
                                    Err(message) => out.push(error("payment", &message)),
                                }
                            }
                            _ => out.push(error("payment", "a payment is its machine, its entry's first stream and its proof, in hex")),
                        }
                    }
                    Some("fact") => {
                        let node = body["node"].as_str().map(unhex).transpose().ok().flatten();
                        match node {
                            _ if submitted >= MAX_WAITING => out.push(error("fact", "this page has handed over enough")),
                            Some(bytes) => match crate::facts::take(shared, &bytes) {
                                Ok((word, new)) => {
                                    submitted += 1;
                                    out.push(Frame::Text(json!({ "type": "fact", "word": hex(&word), "new": new }).to_string()));
                                }
                                Err(refused) => out.push(error("fact", refused.text())),
                            },
                            None => out.push(error("fact", "a fact is its node's bytes, in hex")),
                        }
                    }
                    Some("path") => {
                        let word = |name: &str| body[name].as_str().and_then(crate::facts::word_of);
                        match (word("program"), word("fact")) {
                            (Some(program), Some(fact)) => match crate::facts::path_of(shared, &program, &fact) {
                                Ok((root, index, path)) => out.push(Frame::Text(
                                    json!({
                                        "type": "path", "program": hex(&program), "fact": hex(&fact), "root": hex(&root),
                                        "index": index, "path": path.iter().map(|w| hex(w)).collect::<Vec<_>>(),
                                    })
                                    .to_string(),
                                )),
                                Err(message) => out.push(error("path", &message)),
                            },
                            _ => out.push(error("path", "a fact is named by its program and its fact, in hex")),
                        }
                    }
                    Some("plan") => match body["id"].as_str().ok_or("a root is named by its id".to_string()).and_then(|id| replan(shared, id)) {
                        Ok(frame) => out.push(Frame::Text(frame.to_string())),
                        Err(message) => out.push(error("plan", &message)),
                    },
                    _ => out.push(error("frame", "a frame is JSON with a type this operator knows")),
                }
            }
            Ok(Frame::Close(_)) => break,
            Ok(_) => {}
            Err(tungstenite::Error::Io(wait)) if matches!(wait.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
        {
            let state = lock(shared);
            // The messages a transaction this page announced has posted, once the chain shows them.
            announced.retain(|tx| {
                let found = posted_in(&state, tx);
                wanted.extend(found.iter().cloned());
                found.is_empty()
            });
            // A proof kept is sent. One that will never be kept (its message was settled before it was proven
            // here, or is no message) is said to be none.
            wanted.retain(|(machine, index)| match std::fs::read_to_string(proof_path(shared, *machine, index)) {
                Ok(frame) => {
                    out.push(Frame::Text(frame));
                    false
                }
                Err(_) if settled_past(&state, *machine, index) => {
                    out.push(Frame::Text(
                        json!({ "type": "error", "about": "proof", "machine": machine, "index": index, "message": "this operator keeps no proof of that message" }).to_string(),
                    ));
                    false
                }
                Err(_) => true,
            });
            if wants_root {
                match (&state.landing, &state.prepared) {
                    (Some(landing), Some(prepared)) if landing.stage == Stage::Ready => {
                        out.push(Frame::Text(prepared.frame.to_string()));
                        wants_root = false;
                    }
                    (Some(landing), _) if landing.stage == Stage::Failed => {
                        out.push(error("settle", landing.error.as_deref().unwrap_or("the settlement failed")));
                        wants_root = false;
                    }
                    (Some(landing), _) if landing.stage.under_way() => {}
                    _ => {
                        out.push(error("settle", "settled: nothing is left for this root to prove"));
                        wants_root = false;
                    }
                }
            }
        }
        if last_at.elapsed() >= Duration::from_millis(400) {
            let now = status(shared);
            if now != last {
                out.push(Frame::Text(now.clone()));
                last = now;
            }
            last_at = Instant::now();
        }
        if out.into_iter().any(|frame| socket.send(frame).is_err()) {
            break;
        }
    }
}

/// Serve pages: a thread a page, and no more pages than [`MAX_CLIENTS`].
pub fn listen(shared: Arc<Shared>, listener: TcpListener) {
    for stream in listener.incoming().flatten() {
        if CLIENTS.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            CLIENTS.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let shared = shared.clone();
        std::thread::spawn(move || {
            client(&shared, stream);
            CLIENTS.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
