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
//!   proof of each message that transaction posted when it has one. It proves what the chain's logs hold and
//!   nothing a page tells it.
//! - `proof {machine, index}`: send that message's proof.
//! - `settle {}`: prove a root over every message not settled, and send it with its transactions.
//! - `plan {id}`: send root `id` again, with the transactions still to send as the chain now stands.
//!
//! The operator sends no transaction and holds no key for this: the page's own account sends a root's
//! transactions, one at a time, each after the last is mined. No contract reads who sends, so any account may
//! send any of them, and one page can finish what another began.

use super::*;
use std::collections::HashSet;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicUsize;
use tungstenite::Message as Frame;

/// The protocol's version, in `hello`.
const PROTOCOL: u64 = 1;
/// The pages served at once.
const MAX_CLIENTS: usize = 64;
/// What one page may have waiting: transactions it announced, proofs it asked for.
const MAX_WAITING: usize = 256;
/// The address a root's transactions are worked out for. Nothing in the contracts reads who sends.
const PLANNER: &str = "0x000000000000000000000000000000000000dEaD";

static CLIENTS: AtomicUsize = AtomicUsize::new(0);

/// A node's bytes: what a page keeps of a message's proof, and could hand back to any operator.
/// `hubnode1`, the kind of claim (1: one machine's span; 2: a list of words), the claim's words, the claim it
/// defers on the hub's bytecode (a count of coordinates, each two 64-bit words, then the value), the length of
/// the VM proof and the proof. Numbers are little-endian.
pub fn node_bytes(node: &NodeProof) -> Vec<u8> {
    let mut out = b"hubnode1".to_vec();
    match &node.claim {
        hubsettle::Claim::One { program, domain, ends } => {
            out.push(1);
            for word in [program, domain, &ends.before, &ends.after, &ends.inbox] {
                out.extend(word);
            }
        }
        hubsettle::Claim::List(words) => {
            out.push(2);
            out.push(words.len() as u8);
            for word in words {
                out.extend(word);
            }
        }
    }
    let point = node.defer_point();
    out.extend((point.len() as u16).to_le_bytes());
    for scalar in point.iter().chain([&node.defer_value()]) {
        out.extend(scalar.c0.to_le_bytes());
        out.extend(scalar.c1.to_le_bytes());
    }
    out.extend((node.proof.len() as u32).to_le_bytes());
    out.extend(&node.proof);
    out
}

/// A node from [`node_bytes`]' bytes, or `None` if they are not that. Whether it proves anything is
/// [`NodeProof::verify`]'s to say.
pub fn node_of(bytes: &[u8]) -> Option<NodeProof> {
    let mut rest = bytes.strip_prefix(b"hubnode1")?;
    let mut take = |n: usize| -> Option<&[u8]> {
        let (head, tail) = rest.split_at_checked(n)?;
        rest = tail;
        Some(head)
    };
    let word = |bytes: &[u8]| -> Word { bytes.try_into().expect("32 bytes were taken") };
    let claim = match take(1)?[0] {
        1 => {
            let words: Vec<Word> = (0..5).map(|_| take(32).map(word)).collect::<Option<_>>()?;
            let ends = hubsettle::Ends { before: words[2], after: words[3], inbox: words[4] };
            hubsettle::Claim::One { program: words[0], domain: words[1], ends }
        }
        2 => {
            let count = take(1)?[0] as usize;
            hubsettle::Claim::List((0..count).map(|_| take(32).map(word)).collect::<Option<_>>()?)
        }
        _ => return None,
    };
    let coordinates = u16::from_le_bytes(take(2)?.try_into().ok()?) as usize;
    let mut scalars = Vec::with_capacity(coordinates + 1);
    for _ in 0..=coordinates {
        let c0 = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let c1 = u64::from_le_bytes(take(8)?.try_into().ok()?);
        scalars.push([c0, c1]);
    }
    let value = scalars.pop()?;
    let length = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
    let proof = take(length)?.to_vec();
    if !rest.is_empty() {
        return None;
    }
    NodeProof::from_parts(claim, &scalars, value, proof)
}

/// The proof kept of a message, if one is and its file is a node's. Nothing of it is checked here.
pub fn kept_node(shared: &Shared, machine: u64, index: u64) -> Option<NodeProof> {
    let text = std::fs::read_to_string(proof_path(shared, machine, index)).ok()?;
    let frame: Value = serde_json::from_str(&text).ok()?;
    node_of(&unhex(frame["node"].as_str()?).ok()?)
}

/// A proof kept turned out to be none of its message: its file is removed.
pub fn forget(shared: &Shared, machine: u64, index: u64) {
    let _ = std::fs::remove_file(proof_path(shared, machine, index));
}

fn proof_path(shared: &Shared, machine: u64, index: u64) -> PathBuf {
    shared.settings.data.join("proofs").join(format!("{machine}-{index}.json"))
}

/// Keep a message's proof, as the frame a page is sent.
pub fn publish(shared: &Shared, machine: u64, index: u64, node: &NodeProof) {
    let hubsettle::Claim::One { program, domain, ends } = &node.claim else { return };
    let frame = json!({
        "type": "proof", "machine": machine, "index": index, "app": hex(program), "domain": hex(domain),
        "before": hex(&ends.before), "after": hex(&ends.after), "inbox": hex(&ends.inbox),
        "node": hex(&node_bytes(node)),
    });
    let path = proof_path(shared, machine, index);
    let written = std::fs::create_dir_all(path.parent().unwrap()).and_then(|()| std::fs::write(&path, frame.to_string()));
    if let Err(error) = written {
        say(&format!("machine {machine}: the proof of message {index} could not be kept: {error}"));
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
    if !hub_stands(&rpc, &settings.hub, record, false) {
        return Err("stale: another settlement moved a machine first".to_string());
    }
    let root = settings.data.join("roots").join(&record.name);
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

/// The watcher has read the chain: a root a page was given is settled once the hub holds its ends, and of no
/// use once a machine has moved elsewhere.
pub fn settlement_seen(shared: &Shared) {
    let mut state = lock(shared);
    let Some(prepared) = &state.prepared else { return };
    let at = |after: bool| {
        prepared.record.moves.iter().all(|m| {
            state.replica.machines.get(m.machine as usize).is_some_and(|f| f.settled == if after { m.after } else { m.before })
        })
    };
    let (landed, stands) = (at(true), at(false));
    if !landed && stands {
        return;
    }
    let record = prepared.record.clone();
    state.prepared = None;
    let _ = std::fs::remove_file(shared.settings.data.join("landing.json"));
    if landed {
        say(&format!("root {} was landed by a page's sender: {} machines settled", record.name, record.moves.len()));
        let mut finished = record.json();
        finished["finished"] = json!(now());
        state.landings.push(finished);
        let _ = std::fs::write(shared.settings.data.join("landings.json"), Value::Array(state.landings.clone()).to_string());
    }
    if let Some(landing) = state.landing.as_mut().filter(|landing| landing.id.as_deref() == Some(record.name.as_str())) {
        landing.stage = if landed { Stage::Done } else { Stage::Failed };
        landing.note = if landed { "settled".to_string() } else { String::new() };
        landing.error = (!landed).then(|| "another settlement moved a machine first".to_string());
        landing.finished = Some(now());
    }
}

/// The machine and index of each message a transaction posted, as far as the chain has been read.
fn posted_in(state: &State, tx: &str) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    for followed in &state.replica.machines {
        match &followed.body {
            Body::Brainfuck(body) => {
                found.extend(body.messages.iter().filter(|m| m.at.tx.eq_ignore_ascii_case(tx)).map(|m| (followed.index, m.index)));
            }
            Body::Coins(body) => {
                found.extend(body.messages.iter().filter(|m| m.at.tx.eq_ignore_ascii_case(tx)).map(|m| (followed.index, m.index)));
            }
            Body::Skipped(_) => {}
        }
    }
    found
}

/// Whether the hub is settled past a message.
fn settled_past(state: &State, machine: u64, index: u64) -> bool {
    let Some(followed) = state.replica.machines.get(machine as usize) else { return true };
    let Some(position) = followed.position else { return true };
    match &followed.body {
        Body::Brainfuck(body) => body.messages.iter().find(|m| m.index == index).is_none_or(|m| position >= m.start + m.steps),
        Body::Coins(_) => position > index,
        Body::Skipped(_) => true,
    }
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
        let spans: Vec<(u64, u64, u64)> = match &followed.body {
            Body::Brainfuck(body) => body.messages.iter().map(|m| (m.index, m.start, m.start + m.steps)).collect(),
            Body::Coins(body) => body.messages.iter().map(|m| (m.index, m.index, m.index + 1)).collect(),
            Body::Skipped(_) => Vec::new(),
        };
        for (index, start, end) in spans.into_iter().filter(|span| span.2 > position) {
            messages.push(json!({ "machine": followed.index, "index": index, "status": status_of(&state, followed.index, start, end) }));
        }
    }
    let request = state.landing.as_ref().map(|landing| {
        json!({
            "stage": landing.stage.name(), "id": landing.id, "error": landing.error, "note": landing.note,
            "machines": landing.steps.iter().map(|step| step.0).collect::<Vec<_>>(),
        })
    });
    json!({
        "type": "status", "head": state.head, "synced": state.synced, "busy": state.busy,
        "machines": machines, "messages": messages, "request": request,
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
        "apps": { "brainfuck": hex(&apps.brainfuck), "coins": hex(&apps.coins) },
        "limits": { "machines": MAX_STEPS },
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
    let mut wanted: Vec<(u64, u64)> = Vec::new();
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
                    Some("proof") => match (body["machine"].as_u64(), body["index"].as_u64()) {
                        (Some(machine), Some(index)) if wanted.len() < MAX_WAITING => wanted.push((machine, index)),
                        _ => out.push(error("proof", "a message is named by its machine and its index")),
                    },
                    Some("settle") => match ask(shared) {
                        Ok(_) => wants_root = true,
                        // One is under way, asked for by this page or another: its root is this page's too.
                        Err(message) if message.contains("under way") => wants_root = true,
                        Err(message) => out.push(error("settle", &message)),
                    },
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
                wanted.extend(found.iter().copied());
                found.is_empty()
            });
            // A proof kept is sent. One that will never be kept (its message was settled before it was proven
            // here, or is no message) is said to be none.
            wanted.retain(|(machine, index)| match std::fs::read_to_string(proof_path(shared, *machine, *index)) {
                Ok(frame) => {
                    out.push(Frame::Text(frame));
                    false
                }
                Err(_) if settled_past(&state, *machine, *index) => {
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
