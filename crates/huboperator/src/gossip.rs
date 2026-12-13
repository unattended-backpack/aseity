//! The gossip network between operators.
//!
//! Operators of one hub pass each other the messages pages hand them, so every operator's pool holds what any
//! page handed any of them, and each orders its machines' runs by the same rule. A swarm of rust-libp2p 0.56 runs
//! on a tokio runtime in a thread of its own; the rest of the operator is synchronous and talks to it over
//! channels. What it carries:
//!
//! - **messages**, on gossipsub, one topic a machine. Every message is checked before it is relayed, by the checks
//!   a page's message passes at the door ([`crate::submit`]): those need no state, so a transfer that arrives
//!   before the coins it spends is still relayed. A message that fails them is rejected, and gossipsub's peer
//!   scoring counts it against the peer that sent it.
//! - **announcements**, on gossipsub, one topic a machine: which leaf proofs an operator holds, and the run it
//!   settles next. Both are hints: a proof is checked whole when it is used, and a run is compared, never followed.
//! - **offers**, on the announcement topic: a message whose witness is more than a topic carries (a shielded
//!   transaction's proof, about 280 KB) is announced by its id, and a peer that does not hold it asks the one
//!   that offered it for the whole message, checks it as at the door, and offers it in turn. A peer's pool answer
//!   names such messages the same way.
//! - **pools, proofs and spans**, on request-response: an operator asks a peer for its pool when the peer joins
//!   a machine's topic, so a message taken before any peer listened (or taken into a run on the far side of a
//!   partition) still reaches every one; it asks for a leaf proof before proving the leaf itself; and a prover at
//!   a machine's settled configuration asks for a span: one node that proves a whole stretch of its run, made by a
//!   peer that joined those leaves for a settlement of its own.
//!
//! - **facts**, on a topic of the hub's own: an operator that takes a fact into its pool announces the fact's word,
//!   and a peer that does not hold it asks for the fact node, checks it under the join, pools it, and announces it
//!   in turn. A peer that joins the topic is asked for every fact it holds. Facts depend on nothing, so every
//!   operator ends up holding every fact, and any of them states any fact in its next settlement.
//!
//! Peers are found by Kademlia, from a bootstrap list, and by mDNS on a local network when asked for. The topics
//! are scoped by chain, the chain's genesis block, and hub, so operators of two hubs, or of two local chains that
//! share an id and a hub address, never hear each other.

use crate::{Shared, lock, say, ws};
use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageAuthenticity, MessageId, TopicHash};
use libp2p::request_response::{self, OutboundRequestId, ProtocolSupport};
use libp2p::swarm::{SwarmEvent, behaviour::toggle::Toggle};
use libp2p::{Multiaddr, PeerId, StreamProtocol, Swarm, identify, identity, kad, mdns, multiaddr::Protocol};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// The largest message a topic carries: a message's two streams at their longest, and the framing and signature
/// gossipsub adds.
const MAX_TRANSMIT: usize = 2 * machine::MAX_BYTES + 4096;
/// The largest proof a peer is asked for: a leaf proof is about 300 KB, sent as hex in JSON.
const MAX_RESPONSE: u64 = 4 * 1024 * 1024;
/// The messages of a pool one answer carries, at most.
const MAX_POOL_ANSWER: usize = 512;
/// How long a peer is waited on for a proof before the leaf is proven here.
const FETCH_WAIT: Duration = Duration::from_secs(20);
/// The peers asked for one proof, at most.
const FETCH_PEERS: usize = 2;
/// The peers asked for one span, at most, one after another.
const SPAN_PEERS: usize = 6;
/// The configurations of a run one request for a span names, at most.
const MAX_AFTERS: usize = 4096;
/// The proofs offered that are remembered, at most.
const MAX_OFFERS: usize = 65_536;
/// How long a prover that starts with no peer waits for one before its first leaf: an operator just started has
/// not met its peers yet.
const FIRST_PEERS: Duration = Duration::from_secs(15);

/// How the operator joins the network: where it listens, whom it asks first, and whether it looks on the local
/// network.
pub struct Config {
    pub listen: Vec<Multiaddr>,
    /// Where peers reach this operator, when that is not where it listens: behind Docker's bridge network an
    /// operator sees only its container's address.
    pub external: Vec<Multiaddr>,
    pub bootstrap: Vec<Multiaddr>,
    pub mdns: bool,
}

impl Config {
    /// From the operator's flags: `--p2p <multiaddr,...>` turns the network on, `--p2p-external <multiaddr,...>`
    /// says where peers reach it, `--bootstrap <multiaddr,...>` names peers to ask first, `--mdns` looks on the
    /// local network. `None` without `--p2p`.
    pub fn of(listen: Option<String>, external: Option<String>, bootstrap: Option<String>, mdns: bool) -> Result<Option<Config>, String> {
        let parse = |list: Option<String>, name: &str| -> Result<Vec<Multiaddr>, String> {
            list.unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| part.parse().map_err(|_| format!("{name}: {part} is no multiaddr")))
                .collect()
        };
        let listen = parse(listen, "--p2p")?;
        if listen.is_empty() {
            return Ok(None);
        }
        Ok(Some(Config { listen, external: parse(external, "--p2p-external")?, bootstrap: parse(bootstrap, "--bootstrap")?, mdns }))
    }
}

/// The flag byte of a message staged whole.
pub const WHOLE: u8 = 0;
/// The flag byte of a witnessed message.
pub const WITNESSED: u8 = 1;
/// The flag byte of a reveal: its second stream is the commitment `c` it opens and the number of the escrow's entry
/// it claims, 64 bytes ([`aseity::reveal_stream`]). Its node, made by its
/// poster, is fetched from a peer by the reveal's id.
pub const REVEAL: u8 = 2;
/// The flag byte of a staged fact entry: its second stream is the fact's word, 32 bytes. The fact's node travels on
/// the facts topic, and must be pooled before the entry is taken.
pub const FACT: u8 = 3;

/// The flag byte a message travels under.
pub fn flag_of(taken: &replica::Taken) -> u8 {
    match taken.source {
        replica::Source::Witnessed => WITNESSED,
        replica::Source::Reveal => REVEAL,
        replica::Source::Fact => FACT,
        _ => WHOLE,
    }
}

/// A message as a topic carries it: a flag byte ([`WHOLE`], [`WITNESSED`] or [`REVEAL`]), the first stream's
/// length in four bytes, the first stream, the second.
pub fn encode(first: &[u8], second: &[u8], flag: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + first.len() + second.len());
    out.push(flag);
    out.extend_from_slice(&(first.len() as u32).to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(second);
    out
}

/// A message from its bytes on a topic, or `None` for bytes that are no message.
pub fn decode(bytes: &[u8]) -> Option<(Vec<u8>, Vec<u8>, u8)> {
    let flag = *bytes.first()?;
    if flag > FACT {
        return None;
    }
    let length = u32::from_be_bytes(bytes.get(1..5)?.try_into().ok()?) as usize;
    let first = bytes.get(5..5usize.checked_add(length)?)?;
    let second = &bytes[5 + length..];
    // A witness may be a shielded transaction's proof; what a machine takes is checked at its door.
    if first.len() > machine::MAX_BYTES || second.len() > crate::kinds::MAX_WITNESS {
        return None;
    }
    if flag == REVEAL && aseity::reveal_of(second).is_none() {
        return None;
    }
    if flag == FACT && second.len() != 32 {
        return None;
    }
    Some((first.to_vec(), second.to_vec(), flag))
}

/// Take a message a peer sent, as at the door. A reveal is taken by [`reveal_from_peer`]: of a kind that keeps a
/// secret, with its poster's node, fetched from a peer by the reveal's id; and only once this operator has read the
/// commitment it opens off the chain. With `wait`, a topic's message, it is taken here, the verdict held until it is
/// taken or refused (or [`REVEAL_WAIT`] passes): gossipsub relays only what passed. Otherwise, from a pool answer or
/// an offer, it is taken in the background, and spread from here once taken.
fn take_carried(shared: &Arc<Shared>, machine: u64, first: &[u8], second: &[u8], flag: u8, wait: bool) -> Result<(String, bool), crate::Refused> {
    if flag == FACT {
        let word: crate::Word = second.try_into().map_err(|_| crate::Refused::Invalid("a fact entry's word is 32 bytes".to_string()))?;
        return crate::take_fact(shared, machine, first, &word);
    }
    if flag != REVEAL {
        return crate::take(shared, machine, first, second, flag == WITNESSED);
    }
    let (c, index) = aseity::reveal_of(second)
        .ok_or_else(|| crate::Refused::Invalid("a reveal's second stream is its commitment and an entry's number".to_string()))?;
    let id = replica::Taken::revealed(first, &c, index).id();
    if holds(shared, machine, &id) {
        return Ok((id, false));
    }
    // A kind that takes a reveal with no node hides nothing: its commitment is the reveal's digest, checked before
    // anything else. (Coins is the one such kind.)
    if crate::reveals_alone(shared, machine) == Some(true) && c != coins::hollow_commitment(first) {
        return Err(crate::Refused::Invalid("the reveal is not of the commitment it names".to_string()));
    }
    let started = {
        let mut waiting = REVEALS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        waiting.len() < MAX_REVEALS && waiting.insert((machine, id.clone()))
    };
    if !started {
        return Ok((id, false));
    }
    if wait {
        let outcome = reveal_from_peer(shared, machine, first, (c, index), &id, REVEAL_WAIT);
        REVEALS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&(machine, id.clone()));
        return match outcome {
            Revealed::Taken => Ok((id, true)),
            Revealed::Refused(why) => Err(crate::Refused::Not(why)),
            Revealed::NotYet => Ok((id, false)),
        };
    }
    let (shared, first, id2) = (shared.clone(), first.to_vec(), id.clone());
    std::thread::spawn(move || {
        reveal_from_peer(&shared, machine, &first, (c, index), &id2, REVEAL_PATIENCE);
        REVEALS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&(machine, id2));
    });
    // Not new as it stands: nothing has checked it yet. Once taken, `submit` or `bring` spreads it.
    Ok((id, false))
}

/// The reveals being taken, and how many at most.
static REVEALS: std::sync::LazyLock<Mutex<std::collections::HashSet<(u64, String)>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashSet::new()));
const MAX_REVEALS: usize = 256;
/// How long a reveal from a pool answer or an offer is tried in the background, at most.
const REVEAL_PATIENCE: Duration = Duration::from_secs(600);
/// How long a reveal on a topic is tried before its verdict, at most: a commitment just posted, a node just brought.
const REVEAL_WAIT: Duration = Duration::from_secs(90);

/// What came of a reveal a peer sent.
enum Revealed {
    Taken,
    Refused(String),
    /// Its commitment not read, or its node not found, in the time allowed.
    NotYet,
}

/// Take a reveal a peer sent: of a kind whose private run keeps no secret, as a page's reveal with no node; of any
/// other, with its poster's node, fetched from the peers by the reveal's id and checked by [`crate::bring`]. Tried
/// again while this operator has not read the commitment off the chain, or while no peer has the node yet.
fn reveal_from_peer(shared: &Arc<Shared>, machine: u64, first: &[u8], c: ([u8; 32], u64), id: &str, patience: Duration) -> Revealed {
    let Some(gossip) = &shared.gossip else { return Revealed::NotYet };
    let began = std::time::Instant::now();
    let mut node: Option<Vec<u8>> = None;
    while began.elapsed() < patience {
        if holds(shared, machine, id) {
            return Revealed::Taken;
        }
        let tried = if crate::reveals_alone(shared, machine) == Some(true) {
            crate::submit(shared, machine, first, &[], false, Some(c))
        } else {
            if node.is_none() {
                node = gossip.fetch_fresh(machine, id).and_then(|(bytes, _)| node_of_frame(&bytes));
            }
            match &node {
                Some(node) => crate::bring(shared, machine, first, &[], false, node, Some(c)),
                None => Err("no peer has its node yet".to_string()),
            }
        };
        match tried {
            Ok(_) => {
                say(&format!("gossip: machine {machine}: reveal {id} from a peer taken"));
                return Revealed::Taken;
            }
            // Its commitment or machine not read here yet, or no node yet: tried again. A node proven from where
            // the run no longer stands is fetched again, for its poster may have proven it again. Anything else is
            // final.
            Err(why) if why.contains("prove it again") => node = None,
            Err(why) if why.contains("commitment") || why.contains("no peer") || why.contains("no such machine") || why.contains("does not follow") => {}
            Err(why) => {
                say(&format!("gossip: machine {machine}: reveal {id} from a peer refused: {why}"));
                return Revealed::Refused(why);
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Revealed::NotYet
}

/// The node of a kept proof's file: its `node` field, in hex.
fn node_of_frame(bytes: &[u8]) -> Option<Vec<u8>> {
    let frame: Value = serde_json::from_slice(bytes).ok()?;
    crate::unhex(frame["node"].as_str()?).ok()
}

/// A message's id on the network: the hash of all its bytes. It is not the message's inbox commitment, which
/// leaves a witnessed transfer's signature out: two copies of one transfer, one badly signed, are two messages
/// here, so a copy with a forged signature sent first cannot shadow the true one. The same message from two
/// operators is one message.
fn message_id(data: &[u8]) -> MessageId {
    MessageId::from(keccak256::hash(data).to_vec())
}

/// An announcement's id: its sender's and its bytes'. Two operators that settle the same run announce the same
/// bytes, and each must still be heard.
fn announcement_id(source: Option<&PeerId>, data: &[u8]) -> MessageId {
    let mut bytes = source.map(|peer| peer.to_bytes()).unwrap_or_default();
    bytes.extend_from_slice(data);
    MessageId::from(keccak256::hash(&bytes).to_vec())
}

fn id_of(message: &gossipsub::Message) -> MessageId {
    if message.topic.as_str().ends_with("/announce") {
        announcement_id(message.source.as_ref(), &message.data)
    } else {
        message_id(&message.data)
    }
}

/// Whether `id` names a message as proofs are kept: `q` and a queue index, or a commitment in hex.
pub fn is_id(id: &str) -> bool {
    match id.strip_prefix('q') {
        Some(digits) => !digits.is_empty() && digits.len() <= 20 && digits.bytes().all(|b| b.is_ascii_digit()),
        None => id.len() == 66 && id.starts_with("0x") && id[2..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
    }
}

/// What an operator announces of a machine.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Announce {
    /// It holds the proof of message `id` from configuration `before`.
    Proven { machine: u64, id: String, before: String },
    /// The run it settles next: from settled configuration `settled`, `count` messages whose commitments hash to
    /// `digest`.
    Run { machine: u64, settled: String, count: u64, digest: String },
    /// It holds message `id`, more than a topic carries: ask it for the message.
    Offered { machine: u64, id: String },
}

impl Announce {
    fn machine(&self) -> u64 {
        match self {
            Announce::Proven { machine, .. } | Announce::Run { machine, .. } | Announce::Offered { machine, .. } => *machine,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Request {
    /// The messages the peer's pool holds for a machine, and those its unsettled run carries.
    Pool { machine: u64 },
    /// The peer's proof of message `id`.
    Proof { machine: u64, id: String },
    /// A span the peer keeps from configuration `before` to whichever of `afters` comes last in that list: the
    /// asker's run reaches each of them, in order.
    Span { machine: u64, before: String, afters: Vec<String> },
    /// The whole message `id` the peer offered.
    Message { machine: u64, id: String },
    /// The fact node of the fact whose word is `word`.
    Fact { word: String },
    /// The words of every fact the peer pools.
    Facts,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    /// A machine's messages as topics carry them, in hex; and the ids of those more than a topic carries, to ask
    /// for one by one.
    Pool {
        machine: u64,
        messages: Vec<String>,
        #[serde(default)]
        offered: Vec<String>,
    },
    /// The message as a topic would carry it, in hex, or none.
    Message { machine: u64, message: Option<String> },
    /// The proof's file in hex, or none.
    Proof { proof: Option<String> },
    /// The span's file in hex, or none.
    Span { span: Option<String> },
    /// The fact node in hex, or none.
    Fact { node: Option<String> },
    /// The words of the peer's facts.
    Facts { words: Vec<String> },
}

use behaviour::{Behaviour, BehaviourEvent};

mod behaviour {
    // The derive's output for a behaviour whose events cannot happen is code rustc calls unreachable.
    #![allow(unreachable_code)]
    use super::{Request, Response};
    use libp2p::swarm::{NetworkBehaviour, behaviour::toggle::Toggle};
    use libp2p::{gossipsub, identify, kad, mdns, request_response};

    #[derive(NetworkBehaviour)]
    pub struct Behaviour {
        pub gossipsub: gossipsub::Behaviour,
        pub kademlia: kad::Behaviour<kad::store::MemoryStore>,
        pub identify: identify::Behaviour,
        pub mdns: Toggle<mdns::tokio::Behaviour>,
        pub exchange: request_response::json::Behaviour<Request, Response>,
    }
}

/// What the rest of the operator asks of the swarm.
enum Command {
    /// Listen for a machine's messages and announcements.
    Follow(u64),
    /// Send a message to every peer that follows its machine.
    Publish { machine: u64, data: Vec<u8> },
    Announce(Announce),
    /// Ask peers for the proof of a message; the answer is the proof's bytes and the peer that sent them.
    Fetch { machine: u64, id: String, reply: std::sync::mpsc::Sender<Option<(Vec<u8>, PeerId)>> },
    /// Ask the peers that follow a machine, one after another, for a span.
    FetchSpan { machine: u64, before: String, afters: Vec<String>, reply: std::sync::mpsc::Sender<Option<(Vec<u8>, PeerId)>> },
    /// A peer sent a proof that did not pass the checks: its offers are not taken again.
    Distrust(PeerId),
    /// Tell the peers of a fact just pooled, by its word.
    AnnounceFact(String),
}

/// What the swarm's own tasks tell its loop: a message's check is done.
enum Checked {
    Message { id: MessageId, source: PeerId, verdict: MessageAcceptance },
}

/// What the operator's page and status show of the network.
#[derive(Default)]
struct View {
    /// When the swarm started, and when it first had a peer.
    started: Option<std::time::Instant>,
    first_peer: Option<std::time::Instant>,
    peer: String,
    listening: Vec<String>,
    peers: BTreeSet<String>,
    /// The run each peer last announced for each machine.
    runs: BTreeMap<(String, u64), (String, u64, String)>,
    relayed: u64,
    refused: u64,
    pulled: u64,
    fetched: u64,
    served: u64,
    spans: u64,
    spans_served: u64,
    /// Messages too large for a topic, asked of the peers that offered them and taken.
    offers_taken: u64,
}

/// The operator's handle on the swarm.
pub struct Gossip {
    commands: mpsc::UnboundedSender<Command>,
    view: Mutex<View>,
    /// The proofs asked for once: a leaf whose proof no peer had is proven here, and never asked for again.
    asked: Mutex<HashSet<(u64, String)>>,
    /// The spans asked for: once for each machine, settled configuration and end of its run.
    asked_spans: Mutex<HashSet<(u64, String, String)>>,
}

impl Gossip {
    /// Listen for a machine: the watcher calls this for every machine the operator follows.
    pub fn follow(&self, machine: u64) {
        let _ = self.commands.send(Command::Follow(machine));
    }

    /// Send a message a page handed this operator to the operator's peers.
    pub fn publish(&self, machine: u64, first: &[u8], second: &[u8], flag: u8) {
        let _ = self.commands.send(Command::Publish { machine, data: encode(first, second, flag) });
    }

    /// Pass on a message just taken into the pool: on its topic, or, if it is more than a topic carries, as an offer
    /// peers ask for.
    pub fn spread(&self, machine: u64, id: &str, first: &[u8], second: &[u8], flag: u8) {
        if first.len().max(second.len()) <= machine::MAX_BYTES {
            self.publish(machine, first, second, flag);
        } else {
            self.announce(Announce::Offered { machine, id: id.to_string() });
        }
    }

    pub fn announce(&self, announce: Announce) {
        let _ = self.commands.send(Command::Announce(announce));
    }

    /// Ask the peers once for the proof of message `id`, waiting at most [`FETCH_WAIT`]. The proof is believed for
    /// nothing: the prover checks it as it checks a proof it kept itself.
    pub fn fetch(&self, machine: u64, id: &str) -> Option<(Vec<u8>, PeerId)> {
        if !self.asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert((machine, id.to_string())) {
            return None;
        }
        self.fetch_fresh(machine, id)
    }

    /// [`Gossip::fetch`], asked however often it was before: a reveal's node, which its poster may bring to a peer
    /// after this operator first asked.
    pub fn fetch_fresh(&self, machine: u64, id: &str) -> Option<(Vec<u8>, PeerId)> {
        self.wait_for_peers();
        let (reply, answer) = std::sync::mpsc::channel();
        self.commands.send(Command::Fetch { machine, id: id.to_string(), reply }).ok()?;
        let got = answer.recv_timeout(FETCH_WAIT * FETCH_PEERS as u32 + Duration::from_secs(1)).ok().flatten();
        if got.is_some() {
            self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner).fetched += 1;
        }
        got
    }

    /// Ask the peers once for a span of a machine from `before`, the settled configuration, to the furthest of
    /// `afters` they keep: the configurations the run reaches, in order. Asked again only when the run reaches
    /// further. The span is believed for nothing: the prover checks it as it checks a leaf's proof.
    pub fn fetch_span(&self, machine: u64, before: &[u8; 32], afters: &[[u8; 32]]) -> Option<(Vec<u8>, PeerId)> {
        let afters: Vec<String> = afters.iter().rev().take(MAX_AFTERS).rev().map(|a| crate::hex(a)).collect();
        let key = (machine, crate::hex(before), afters.last()?.clone());
        if !self.asked_spans.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key) {
            return None;
        }
        self.wait_for_peers();
        let (reply, answer) = std::sync::mpsc::channel();
        self.commands.send(Command::FetchSpan { machine, before: crate::hex(before), afters, reply }).ok()?;
        let got = answer.recv_timeout(FETCH_WAIT * SPAN_PEERS as u32 + Duration::from_secs(1)).ok().flatten();
        if got.is_some() {
            self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner).spans += 1;
        }
        got
    }

    /// Just started: wait a little for peers, and for their subscriptions to arrive.
    fn wait_for_peers(&self) {
        loop {
            let (started, first) = {
                let view = self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                (view.started, view.first_peer)
            };
            let ready = first.is_some_and(|t| t.elapsed() >= Duration::from_secs(2));
            if ready || started.is_none_or(|t| t.elapsed() >= FIRST_PEERS) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Tell the peers of a fact just pooled here: those that do not hold it ask for its node.
    pub fn announce_fact(&self, word: &[u8; 32]) {
        let _ = self.commands.send(Command::AnnounceFact(crate::hex(word)));
    }

    pub fn distrust(&self, peer: PeerId) {
        let _ = self.commands.send(Command::Distrust(peer));
    }

    /// The network in a page's status frame: how many peers, and what passed.
    pub fn summary(&self) -> Value {
        let view = self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        json!({
            "peers": view.peers.len(), "relayed": view.relayed, "refused": view.refused, "fetched": view.fetched,
            "served": view.served, "spans": view.spans, "spans_served": view.spans_served, "offers_taken": view.offers_taken,
        })
    }

    /// The network as a page's status shows it: this operator's peer id and addresses, its peers, the runs they
    /// announced, and how many messages it relayed and refused.
    pub fn json(&self, ours: &dyn Fn(u64) -> Option<(String, u64, String)>) -> Value {
        let view = self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let runs: Vec<Value> = view
            .runs
            .iter()
            .map(|((peer, machine), (settled, count, digest))| {
                let agrees = ours(*machine).is_some_and(|o| o == (settled.clone(), *count, digest.clone()));
                json!({ "peer": peer, "machine": machine, "settled": settled, "count": count, "digest": digest, "agrees": agrees })
            })
            .collect();
        json!({
            "peer": view.peer, "listening": view.listening, "peers": view.peers.iter().collect::<Vec<_>>(),
            "runs": runs, "relayed": view.relayed, "refused": view.refused, "pulled": view.pulled,
            "fetched": view.fetched, "served": view.served, "spans": view.spans, "spans_served": view.spans_served,
            "offers_taken": view.offers_taken,
        })
    }
}

/// The digest of a run as [`Announce::Run`] carries it: the hash of its messages' commitments, in order.
pub fn digest(commitments: &[[u8; 32]]) -> String {
    crate::hex(&keccak256::hash(&commitments.concat()))
}

/// The operator's libp2p key, kept in its data directory so it is the same peer after a restart.
fn keypair(data: &std::path::Path) -> Result<identity::Keypair, String> {
    let path = data.join("p2p.key");
    if let Ok(bytes) = std::fs::read(&path) {
        return identity::Keypair::from_protobuf_encoding(&bytes).map_err(|e| format!("{}: {e}", path.display()));
    }
    let keypair = identity::Keypair::generate_ed25519();
    let bytes = keypair.to_protobuf_encoding().map_err(|e| e.to_string())?;
    std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(keypair)
}

/// The topics of the operator's hub: `pcs/<chain>/<genesis>/<hub>/<machine>/<kind>`.
struct Topics {
    scope: String,
}

impl Topics {
    fn messages(&self, machine: u64) -> IdentTopic {
        IdentTopic::new(format!("{}/{machine}/messages", self.scope))
    }

    fn announce(&self, machine: u64) -> IdentTopic {
        IdentTopic::new(format!("{}/{machine}/announce", self.scope))
    }

    /// The hub's facts: one topic, for they are of no machine.
    fn facts(&self) -> IdentTopic {
        IdentTopic::new(format!("{}/facts", self.scope))
    }

    /// The machine and kind a topic of this hub names.
    fn of(&self, topic: &TopicHash) -> Option<(u64, bool)> {
        let rest = topic.as_str().strip_prefix(&self.scope)?.strip_prefix('/')?;
        let (machine, kind) = rest.split_once('/')?;
        Some((machine.parse().ok()?, kind == "messages"))
    }
}

/// The score a topic gives its peers. Only a message that fails the checks counts against a peer: gossipsub's
/// default penalties for delivering too few messages would punish every peer of a quiet machine.
/// A peer earns at most 20 for messages it delivered first, and loses 20 times the square of the invalid messages
/// it sent, forgotten by a tenth a second: three put even a peer with all its credit below the graylist (-80),
/// where its messages are dropped unread. Time in the mesh earns nothing: gossipsub counts it in milliseconds, and
/// it would cover a spammer that has merely been connected long.
fn topic_score() -> gossipsub::TopicScoreParams {
    gossipsub::TopicScoreParams {
        topic_weight: 1.0,
        time_in_mesh_weight: 0.0,
        first_message_deliveries_weight: 1.0,
        first_message_deliveries_cap: 20.0,
        mesh_message_deliveries_weight: 0.0,
        mesh_failure_penalty_weight: 0.0,
        invalid_message_deliveries_weight: -20.0,
        invalid_message_deliveries_decay: 0.9,
        ..Default::default()
    }
}

/// Start the swarm in a thread of its own. Returns the handle the operator keeps; the swarm reads the operator's
/// state through `shared` once it is built, so it is started after.
pub fn start(config: Config, data: &std::path::Path, scope: String) -> Result<(Gossip, Starter), String> {
    let keypair = keypair(data)?;
    let (commands, inbox) = mpsc::unbounded_channel();
    let peer = PeerId::from(keypair.public());
    let gossip = Gossip {
        commands,
        view: Mutex::new(View { peer: peer.to_string(), started: Some(std::time::Instant::now()), ..View::default() }),
        asked: Mutex::new(HashSet::new()),
        asked_spans: Mutex::new(HashSet::new()),
    };
    Ok((gossip, Starter { config, keypair, inbox, topics: Topics { scope } }))
}

/// What [`start`] made, to run once the operator's shared state exists.
pub struct Starter {
    config: Config,
    keypair: identity::Keypair,
    inbox: mpsc::UnboundedReceiver<Command>,
    topics: Topics,
}

impl Starter {
    pub fn run(self, shared: std::sync::Arc<Shared>) {
        std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
                Ok(runtime) => runtime,
                Err(error) => return say(&format!("gossip: no runtime: {error}")),
            };
            if let Err(error) = runtime.block_on(swarm_loop(self, shared)) {
                say(&format!("gossip stopped: {error}"));
            }
        });
    }
}

fn build(keypair: identity::Keypair, mdns_on: bool) -> Result<Swarm<Behaviour>, String> {
    let swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .map_err(|e| e.to_string())?
        .with_quic()
        .with_dns()
        .map_err(|e| e.to_string())?
        .with_behaviour(|key| {
            let peer = PeerId::from(key.public());
            let config = gossipsub::ConfigBuilder::default()
                .heartbeat_interval(Duration::from_secs(1))
                .validation_mode(gossipsub::ValidationMode::Strict)
                .validate_messages()
                .max_transmit_size(MAX_TRANSMIT)
                .message_id_fn(id_of)
                .build()
                .map_err(|e| e.to_string())?;
            let mut gossipsub = gossipsub::Behaviour::new(MessageAuthenticity::Signed(key.clone()), config)?;
            let score = gossipsub::PeerScoreParams { ip_colocation_factor_weight: 0.0, ..Default::default() };
            gossipsub.with_peer_score(score, gossipsub::PeerScoreThresholds::default())?;
            let mut kademlia = kad::Behaviour::with_config(
                peer,
                kad::store::MemoryStore::new(peer),
                kad::Config::new(StreamProtocol::new("/pcs/kad/1")),
            );
            // Every operator answers queries: one behind no address it knows it has would otherwise be found by no one.
            kademlia.set_mode(Some(kad::Mode::Server));
            let identify = identify::Behaviour::new(identify::Config::new("/pcs/1".to_string(), key.public()));
            let mdns = if mdns_on { Some(mdns::tokio::Behaviour::new(mdns::Config::default(), peer)?) } else { None };
            let codec = request_response::json::codec::Codec::default()
                .set_request_size_maximum(512 * 1024)
                .set_response_size_maximum(MAX_RESPONSE);
            let exchange = request_response::Behaviour::with_codec(
                codec,
                [(StreamProtocol::new("/pcs/exchange/1"), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(FETCH_WAIT),
            );
            Ok(Behaviour { gossipsub, kademlia, identify, mdns: Toggle::from(mdns), exchange })
        })
        .map_err(|e| e.to_string())?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    Ok(swarm)
}

/// A proof or a span asked for and not yet answered: what was asked, the peers still to ask, and where the
/// answer goes.
struct Fetching {
    request: Request,
    rest: Vec<PeerId>,
    reply: std::sync::mpsc::Sender<Option<(Vec<u8>, PeerId)>>,
}

async fn swarm_loop(starter: Starter, shared: std::sync::Arc<Shared>) -> Result<(), String> {
    let Starter { config, keypair, mut inbox, topics } = starter;
    let mut swarm = build(keypair, config.mdns)?;
    let gossip = shared.gossip.as_ref().ok_or("no gossip handle")?;
    for address in &config.listen {
        swarm.listen_on(address.clone()).map_err(|e| format!("cannot listen on {address}: {e}"))?;
    }
    for address in &config.external {
        swarm.add_external_address(address.clone());
    }
    for address in &config.bootstrap {
        if let Some(Protocol::P2p(peer)) = address.iter().last() {
            swarm.behaviour_mut().kademlia.add_address(&peer, address.clone());
        }
        if let Err(error) = swarm.dial(address.clone()) {
            say(&format!("gossip: cannot dial {address}: {error}"));
        }
    }
    let (checked_tx, mut checked) = mpsc::unbounded_channel::<Checked>();
    let mut followed: BTreeSet<u64> = BTreeSet::new();
    // Who offered which proof, from their announcements; and the peers whose proofs failed the checks.
    let mut offers: HashMap<(u64, String), Vec<PeerId>> = HashMap::new();
    let mut distrusted: HashSet<PeerId> = HashSet::new();
    let mut fetching: HashMap<OutboundRequestId, Fetching> = HashMap::new();
    // The messages asked of the peers that offered them, and not yet answered.
    let mut asking: HashMap<OutboundRequestId, (u64, String)> = HashMap::new();
    // The facts asked of peers, and not yet answered.
    let mut asking_facts: HashMap<OutboundRequestId, String> = HashMap::new();
    let facts_topic = topics.facts();
    let _ = swarm.behaviour_mut().gossipsub.subscribe(&facts_topic);
    let _ = swarm.behaviour_mut().gossipsub.set_topic_params(facts_topic.clone(), topic_score());
    let mut walk = tokio::time::interval(Duration::from_secs(30));
    let view = |f: &mut dyn FnMut(&mut View)| f(&mut gossip.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner));

    loop {
        tokio::select! {
            _ = walk.tick() => {
                // Kademlia's walk finds the peers of the peers this operator knows.
                let _ = swarm.behaviour_mut().kademlia.bootstrap();
            }
            Some(command) = inbox.recv() => match command {
                Command::Follow(machine) => {
                    if followed.insert(machine) {
                        for topic in [topics.messages(machine), topics.announce(machine)] {
                            let _ = swarm.behaviour_mut().gossipsub.subscribe(&topic);
                            let _ = swarm.behaviour_mut().gossipsub.set_topic_params(topic, topic_score());
                        }
                    }
                }
                Command::Publish { machine, data } => {
                    // A message no peer hears now reaches each when it joins: it asks for this operator's pool.
                    match swarm.behaviour_mut().gossipsub.publish(topics.messages(machine), data) {
                        Ok(_) => view(&mut |v| v.relayed += 1),
                        Err(gossipsub::PublishError::NoPeersSubscribedToTopic | gossipsub::PublishError::Duplicate) => {}
                        Err(error) => say(&format!("gossip: machine {machine}: a message was not sent: {error}")),
                    }
                }
                Command::Announce(announce) => {
                    let machine = announce.machine();
                    if let Ok(data) = serde_json::to_vec(&announce) {
                        let _ = swarm.behaviour_mut().gossipsub.publish(topics.announce(machine), data);
                    }
                }
                Command::Fetch { machine, id, reply } => {
                    // Those who announced the proof first, then any peer that follows the machine.
                    let topic = topics.messages(machine).hash();
                    let mut peers: Vec<PeerId> = offers.get(&(machine, id.clone())).cloned().unwrap_or_default();
                    for (peer, their) in swarm.behaviour().gossipsub.all_peers() {
                        if their.contains(&&topic) && !peers.contains(peer) {
                            peers.push(*peer);
                        }
                    }
                    peers.retain(|peer| !distrusted.contains(peer));
                    peers.truncate(FETCH_PEERS);
                    next_peer(&mut swarm, &mut fetching, Fetching { request: Request::Proof { machine, id }, rest: peers, reply });
                }
                Command::FetchSpan { machine, before, afters, reply } => {
                    let topic = topics.messages(machine).hash();
                    let mut peers: Vec<PeerId> = swarm
                        .behaviour()
                        .gossipsub
                        .all_peers()
                        .filter(|(peer, their)| their.contains(&&topic) && !distrusted.contains(*peer))
                        .map(|(peer, _)| *peer)
                        .collect();
                    peers.truncate(SPAN_PEERS);
                    next_peer(&mut swarm, &mut fetching, Fetching { request: Request::Span { machine, before, afters }, rest: peers, reply });
                }
                Command::AnnounceFact(word) => {
                    let data = serde_json::to_vec(&json!({ "word": word })).unwrap_or_default();
                    let _ = swarm.behaviour_mut().gossipsub.publish(facts_topic.clone(), data);
                }
                Command::Distrust(peer) => {
                    say(&format!("gossip: peer {peer} sent a proof that failed the checks: its offers are ignored"));
                    distrusted.insert(peer);
                    swarm.behaviour_mut().gossipsub.set_application_score(&peer, -100.0);
                }
            },
            Some(Checked::Message { id, source, verdict }) = checked.recv() => {
                match verdict {
                    MessageAcceptance::Accept => view(&mut |v| v.relayed += 1),
                    MessageAcceptance::Reject => view(&mut |v| v.refused += 1),
                    MessageAcceptance::Ignore => {}
                }
                let _ = swarm.behaviour_mut().gossipsub.report_message_validation_result(&id, &source, verdict);
            }
            event = swarm.select_next_some() => match event {
                SwarmEvent::NewListenAddr { address, .. } => {
                    let full = address.with(Protocol::P2p(*swarm.local_peer_id()));
                    say(&format!("gossip: listening on {full}"));
                    view(&mut |v| v.listening.push(full.to_string()));
                }
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    view(&mut |v| {
                        v.peers.insert(peer_id.to_string());
                        v.first_peer.get_or_insert_with(std::time::Instant::now);
                    });
                }
                SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } => {
                    view(&mut |v| { v.peers.remove(&peer_id.to_string()); });
                }
                SwarmEvent::Behaviour(event) => match event {
                    BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. }) => {
                        for address in info.listen_addrs {
                            swarm.behaviour_mut().kademlia.add_address(&peer_id, address);
                        }
                    }
                    BehaviourEvent::Kademlia(kad::Event::RoutingUpdated { peer, addresses, .. }) => {
                        if !swarm.is_connected(&peer) {
                            for address in addresses.iter() {
                                let _ = swarm.dial(address.clone().with_p2p(peer).unwrap_or_else(|a| a));
                            }
                        }
                    }
                    BehaviourEvent::Mdns(mdns::Event::Discovered(found)) => {
                        for (peer, address) in found {
                            swarm.behaviour_mut().kademlia.add_address(&peer, address.clone());
                            if !swarm.is_connected(&peer) {
                                let _ = swarm.dial(address);
                            }
                        }
                    }
                    BehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { peer_id, topic }) => {
                        // A peer that joins the facts is asked for all it holds.
                        if topic == facts_topic.hash() {
                            swarm.behaviour_mut().exchange.send_request(&peer_id, Request::Facts);
                        }
                        // A peer that joins a machine's messages is asked for its pool, as it asks for this one's.
                        if let Some((machine, true)) = topics.of(&topic) {
                            swarm.behaviour_mut().exchange.send_request(&peer_id, Request::Pool { machine });
                        }
                    }
                    BehaviourEvent::Gossipsub(gossipsub::Event::Message { propagation_source, message_id, message })
                        if message.topic == facts_topic.hash() =>
                    {
                        // A fact's word: asked for if it is not held here. Its node is checked whole when it comes.
                        let word = serde_json::from_slice::<Value>(&message.data)
                            .ok()
                            .and_then(|v| v["word"].as_str().map(str::to_string))
                            .filter(|w| crate::facts::word_of(w).is_some());
                        let verdict = match word {
                            Some(word) => {
                                let from = message.source.unwrap_or(propagation_source);
                                ask_fact(&mut swarm, &mut asking_facts, &shared, from, word);
                                MessageAcceptance::Accept
                            }
                            None => MessageAcceptance::Reject,
                        };
                        let _ = checked_tx.send(Checked::Message { id: message_id, source: propagation_source, verdict });
                    }
                    BehaviourEvent::Gossipsub(gossipsub::Event::Message { propagation_source, message_id, message }) => {
                        let tx = checked_tx.clone();
                        match topics.of(&message.topic) {
                            Some((machine, true)) => {
                                let shared = shared.clone();
                                tokio::task::spawn_blocking(move || {
                                    let verdict = check_message(&shared, machine, &message.data);
                                    let _ = tx.send(Checked::Message { id: message_id, source: propagation_source, verdict });
                                });
                            }
                            Some((machine, false)) => {
                                let verdict = match serde_json::from_slice::<Announce>(&message.data) {
                                    Ok(Announce::Offered { machine: of, id }) if of == machine && is_id(&id) => {
                                        let from = message.source.unwrap_or(propagation_source);
                                        ask_message(&mut swarm, &mut asking, &shared, from, machine, id);
                                        MessageAcceptance::Accept
                                    }
                                    Ok(announce) if announce.machine() == machine => {
                                        let from = message.source.unwrap_or(propagation_source);
                                        heard(&mut offers, gossip, from, announce);
                                        MessageAcceptance::Accept
                                    }
                                    _ => MessageAcceptance::Reject,
                                };
                                let _ = tx.send(Checked::Message { id: message_id, source: propagation_source, verdict });
                            }
                            None => {
                                let _ = tx.send(Checked::Message { id: message_id, source: propagation_source, verdict: MessageAcceptance::Reject });
                            }
                        }
                    }
                    BehaviourEvent::Exchange(request_response::Event::Message { peer, message, .. }) => match message {
                        request_response::Message::Request { request, channel, .. } => {
                            let response = answer(&shared, request);
                            match response {
                                Response::Proof { proof: Some(_) } => view(&mut |v| v.served += 1),
                                Response::Span { span: Some(_) } => view(&mut |v| v.spans_served += 1),
                                _ => {}
                            }
                            let _ = swarm.behaviour_mut().exchange.send_response(channel, response);
                        }
                        request_response::Message::Response { request_id, response } => match response {
                            Response::Pool { machine, messages, offered } => {
                                let puller = shared.clone();
                                let count = messages.len().min(MAX_POOL_ANSWER);
                                tokio::task::spawn_blocking(move || pulled(&puller, peer, machine, messages));
                                if count > 0 {
                                    view(&mut |v| v.pulled += count as u64);
                                }
                                for id in offered.into_iter().filter(|id| is_id(id)).take(MAX_POOL_ANSWER) {
                                    ask_message(&mut swarm, &mut asking, &shared, peer, machine, id);
                                }
                            }
                            Response::Message { machine, message } => {
                                if let Some((asked, id)) = asking.remove(&request_id)
                                    && asked == machine
                                    && let Some(text) = message
                                {
                                    let shared = shared.clone();
                                    tokio::task::spawn_blocking(move || offered_message(&shared, peer, machine, &id, &text));
                                }
                            }
                            Response::Fact { node } => {
                                if let Some(word) = asking_facts.remove(&request_id)
                                    && let Some(bytes) = node.and_then(|text| crate::unhex(&text).ok())
                                {
                                    let shared = shared.clone();
                                    tokio::task::spawn_blocking(move || fact_from(&shared, peer, &word, &bytes));
                                }
                            }
                            Response::Facts { words } => {
                                for word in words.into_iter().filter(|w| crate::facts::word_of(w).is_some()).take(crate::facts::MAX_FACTS) {
                                    ask_fact(&mut swarm, &mut asking_facts, &shared, peer, word);
                                }
                            }
                            Response::Proof { proof } | Response::Span { span: proof } => {
                                if let Some(fetch) = fetching.remove(&request_id) {
                                    let bytes = proof.and_then(|text| crate::unhex(&text).ok());
                                    match bytes {
                                        Some(bytes) => {
                                            let _ = fetch.reply.send(Some((bytes, peer)));
                                        }
                                        None => next_peer(&mut swarm, &mut fetching, fetch),
                                    }
                                }
                            }
                        },
                    },
                    BehaviourEvent::Exchange(request_response::Event::OutboundFailure { request_id, .. }) => {
                        asking.remove(&request_id);
                        asking_facts.remove(&request_id);
                        if let Some(fetch) = fetching.remove(&request_id) {
                            next_peer(&mut swarm, &mut fetching, fetch);
                        }
                    }
                    _ => {}
                },
                _ => {}
            },
        }
    }
}

/// Ask the next peer for what the last one did not send, or answer that none did.
fn next_peer(swarm: &mut Swarm<Behaviour>, fetching: &mut HashMap<OutboundRequestId, Fetching>, mut fetch: Fetching) {
    if fetch.rest.is_empty() {
        let _ = fetch.reply.send(None);
        return;
    }
    let peer = fetch.rest.remove(0);
    let request = swarm.behaviour_mut().exchange.send_request(&peer, fetch.request.clone());
    fetching.insert(request, fetch);
}

/// Ask `peer` for message `id` of `machine`, which it offered, unless the pool or the run holds it already or it
/// is asked for already. The table of what is asked is bounded.
fn ask_message(
    swarm: &mut Swarm<Behaviour>,
    asking: &mut HashMap<OutboundRequestId, (u64, String)>,
    shared: &Shared,
    peer: PeerId,
    machine: u64,
    id: String,
) {
    if asking.len() >= MAX_OFFERS || asking.values().any(|(m, i)| *m == machine && *i == id) || holds(shared, machine, &id) {
        return;
    }
    let request = swarm.behaviour_mut().exchange.send_request(&peer, Request::Message { machine, id: id.clone() });
    asking.insert(request, (machine, id));
}

/// Ask `peer` for the fact node of `word`, unless the pool holds it or it is asked for already.
fn ask_fact(
    swarm: &mut Swarm<Behaviour>,
    asking: &mut HashMap<OutboundRequestId, String>,
    shared: &Shared,
    peer: PeerId,
    word: String,
) {
    let Some(bytes) = crate::facts::word_of(&word) else { return };
    if asking.len() >= MAX_OFFERS || asking.values().any(|w| *w == word) || crate::facts::holds(shared, &bytes) {
        return;
    }
    let request = swarm.behaviour_mut().exchange.send_request(&peer, Request::Fact { word: word.clone() });
    asking.insert(request, word);
}

/// Take a fact node a peer sent, checked under the join. A node that proves no fact, or another fact than the
/// one asked for, costs the peer its standing.
fn fact_from(shared: &Shared, peer: PeerId, word: &str, bytes: &[u8]) {
    match crate::facts::take(shared, bytes) {
        Ok((taken, new)) if crate::hex(&taken) == word => {
            if new {
                say(&format!("gossip: fact {word} from peer {peer} taken into the pool"));
            }
        }
        Ok((taken, _)) => say(&format!("gossip: peer {peer} answered for fact {word} with fact {}", crate::hex(&taken))),
        Err(crate::facts::Refused::Not(why)) => say(&format!("gossip: fact {word} from peer {peer} not taken: {why}")),
        Err(crate::facts::Refused::Invalid(why)) => {
            say(&format!("gossip: peer {peer} sent a fact {word} that is none: {why}"));
            if let Some(gossip) = &shared.gossip {
                gossip.distrust(peer);
            }
        }
    }
}

/// Whether the pool, or the machine's run, holds message `id`.
fn holds(shared: &Shared, machine: u64, id: &str) -> bool {
    let state = lock(shared);
    state.pool.iter().any(|p| p.machine == machine && p.taken.id() == id)
        || state.replica.machines.get(machine as usize).is_some_and(|f| f.run().iter().any(|t| t.id() == id))
}

/// Take a message a peer sent when asked for one it offered, checked as at the door, and offer it in turn.
fn offered_message(shared: &Arc<Shared>, peer: PeerId, machine: u64, id: &str, text: &str) {
    let Some((first, second, flag)) = crate::unhex(text).ok().as_deref().and_then(decode) else {
        say(&format!("gossip: peer {peer} answered for message {id} with bytes that are no message"));
        return;
    };
    match take_carried(shared, machine, &first, &second, flag, false) {
        Ok((taken, true)) if taken == id => {
            crate::keep_pool(shared);
            say(&format!("gossip: machine {machine}: message {id}, offered by peer {peer}, taken into the pool"));
            if let Some(gossip) = &shared.gossip {
                gossip.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner).offers_taken += 1;
                gossip.spread(machine, id, &first, &second, flag);
            }
        }
        Ok((taken, _)) if taken != id => say(&format!("gossip: peer {peer} answered for message {id} with message {taken}")),
        Ok(_) => {}
        Err(refused) => say(&format!("gossip: machine {machine}: message {id} from peer {peer} refused: {}", refused.text())),
    }
}

/// Take what an announcement says: a proof offered, or a run.
fn heard(offers: &mut HashMap<(u64, String), Vec<PeerId>>, gossip: &Gossip, from: PeerId, announce: Announce) {
    match announce {
        Announce::Proven { machine, id, .. } => {
            // Any peer may announce any id: the table is bounded.
            if is_id(&id) && (offers.len() < MAX_OFFERS || offers.contains_key(&(machine, id.clone()))) {
                let peers = offers.entry((machine, id)).or_default();
                if !peers.contains(&from) && peers.len() < 8 {
                    peers.push(from);
                }
            }
        }
        Announce::Offered { .. } => {}
        Announce::Run { machine, settled, count, digest } => {
            let mut view = gossip.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if view.runs.len() < 4096 || view.runs.contains_key(&(from.to_string(), machine)) {
                view.runs.insert((from.to_string(), machine), (settled, count, digest));
            }
        }
    }
}

/// Check a message a peer relayed, as a page's message is checked at the door, and take it into the pool. It is
/// relayed on if it is new here, rejected (and counted against the peer) if it fails a check that needs no state,
/// and dropped quietly otherwise: a message already held, a full pool, a machine not read yet.
fn check_message(shared: &Arc<Shared>, machine: u64, data: &[u8]) -> MessageAcceptance {
    let Some((first, second, flag)) = decode(data) else { return MessageAcceptance::Reject };
    match take_carried(shared, machine, &first, &second, flag, true) {
        Ok((_, true)) => MessageAcceptance::Accept,
        Ok((_, false)) => MessageAcceptance::Ignore,
        Err(crate::Refused::Invalid(_)) => MessageAcceptance::Reject,
        Err(crate::Refused::Not(_)) => MessageAcceptance::Ignore,
    }
}

/// Take a peer's pool into this one's, and pass on to the other peers what was new here.
fn pulled(shared: &Arc<Shared>, peer: PeerId, machine: u64, messages: Vec<String>) {
    // A peer's pool can arrive before this operator has read the chain and knows its machines: it waits for the
    // first read, or every message in it would be refused as of no machine followed here.
    let waited = std::time::Instant::now();
    while !crate::lock(shared).synced && waited.elapsed() < Duration::from_secs(120) {
        std::thread::sleep(Duration::from_millis(250));
    }
    let (mut new, mut invalid) = (0, 0);
    for text in messages.into_iter().take(MAX_POOL_ANSWER) {
        let Some((first, second, flag)) = crate::unhex(&text).ok().as_deref().and_then(decode) else {
            invalid += 1;
            continue;
        };
        match take_carried(shared, machine, &first, &second, flag, false) {
            Ok((id, true)) => {
                new += 1;
                if let Some(gossip) = &shared.gossip {
                    gossip.spread(machine, &id, &first, &second, flag);
                }
            }
            Ok(_) | Err(crate::Refused::Not(_)) => {}
            Err(crate::Refused::Invalid(_)) => invalid += 1,
        }
    }
    if new > 0 || invalid > 0 {
        say(&format!("gossip: peer {peer}'s pool gave {new} new messages{}", if invalid > 0 { format!(", {invalid} refused") } else { String::new() }));
    }
}

/// Answer a peer's request: the pool of a machine, or a proof this operator keeps.
fn answer(shared: &Shared, request: Request) -> Response {
    match request {
        Request::Pool { machine } => {
            let state = lock(shared);
            let frame = |t: &replica::Taken| crate::hex(&encode(&t.first, &t.second, flag_of(t)));
            // What waits in the pool, and what a run carries that no settlement has consumed yet: on the far side
            // of a partition, the second is all another operator has of the messages handed to this one.
            let carried = state.replica.machines.get(machine as usize).map(|f| f.carried_unsettled()).unwrap_or_default();
            let messages = state
                .pool
                .iter()
                .filter(|p| p.machine == machine)
                .map(|p| &p.taken)
                .chain(carried)
                .collect::<Vec<_>>();
            // A message more than a topic carries is named, to be asked for by itself.
            let fits = |t: &&replica::Taken| t.first.len().max(t.second.len()) <= machine::MAX_BYTES;
            let offered = messages.iter().filter(|t| !fits(t)).take(MAX_POOL_ANSWER).map(|t| t.id()).collect();
            let messages = messages.into_iter().filter(fits).take(MAX_POOL_ANSWER).map(frame).collect();
            Response::Pool { machine, messages, offered }
        }
        Request::Span { machine, before, afters } => {
            let word = |text: &String| crate::unhex(text).ok().and_then(|b| <[u8; 32]>::try_from(b).ok());
            let Some(before) = word(&before) else { return Response::Span { span: None } };
            // The furthest of the asker's configurations that a kept span ends at.
            let span = afters
                .iter()
                .take(MAX_AFTERS)
                .rev()
                .filter_map(word)
                .map(|after| ws::span_path(shared, machine, &before, &after))
                .find(|path| std::fs::metadata(path).is_ok_and(|m| m.len() <= MAX_RESPONSE / 2 - 16))
                .and_then(|path| std::fs::read(path).ok())
                .map(|bytes| crate::hex(&bytes));
            Response::Span { span }
        }
        Request::Proof { machine, id } => {
            let proof = is_id(&id)
                .then(|| ws::proof_path(shared, machine, &id))
                .filter(|path| std::fs::metadata(path).is_ok_and(|m| m.len() <= MAX_RESPONSE / 2 - 16))
                .and_then(|path| std::fs::read(path).ok())
                .map(|bytes| crate::hex(&bytes));
            Response::Proof { proof }
        }
        Request::Fact { word } => {
            let node = crate::facts::word_of(&word).and_then(|w| crate::facts::bytes_of(shared, &w)).map(|b| crate::hex(&b));
            Response::Fact { node }
        }
        Request::Facts => Response::Facts { words: crate::facts::words(shared).iter().map(|w| crate::hex(w)).collect() },
        Request::Message { machine, id } => {
            let state = lock(shared);
            let carried = state.replica.machines.get(machine as usize).map(|f| f.carried_unsettled()).unwrap_or_default();
            let message = state
                .pool
                .iter()
                .filter(|p| p.machine == machine)
                .map(|p| &p.taken)
                .chain(carried)
                .find(|t| t.id() == id)
                .map(|t| crate::hex(&encode(&t.first, &t.second, flag_of(t))));
            Response::Message { machine, message }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_framed_and_unframed() {
        let framed = encode(b"first", b"second", WITNESSED);
        assert_eq!(decode(&framed), Some((b"first".to_vec(), b"second".to_vec(), WITNESSED)));
        assert_eq!(decode(&encode(b"", b"", WHOLE)), Some((vec![], vec![], WHOLE)));
        // A reveal carries the commitment it opens and the entry it claims, 64 bytes, and nothing else.
        let named = aseity::reveal_stream(&[7; 32], 5);
        assert_eq!(decode(&encode(b"tape", &named, REVEAL)), Some((b"tape".to_vec(), named, REVEAL)));
        assert_eq!(decode(&encode(b"tape", &[7; 32], REVEAL)), None);
        assert_eq!(decode(&encode(b"tape", &[7; 64], REVEAL)), None, "an entry's number is below 2^32");
        assert_eq!(decode(&[3, 0, 0, 0, 0]), None);
        // A flag that is neither, a length past the end, a stream too long: no message.
        assert_eq!(decode(&[2, 0, 0, 0, 0]), None);
        assert_eq!(decode(&[0, 0, 0, 0, 9, 1]), None);
        assert_eq!(decode(&[0, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(decode(&[]), None);
        let long = vec![0u8; machine::MAX_BYTES + 1];
        assert_eq!(decode(&encode(&long, b"", WHOLE)), None);
        // One transfer signed two ways is two messages on the network.
        assert_ne!(message_id(&encode(b"t", b"sig-a", WITNESSED)), message_id(&encode(b"t", b"sig-b", WITNESSED)));
        // One announcement from two operators is two.
        let (a, b) = (PeerId::random(), PeerId::random());
        assert_ne!(announcement_id(Some(&a), b"run"), announcement_id(Some(&b), b"run"));
        assert_eq!(announcement_id(Some(&a), b"run"), announcement_id(Some(&a), b"run"));
    }

    /// A peer that relays messages no operator could take falls below the graylist after three, by the scores this
    /// operator gives its topics: two real swarms on 127.0.0.1.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_that_relays_invalid_messages_is_graylisted() {
        let mut a = build(identity::Keypair::generate_ed25519(), false).unwrap();
        let mut b = build(identity::Keypair::generate_ed25519(), false).unwrap();
        let topic = IdentTopic::new("pcs/test/0/messages");
        for swarm in [&mut a, &mut b] {
            swarm.behaviour_mut().gossipsub.subscribe(&topic).unwrap();
            swarm.behaviour_mut().gossipsub.set_topic_params(topic.clone(), topic_score()).unwrap();
        }
        a.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = a.select_next_some().await {
                break address;
            }
        };
        b.dial(address).unwrap();
        let spammer = *b.local_peer_id();
        let (mut sent, mut rejected) = (0u8, 0);
        let mut scores = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while rejected < 3 {
            assert!(tokio::time::Instant::now() < deadline, "only {rejected} messages arrived");
            tokio::select! {
                _ = tick.tick() => {
                    // A flag byte that is neither whole nor witnessed: no message.
                    if b.behaviour_mut().gossipsub.publish(topic.clone(), vec![2, sent, 0, 0, 0]).is_ok() {
                        sent += 1;
                    }
                }
                event = a.select_next_some() => {
                    if let SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message { propagation_source, message_id, message })) = event {
                        assert!(decode(&message.data).is_none());
                        a.behaviour_mut().gossipsub.report_message_validation_result(&message_id, &propagation_source, MessageAcceptance::Reject);
                        rejected += 1;
                        scores.push(a.behaviour().gossipsub.peer_score(&spammer).unwrap_or(0.0));
                    }
                }
                _ = b.select_next_some() => {}
            }
        }
        let graylist = gossipsub::PeerScoreThresholds::default().graylist_threshold;
        assert!(scores[0] > graylist, "one invalid message is forgiven: {scores:?}");
        assert!(scores[2] < graylist, "three put the peer below the graylist ({graylist}): {scores:?}");
        println!("scores after each invalid message: {scores:?}");
    }

    #[test]
    fn ids_are_strict() {
        assert!(is_id("q0") && is_id("q12345"));
        assert!(is_id(&format!("0x{}", "ab".repeat(32))));
        for bad in ["q", "q-1", "q1/../x", "0x", "../q1", &format!("0x{}", "AB".repeat(32)), &format!("0x{}", "ab".repeat(33))] {
            assert!(!is_id(bad), "{bad}");
        }
    }
}
