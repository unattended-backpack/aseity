//! A wallet for a shielded coins machine of a hub, as a library: what the command-line wallet (`main.rs`) and the
//! client's WebAssembly prover (`crates/prover-wasm`, which Ark runs) both do, and nothing that touches a file or the
//! network. The caller reads an operator's state, keeps the wallet's state, and hands what this makes to operators.
//!
//! [`Machine::rebuild`] rebuilds a machine from an operator's state (`/api/state`): each message of its run taken as
//! the machine takes it (a posted batch's marker and its entries, each spend applied or refused; a deposit's note
//! made, wei paid back, or nothing but the inbox moved), checked against the configuration the operator says the run
//! reaches. [`Wallet::scan`] finds the wallet's notes in it: every note made travels sealed to its owner with
//! ML-KEM-768 ([`seal`]), and a note that opens under the wallet's key, and commits to what the run holds, is the
//! wallet's. A spend is proven here, in zero knowledge, and comes back as a posted entry with its credential's proof,
//! the body an operator's `/api/entry` takes: the operators pool it and post it in a batch (`docs/posted-batches.md`).
//!
//! A wallet's state ([`Wallet::state`]) is how many deposits it made (a deposit's note is found by its commitment,
//! which no ciphertext carries, and its `rcm` is derived from the key and the deposit's number), the transactions it
//! made that no settlement has taken in yet, and the private payments it has not revealed, each kept as what makes its
//! transaction again and the blind of its commitment. Its spending key is kept
//! apart from it, by the caller. Its notes are not kept: they are found again in the run each time. A wallet restored
//! from its key alone finds every note again, its deposits' included; it loses only its private payments not yet
//! revealed, whose wei [`Wallet::escrowed_from`] still finds for a cancel.

pub mod seal;

use rand::{CryptoRng, Rng};
use seal::{Opener, Recipient, seal_change};
use serde_json::{Value, json};
use shielded::{
    Ledger, Note, Output, Place, Published, Spend, SpendingKey, Taken, Transaction, Tree, Word, inner,
    note_commitment, output_rho,
};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim().trim_start_matches("0x");
    if text.len() % 2 != 0 {
        return Err("odd hex".to_string());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "no hex".to_string()))
        .collect()
}

/// A value in wei, from the decimal number the operator's state writes it as: any `uint256`, since a message may
/// bring more than a deposit can (and is paid back).
fn wei(text: &str) -> Result<Word, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{text} is no number"));
    }
    let mut word = [0u8; 32];
    for digit in text.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in word.iter_mut().rev() {
            let at = u32::from(*byte) * 10 + carry;
            *byte = at as u8;
            carry = at >> 8;
        }
        if carry != 0 {
            return Err(format!("{text} is more than 2^256"));
        }
    }
    Ok(word)
}

pub fn word(value: &Value) -> Result<Word, String> {
    let text = value.as_str().ok_or("a word is missing")?;
    unhex(text)?.try_into().map_err(|_| format!("{text} is no word"))
}

pub fn short(w: &Word) -> String {
    format!("{}..", &hex(w)[..12])
}

/// A message's id as operators name it: its commitment, in hex.
pub fn message_id(commitment: &Word) -> String {
    format!("0x{}", hex(commitment))
}

/// The calldata of `MachineVault.post(first, second)` for a 32-byte first or second stream and an empty other.
fn post_calldata(first: Option<&Word>, second: Option<&Word>) -> Vec<u8> {
    let mut calldata = keccak256::hash(b"post(bytes,bytes)")[..4].to_vec();
    let heads: &[u64] = match (first, second) {
        (Some(_), None) => &[64, 128, 32],
        (None, Some(_)) => &[64, 96, 0, 32],
        _ => unreachable!("one stream of 32 bytes"),
    };
    for &n in heads {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&n.to_be_bytes());
        calldata.extend(word);
    }
    match (first, second) {
        (Some(first), None) => {
            calldata.extend(first);
            calldata.extend([0u8; 32]);
        }
        (None, Some(second)) => calldata.extend(second),
        _ => unreachable!(),
    }
    calldata
}

// ---------------------------------------------------------------- the machine

/// A transaction's place in the run, as the wallet rebuilds it.
pub struct Made {
    pub published: Published,
    /// The slot of its first commitment.
    pub slot: u32,
}

/// The machine as the wallet rebuilds it.
pub struct Machine {
    pub index: u64,
    pub domain: Word,
    /// Its place: the chain, the hub, its index. A spend's tags and outputs name it.
    pub place: Place,
    pub ledger: Ledger,
    /// The deposits' notes in the run, two a deposit: each note's commitment, slot, value and `rho`.
    pub deposits: Vec<(Word, u32, u128, Word)>,
    /// The machine as its last settlement left it: a root every operator has.
    pub settled_ledger: Ledger,
    /// The commitment tree at each anchor the history records (genesis, each deposit, each batch end), by its slot:
    /// a spend anchored there opens its notes against the tree as it stood, whatever came after. With it, whether the
    /// hub has recorded the verdict of every batch the root depends on: a spend anchors to a root not yet decided only
    /// if its wallet opts in (decision 17).
    pub snapshots: Vec<(u64, Tree, bool)>,
    pub transactions: Vec<Made>,
    /// The commitments of the messages in the run.
    pub run: Vec<Word>,
    pub settled: usize,
    /// The commitments a reveal in the run claimed the escrow's entry of, and whether a settlement took each in.
    pub revealed: Vec<(Word, bool)>,
}

impl Machine {
    /// The machine `index` (or the hub's first shielded machine) rebuilt from an operator's `state`, and checked against
    /// the configuration the operator says its run reaches.
    pub fn rebuild(state: &Value, index: Option<u64>) -> Result<Machine, String> {
        let hub = &state["hub"];
        let machines = hub["machines"].as_array().cloned().unwrap_or_default();
        let chosen = match index {
            Some(index) => machines.iter().find(|m| m["index"].as_u64() == Some(index)).cloned(),
            None => machines.iter().find(|m| m["kind"] == "shielded").cloned(),
        };
        let Some(machine) = chosen else {
            return Err("the hub has no shielded machine this operator follows".to_string());
        };
        if machine["kind"] != "shielded" {
            return Err(format!("machine {} is no shielded machine", machine["index"]));
        }
        let index = machine["index"].as_u64().ok_or("a machine has no number")?;
        let domain = word(&machine["domain"])?;
        let place = Place {
            chain: hub["chain_id"].as_u64().ok_or("the state names no chain")?,
            hub: unhex(hub["hub"].as_str().unwrap_or_default())?.try_into().map_err(|_| "the state names no hub")?,
            machine: index,
        };
        let mut entries: Vec<&Value> =
            hub["timeline"].as_array().into_iter().flatten().filter(|e| e["machine"].as_u64() == Some(index)).collect();
        entries.sort_by_key(|e| e["index"].as_u64());
        let mut ledger = Ledger::default();
        let (mut transactions, mut run, mut settled, mut deposits) = (Vec::new(), Vec::new(), 0, Vec::new());
        let mut settled_ledger = None;
        // Genesis records the empty tree, decided by nothing.
        let mut snapshots: Vec<(u64, Tree, bool)> = vec![(0, ledger.commitments.clone(), true)];
        // Whether every batch taken so far is decided: a deposit's root depends on them all.
        let mut all_decided = true;
        let mut revealed = Vec::new();
        for entry in &entries {
            let at = &entry["index"];
            // The settled messages come first: the ledger before the first that is not is the settled machine.
            if entry["settled"] != true && settled_ledger.is_none() {
                settled_ledger = Some(ledger.clone());
            }
            let commitment = word(&entry["commitment"])?;
            run.push(commitment);
            let marker = &entry["marker"];
            if !marker.is_null() {
                // A posted batch's marker, then its entries, each applied or refused as the leaf decides.
                let verdict = match marker["verdict"].as_u64() {
                    Some(2) => aseity::posted::Verdict::Rejected,
                    _ => aseity::posted::Verdict::Accepted,
                };
                let decided = marker["decided"] == true;
                all_decided &= decided;
                ledger.take_marker(&word(&marker["batch"])?, &word(&marker["e_m"])?, verdict, &mut aseity::Hints::default());
                for e in marker["entries"].as_array().into_iter().flatten().filter(|_| verdict == aseity::posted::Verdict::Accepted) {
                    let stream = |name: &str| unhex(e[name].as_str().unwrap_or_default());
                    let posted = aseity::posted::Entry {
                        machine: e["machine"].as_u64().ok_or("an entry names no machine")?,
                        kind: e["kind"].as_u64().ok_or("an entry names no kind")?,
                        pid: word(&e["pid"])?,
                        outputs: stream("outputs")?,
                        payload: stream("payload")?,
                    };
                    let slot = ledger.count as u32;
                    if let Some(published) = ledger.take_entry(&posted, &mut aseity::Hints::default()).applied {
                        transactions.push(Made { published, slot });
                        if let Some(reveal) = shielded::Reveal::read(&posted.payload).filter(|_| posted.kind == shielded::REVEAL) {
                            revealed.push((reveal.c, entry["settled"] == true));
                        }
                    }
                    while snapshots.len() < ledger.records.len() {
                        snapshots.push((ledger.count, ledger.commitments.clone(), decided));
                    }
                }
                while snapshots.len() < ledger.records.len() {
                    snapshots.push((ledger.count, ledger.commitments.clone(), decided));
                }
            } else {
                // A message through the vault: its first stream matters only if it is 32 bytes, a deposit's inner
                // commitment, which the state shows whole.
                let origin: [u8; 20] = unhex(entry["origin"].as_str().unwrap_or_default())
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| format!("message {at} has no origin"))?;
                let value = wei(entry["value"].as_str().unwrap_or_default()).map_err(|why| format!("message {at}: {why}"))?;
                let taken = aseity::Entry::Queued { origin: aseity::address(&origin), value };
                let inner: Option<Word> = if entry["first_len"].as_u64() == Some(shielded::DEPOSIT_BYTES as u64) {
                    Some(word(&entry["first"])?)
                } else {
                    None
                };
                let before = ledger.accumulator();
                // A commitment's or a cancel's streams, for the escrow.
                let escrow = &entry["escrow_streams"];
                let escrow = if escrow.is_null() {
                    None
                } else {
                    let second = word(&escrow["second_digest"])?;
                    let stream = match escrow["second"].as_str() {
                        Some(_) => word(&escrow["second"])?.to_vec(),
                        None => Vec::new(),
                    };
                    let first =
                        if entry["first_len"].as_u64() == Some(0) { aseity::flat(b"") } else { aseity::flat(aseity::CANCEL) };
                    Some((first, second, stream))
                };
                let did = ledger.take_known(
                    &domain,
                    taken,
                    &commitment,
                    inner.as_ref(),
                    escrow.as_ref().map(|(f, s, w)| (f, s, w.as_slice())),
                    &mut aseity::Hints::default(),
                );
                if let Taken::Deposited { commitments, slot } = did {
                    // Its two notes, side by side ([`shielded::deposit_values`]).
                    let value = u128::from_be_bytes(value[16..].try_into().unwrap());
                    let (values, rhos) = (shielded::deposit_values(value), shielded::deposit_rhos(&domain, &before));
                    for k in 0..2 {
                        deposits.push((commitments[k], slot + k as u32, values[k], rhos[k]));
                    }
                }
                while snapshots.len() < ledger.records.len() {
                    snapshots.push((ledger.count, ledger.commitments.clone(), all_decided));
                }
            }
            if entry["settled"] == true {
                settled += 1;
            }
        }
        let said = word(&machine["tip"]["configuration"])?;
        if ledger.config() != said {
            return Err(format!(
                "the run the operator sent leads to {}, and it says {}: it is not to be trusted",
                short(&ledger.config()),
                short(&said)
            ));
        }
        let settled_ledger = settled_ledger.unwrap_or_else(|| ledger.clone());
        Ok(Machine { index, domain, place, ledger, deposits, settled_ledger, snapshots, transactions, run, settled, revealed })
    }

    /// Whether the run holds message `id`, settled or not.
    pub fn holds(&self, id: &str) -> bool {
        self.run.iter().any(|c| message_id(c) == id)
    }

    /// The slot of the first note a spend made, by that note's commitment, if the run applied it.
    pub fn made(&self, commitment: &Word) -> Option<u32> {
        self.transactions.iter().find(|m| m.published.commitments[0] == *commitment).map(|m| m.slot)
    }

    /// Whether a settlement took message `id` in: the settled messages come first in the run.
    pub fn settles(&self, id: &str) -> bool {
        self.run[..self.settled.min(self.run.len())].iter().any(|c| message_id(c) == id)
    }

    /// The machine as rebuilt, for a status line.
    pub fn status(&self) -> Value {
        let ledger = &self.ledger;
        json!({
            "machine": self.index, "run": self.run.len(), "settled": self.settled,
            "slots": ledger.count, "spent": ledger.standard.tags.slots() - 1,
            "held": u128::from_be_bytes(ledger.held()[16..].try_into().unwrap()).to_string(),
            "exits": ledger.standard.outbox.exits(), "batch_ends": ledger.records.len(),
            "configuration": format!("0x{}", hex(&ledger.config())), "anchor": format!("0x{}", hex(&ledger.root())),
        })
    }
}

// ---------------------------------------------------------------- wallets

/// A spend this wallet made that no settlement has taken in when it last looked. It is kept, its proof with it, until
/// one has: an operator that loses its pool cannot lose it.
#[derive(Clone)]
pub struct Pending {
    /// Its first note's commitment, in hex: what names it in the run.
    pub id: String,
    pub tags: [Word; 2],
    /// The anchor it names: the record's root and its slot.
    pub anchor: (Word, u32),
    /// What an operator's `/api/entry` takes: `{entry, proof}`.
    pub body: Value,
    pub what: String,
    /// How to make it again, if its anchor leaves the run: `{kind: "send", to, amount}` with the
    /// payee's address, `{kind: "withdraw", to, amount}` with the account paid, or `{kind: "split"}`.
    pub remake: Value,
    /// The wei it gives back to this wallet: its change, or for a split all it spends. Notes it makes are found once
    /// it enters the run; until then a balance counts them as incoming.
    pub incoming: u128,
}

/// The spending key Ark keeps for the machine of domain `domain`, from its first leanSPHINCS secret `seed`: no
/// keystore holds it apart, so a backup restores it and a rotation of the vault's key leaves it as it was.
pub fn ark_key(seed: &Word, domain: &Word) -> SpendingKey {
    let mut preimage = b"ark/shielded/v1".to_vec();
    preimage.extend(seed);
    preimage.extend(domain);
    keccak256::hash(&preimage)
}

/// How many deposit numbers past the last one kept a wallet looks at: a wallet restored from its key alone, or one
/// whose state was kept before a deposit's number was, still finds those deposits.
pub const DEPOSIT_GAP: u64 = 32;

/// The `rcm` of deposit `n` of the wallet under `key`.
pub fn deposit_rcm(key: &SpendingKey, n: u64) -> Word {
    let mut preimage = b"shielded/deposit/v1".to_vec();
    preimage.extend(key);
    preimage.extend(n.to_be_bytes());
    keccak256::hash(&preimage)
}

/// A wallet: its spending key, and its state.
pub struct Wallet {
    pub key: SpendingKey,
    /// How many deposits this wallet made: deposit `n`'s `rcm` is [`deposit_rcm`]`(key, n)`.
    pub deposit_count: u64,
    /// The `rcm` of each deposit made before deposits were numbered, drawn at random.
    pub deposits: Vec<Word>,
    pub pending: Vec<Pending>,
    /// Payments through the vault this wallet made and has not revealed: each `{recipe, blind, c, deposit, what}`, what
    /// makes its transaction again ([`Self::reveal_of`]), the blind of its commitment, the commitment, and the wei it
    /// brings in.
    pub private: Vec<Value>,
    /// Whether a spend or a reveal may anchor to the end of a batch whose verdict the hub has not recorded yet
    /// (decision 17: optimistic anchoring is opt-in). A batch the judge rejects takes its end out of the run, and such
    /// a spend no longer applies; [`Self::remake`] makes it again. Not kept in the state: the caller says it each time.
    pub optimistic: bool,
}

/// A note of this wallet's, found in the run.
#[derive(Clone, Copy)]
pub struct Found {
    pub note: Note,
    pub slot: u32,
}

pub enum Standing {
    Spendable,
    Spent,
    /// A transaction this wallet made spends it, and waits to enter the run.
    Spending,
}

/// What an operator's `/api/entry` takes, and the message's id.
pub struct Handover {
    pub body: Value,
    pub id: String,
    pub what: String,
    /// The proof's bytes, for a report.
    pub proof_bytes: usize,
}

/// A deposit or a private payment through the vault: the calldata of the post, sent with `value` wei.
pub struct Post {
    pub calldata: Vec<u8>,
    pub value: u128,
    /// The inner commitment a deposit names, or the commitment a private payment posts.
    pub names: Word,
}

/// A cancel of an escrowed private payment: from `origin`, call the vault with `calldata`.
pub struct Cancel {
    pub what: String,
    pub index: u64,
    pub origin: [u8; 20],
    pub value: Word,
    pub calldata: Vec<u8>,
}

/// A reveal to hand over, of the private payment under `c`, proven here as an entry with its credential's proof, or
/// why it cannot be revealed yet.
pub enum Reveal {
    Ready { c: Word, what: String, body: Value, proof_bytes: usize },
    Waiting { what: String, why: String },
}

impl Wallet {
    /// A new wallet under `key`.
    pub fn new(key: SpendingKey) -> Self {
        Self { key, deposit_count: 0, deposits: Vec::new(), pending: Vec::new(), private: Vec::new(), optimistic: false }
    }

    /// The wallet under `key` whose state is `state` ([`Self::state`]'s form; `null` for a new one).
    pub fn from_state(key: SpendingKey, state: &Value) -> Result<Self, String> {
        let pending = state["pending"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| {
                Ok(Pending {
                    id: p["id"].as_str().unwrap_or_default().to_string(),
                    tags: [word(&p["tags"][0])?, word(&p["tags"][1])?],
                    anchor: (word(&p["anchor"])?, p["slot"].as_u64().unwrap_or(0) as u32),
                    body: p["body"].clone(),
                    what: p["what"].as_str().unwrap_or_default().to_string(),
                    remake: p["remake"].clone(),
                    incoming: p["incoming"].as_str().and_then(|text| text.parse().ok()).unwrap_or(0),
                })
            })
            .collect::<Result<_, String>>()?;
        let deposits = state["deposits"].as_array().into_iter().flatten().map(word).collect::<Result<_, _>>()?;
        let private = state["private"].as_array().cloned().unwrap_or_default();
        let deposit_count = state["deposit_count"].as_u64().unwrap_or(0);
        Ok(Self { key, deposit_count, deposits, pending, private, optimistic: false })
    }

    /// The wallet's state, without its key.
    pub fn state(&self) -> Value {
        let pending: Vec<Value> = self
            .pending
            .iter()
            .map(|p| {
                json!({
                    "id": p.id, "tags": [hex(&p.tags[0]), hex(&p.tags[1])],
                    "anchor": hex(&p.anchor.0), "slot": p.anchor.1,
                    "body": p.body, "what": p.what, "remake": p.remake, "incoming": p.incoming.to_string(),
                })
            })
            .collect();
        let deposits: Vec<String> = self.deposits.iter().map(|rcm| hex(rcm)).collect();
        json!({ "deposit_count": self.deposit_count, "deposits": deposits, "pending": pending, "private": self.private })
    }

    /// The address to give a payer.
    pub fn address(&self) -> String {
        Recipient::of(&self.key).text()
    }

    /// The notes sealed to this wallet that the run holds.
    pub fn scan(&self, machine: &Machine) -> Vec<Found> {
        let (opener, owner) = (Opener::of(&self.key), shielded::address(&self.key));
        let mut found = Vec::new();
        // A deposit's note is this wallet's if it commits to one of its `rcm`s.
        let rcms: Vec<Word> = (0..self.deposit_count + DEPOSIT_GAP)
            .map(|n| deposit_rcm(&self.key, n))
            .chain(self.deposits.iter().copied())
            .collect();
        for &(commitment, slot, value, rho) in &machine.deposits {
            if let Some(rcm) = rcms.iter().find(|rcm| note_commitment(&inner(&owner, rcm), value, &rho) == commitment) {
                found.push(Found { note: Note { owner, value, rho, rcm: *rcm }, slot });
            }
        }
        for made in &machine.transactions {
            let p = &made.published;
            for k in 0..2 {
                let rho = output_rho(&p.tags, k as u64);
                let opened = if k == 0 { opener.open(&p.sealed.note) } else { opener.open_change(&p.sealed.change, &p.commitments[1]) };
                let Some((value, rcm)) = opened else { continue };
                let note = Note { owner, value, rho, rcm };
                // A ciphertext that opens to a note the run does not hold is a lie of its payer's: ignored.
                if note.commitment() == p.commitments[k] {
                    found.push(Found { note, slot: made.slot + k as u32 });
                }
            }
        }
        found
    }

    pub fn standing(&self, machine: &Machine, note: &Note) -> Standing {
        let tag = note.tag(&self.key, &machine.place);
        if machine.ledger.standard.tags.contains(&tag) {
            Standing::Spent
        } else if self.pending.iter().any(|p| p.tags.contains(&tag) && !stale(machine, p)) {
            // (A transaction whose anchor the run no longer has can never apply: its notes are free, for it made
            // again or for anything else. So is one kept from another run of the machine, a chain started again.)
            Standing::Spending
        } else {
            Standing::Spendable
        }
    }

    /// Settle the account of the transactions made: one a settlement took in is done; one the run holds unsettled is
    /// kept, in case the operator loses its run; one whose nullifier the run holds, and not the transaction, will never
    /// be (another transaction spent its note first). One anchored to a root the run no longer has (a settlement took
    /// in another operator's run) is kept, to be made again by [`Self::remake`]. A private payment whose reveal a
    /// settlement took in is done. Returns what each came to.
    pub fn reckon(&mut self, machine: &Machine) -> Vec<String> {
        let mut said = Vec::new();
        self.private.retain(|item| {
            let done = word(&item["c"]).is_ok_and(|c| machine.revealed.contains(&(c, true)));
            if done {
                said.push(format!("{} is revealed and settled", item["what"].as_str().unwrap_or("a private payment")));
            }
            !done
        });
        self.pending.retain(|p| {
            let made = word(&serde_json::Value::String(p.id.clone())).ok().and_then(|c| machine.made(&c));
            if let Some(slot) = made {
                // In the run: done once a settlement took it in.
                return u64::from(slot) >= machine.settled_ledger.count;
            }
            if p.tags.iter().any(|tag| machine.ledger.standard.tags.contains(tag)) {
                said.push(format!("{} was dropped: another spend spent a note of it first", p.what));
                return false;
            }
            if stale(machine, p) {
                said.push(format!("{} can no longer apply (its anchor left the run): resubmit makes it again", p.what));
            }
            true
        });
        said
    }

    /// The wallet's notes and transactions, reckoned against `machine`: `{notes: [{value, slot, standing, settled}],
    /// pending: [{id, what, in_run, stale}], private: [{what, c, deposit, escrowed}], spendable, said}`.
    pub fn balance(&mut self, machine: &Machine) -> Value {
        let said = self.reckon(machine);
        let mut spendable = 0u128;
        let notes: Vec<Value> = self
            .scan(machine)
            .iter()
            .filter(|f| f.note.value > 0)
            .map(|found| {
                let standing = match self.standing(machine, &found.note) {
                    Standing::Spendable => {
                        spendable += found.note.value;
                        "spendable"
                    }
                    Standing::Spent => "spent",
                    Standing::Spending => "spending",
                };
                json!({
                    "value": found.note.value.to_string(), "slot": found.slot, "standing": standing,
                    "settled": u64::from(found.slot) < machine.settled_ledger.count,
                })
            })
            .collect();
        let pending: Vec<Value> = self
            .pending
            .iter()
            .map(|p| {
                let in_run = word(&serde_json::Value::String(p.id.clone())).ok().and_then(|c| machine.made(&c)).is_some();
                json!({ "id": p.id, "what": p.what, "in_run": in_run, "stale": stale(machine, p) })
            })
            .collect();
        let private: Vec<Value> = self
            .private
            .iter()
            .map(|item| {
                let escrowed = word(&item["c"]).map(|c| machine.ledger.standard.escrow.under(&c).len()).unwrap_or(0);
                let revealed = word(&item["c"]).is_ok_and(|c| machine.revealed.iter().any(|(r, _)| *r == c));
                json!({ "what": item["what"], "c": item["c"], "deposit": item["deposit"], "escrowed": escrowed, "revealed": revealed })
            })
            .collect();
        // What the wallet's own transactions not yet in the run give back to it: their change, or a split's notes.
        let incoming: u128 = self
            .pending
            .iter()
            .filter(|p| word(&serde_json::Value::String(p.id.clone())).ok().and_then(|c| machine.made(&c)).is_none())
            .filter(|p| !stale(machine, p))
            .map(|p| p.incoming)
            .sum();
        // The most one payment moves now: the two largest notes ready.
        let mut ready: Vec<u128> = self.ready(machine).iter().map(|f| f.note.value).collect();
        ready.sort_unstable_by(|a, b| b.cmp(a));
        let most: u128 = ready.iter().take(2).sum();
        json!({
            "address": self.address(), "notes": notes, "pending": pending, "private": private,
            "spendable": spendable.to_string(), "said": said,
            "incoming": incoming.to_string(), "ready": ready.len(), "ready_value": ready.iter().sum::<u128>().to_string(),
            "most": most.to_string(),
        })
    }

    /// A deposit to this wallet: the post to the machine's vault, to be sent with the wei by any L1 account, under the
    /// next deposit number. Its note is found in the run once the message is taken. The caller keeps the wallet's state
    /// before it sends the post; a wallet that loses it still finds the note, within [`DEPOSIT_GAP`] numbers.
    pub fn deposit(&mut self, amount: u128) -> Post {
        let rcm = deposit_rcm(&self.key, self.deposit_count);
        let named = inner(&shielded::address(&self.key), &rcm);
        self.deposit_count += 1;
        Post { calldata: post_calldata(Some(&named), None), value: amount, names: named }
    }

    /// The notes this wallet can spend now: of value, not being spent, and under an anchor it may name (without
    /// optimistic anchoring, only notes a decided anchor holds, [`Self::anchor_at`]).
    pub fn ready(&self, machine: &Machine) -> Vec<Found> {
        let anchorable = machine.snapshots.iter().filter(|s| self.optimistic || s.2).map(|s| s.0).max().unwrap_or(0);
        self.scan(machine)
            .into_iter()
            .filter(|f| f.note.value > 0 && matches!(self.standing(machine, &f.note), Standing::Spendable))
            .filter(|f| u64::from(f.slot) < anchorable)
            .collect()
    }

    /// The notes to spend for `amount`, and what they hold: the smallest one note that covers it, or failing that
    /// the two whose sum covers it least over. So the larger notes stay for larger payments, and a payment ties up
    /// one note where one will do, leaving the others for payments at the same time. Refuses, saying why, if no one
    /// or two notes cover it.
    pub fn gather(&self, machine: &Machine, amount: u128) -> Result<(Vec<Found>, u128), String> {
        let found = self.scan(machine);
        let anchorable = machine.snapshots.iter().filter(|s| self.optimistic || s.2).map(|s| s.0).max().unwrap_or(0);
        // The slots any anchor holds, decided or not.
        let ended = machine.snapshots.iter().map(|s| s.0).max().unwrap_or(0);
        let all: Vec<Found> = found
            .iter()
            .copied()
            .filter(|f| f.note.value > 0 && matches!(self.standing(machine, &f.note), Standing::Spendable))
            .collect();
        let later = all.iter().filter(|f| u64::from(f.slot) >= ended).count();
        let waiting = all.iter().filter(|f| u64::from(f.slot) >= anchorable && u64::from(f.slot) < ended).count();
        let mut ready: Vec<Found> = all.into_iter().filter(|f| u64::from(f.slot) < anchorable).collect();
        ready.sort_by_key(|f| (f.note.value, f.slot));
        if let Some(one) = ready.iter().find(|f| f.note.value >= amount) {
            return Ok((vec![*one], one.note.value));
        }
        let mut best: Option<(u128, usize, usize)> = None;
        for i in 0..ready.len() {
            for j in i + 1..ready.len() {
                let sum = ready[i].note.value.saturating_add(ready[j].note.value);
                if sum >= amount && best.is_none_or(|(b, _, _)| sum < b) {
                    best = Some((sum, i, j));
                }
            }
        }
        if let Some((sum, i, j)) = best {
            return Ok((vec![ready[j], ready[i]], sum));
        }
        let mut largest: Vec<u128> = ready.iter().map(|f| f.note.value).collect();
        largest.sort_unstable_by(|a, b| b.cmp(a));
        let held: u128 = largest.iter().take(2).sum();
        let spending = found.iter().filter(|f| matches!(self.standing(machine, &f.note), Standing::Spending)).count();
        let mut why = format!("the two largest spendable notes hold {held}, short of {amount}");
        if spending > 0 {
            why += &format!("; {spending} notes are being spent by transactions not yet taken in");
        }
        if !self.pending.is_empty() {
            why += "; the notes its transactions make appear once they enter the run";
        }
        if later > 0 {
            why += &format!("; {later} notes are under no anchor yet: the batch that made them has not ended");
        }
        if waiting > 0 {
            why += &format!(
                "; {waiting} notes wait for a landing to decide a batch their anchor depends on (or opt in to optimistic anchoring)"
            );
        }
        Err(why)
    }

    /// Whether a transaction this wallet made waits to enter the run, and may yet bring notes to spend.
    pub fn entering(&self, machine: &Machine) -> bool {
        self.pending.iter().any(|p| {
            let made = word(&serde_json::Value::String(p.id.clone())).ok().and_then(|c| machine.made(&c));
            made.is_none() && !stale(machine, p)
        })
    }

    /// The anchor a spend or a reveal names: the newest whose tree holds the first `needed` slots and whose batches
    /// the hub has decided, or, for a wallet that opts in to optimistic anchoring, the newest at all.
    fn anchor_at(&self, machine: &Machine, needed: u64) -> Result<usize, String> {
        let holds = |k: &usize| machine.snapshots[*k].0 >= needed;
        let mut ends = (0..machine.snapshots.len()).rev().filter(holds);
        if let Some(at) = ends.clone().find(|&k| self.optimistic || machine.snapshots[k].2) {
            return Ok(at);
        }
        Err(if ends.next().is_some() {
            "no anchor that holds these notes is decided yet: wait for a landing to accept its batch, or opt in to \
             optimistic anchoring"
                .to_string()
        } else {
            "no anchor holds these notes yet: the batch that made them has not ended".to_string()
        })
    }

    /// The spends of `spendable`, anchored to a root whose tree holds every note ([`Self::anchor_at`]; a spend opens
    /// its notes against the tree as that root left it): the anchor and the two spends.
    fn spends(
        &self,
        machine: &Machine,
        spendable: &[Found],
        rng: &mut impl CryptoRng,
    ) -> Result<(shielded::Anchor, [Spend; 2]), String> {
        let needed = spendable.iter().map(|f| u64::from(f.slot) + 1).max().unwrap_or(0);
        let at = self.anchor_at(machine, needed)?;
        let tree = &machine.snapshots[at].1;
        let root = machine.ledger.records[at];
        let mut spend = |k: usize| match spendable.get(k) {
            Some(f) => Spend::at(f.note, self.key, f.slot, tree),
            None => Spend::dummy(self.key, rng.random()),
        };
        let spends = [spend(0), spend(1)];
        Ok(((root, at as u32), spends))
    }

    /// Prove `tx` here as a spend's credential and keep it until a settlement takes it in: the entry and its proof,
    /// the body to hand to the operators.
    fn prove(&mut self, tx: &Transaction, what: String, remake: Value, incoming: u128, rng: &mut impl CryptoRng) -> Result<Handover, String> {
        let spend = shieldedapp::prove_spend(tx, rng).map_err(|why| format!("the transaction is not valid: {why:?}"))?;
        let entry = spend.entry();
        let body = json!({
            "entry": {
                "machine": entry.machine, "kind": entry.kind, "pid": format!("0x{}", hex(&entry.pid)),
                "outputs": format!("0x{}", hex(&entry.outputs)), "payload": format!("0x{}", hex(&entry.payload)),
            },
            "proof": format!("0x{}", hex(&spend.proof.proof)),
        });
        let id = message_id(&tx.outputs[0].commitment());
        let proof_bytes = spend.proof.proof.len();
        self.pending.push(Pending {
            id: id.clone(),
            tags: tx.tags(),
            anchor: (tx.anchor, tx.slot),
            body: body.clone(),
            what: what.clone(),
            remake,
            incoming,
        });
        Ok(Handover { body, id, what, proof_bytes })
    }


    /// A payment of `amount` to `payee` (named `named` in what is kept), proven here.
    pub fn send(
        &mut self,
        machine: &Machine,
        payee: &Recipient,
        named: &str,
        amount: u128,
        rng: &mut impl CryptoRng,
    ) -> Result<Handover, String> {
        let (spendable, held) = self.gather(machine, amount)?;
        let (anchor, spends) = self.spends(machine, &spendable, rng)?;
        let me = Recipient::of(&self.key);
        let change = held - amount;
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let mut tx = Transaction::new(
            machine.place,
            anchor,
            spends,
            [Output { owner: payee.owner, value: amount, rcm: rcm[0] }, Output { owner: me.owner, value: change, rcm: rcm[1] }],
            &[0; 20],
            0,
            shielded::Sealed { note: seal_to(payee, amount, &rcm[0], rng), change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        // The change is sealed under its `rho`, which the transaction derives.
        tx.sealed.change = seal_change(&self.key, change, &rcm[1], &tx.outputs[1].commitment());
        let remake = json!({ "kind": "send", "to": payee.text(), "amount": amount.to_string() });
        self.prove(&tx, format!("payment of {amount} to {named}"), remake, change, rng)
    }

    /// A payment of `amount` wei out of the machine to the L1 account `account`, proven here.
    pub fn withdraw(
        &mut self,
        machine: &Machine,
        amount: u128,
        account: &[u8; 20],
        rng: &mut impl CryptoRng,
    ) -> Result<Handover, String> {
        let (spendable, held) = self.gather(machine, amount)?;
        let (anchor, spends) = self.spends(machine, &spendable, rng)?;
        let me = Recipient::of(&self.key);
        let change = held - amount;
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let mut tx = Transaction::new(
            machine.place,
            anchor,
            spends,
            [Output { owner: me.owner, value: change, rcm: rcm[0] }, Output { owner: me.owner, value: 0, rcm: rcm[1] }],
            account,
            amount,
            shielded::Sealed { note: seal_to(&me, change, &rcm[0], rng), change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        tx.sealed.change = seal_change(&self.key, 0, &rcm[1], &tx.outputs[1].commitment());
        let remake = json!({ "kind": "withdraw", "to": hex(account), "amount": amount.to_string() });
        self.prove(&tx, format!("withdrawal of {amount} to 0x{}", hex(account)), remake, change, rng)
    }

    /// A split: the largest spendable note paid to this wallet itself as two, its larger half and its smaller, so
    /// two spends can go at once where one could. `None` if no note is worth splitting: none of two wei or more, or,
    /// unless `alone`, it is the only note ready, which the split would tie up until it enters the run.
    pub fn split(&mut self, machine: &Machine, alone: bool, rng: &mut impl CryptoRng) -> Result<Option<Handover>, String> {
        let ready = self.ready(machine);
        // Splitting the only note ties it up until its batch is in: only when asked to.
        if ready.len() < 2 && !alone {
            return Ok(None);
        }
        let Some(largest) = ready.iter().copied().filter(|f| f.note.value >= 2).max_by_key(|f| f.note.value) else {
            return Ok(None);
        };
        let (anchor, spends) = self.spends(machine, &[largest], rng)?;
        let me = Recipient::of(&self.key);
        let value = largest.note.value;
        let [big, small] = shielded::deposit_values(value);
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let mut tx = Transaction::new(
            machine.place,
            anchor,
            spends,
            [Output { owner: me.owner, value: big, rcm: rcm[0] }, Output { owner: me.owner, value: small, rcm: rcm[1] }],
            &[0; 20],
            0,
            shielded::Sealed { note: seal_to(&me, big, &rcm[0], rng), change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        tx.sealed.change = seal_change(&self.key, small, &rcm[1], &tx.outputs[1].commitment());
        let remake = json!({ "kind": "split" });
        self.prove(&tx, format!("split of {value} into {big} and {small}"), remake, value, rng).map(Some)
    }

    /// A payment of `amount` new wei to `payee` through the machine's vault: a transaction spending nothing, bringing
    /// the wei in and making the payee's note, under a fresh blind. The payment is kept, and the post of its private
    /// commitment returned, to be sent with the wei; the payee and the note stay hidden until [`Self::reveals`], and the
    /// wei is the vault's from the first. The reveal is proven once the commitment lands, for it names the escrow's
    /// entry; it anchors to the newest anchor now, which stays one.
    pub fn private(
        &mut self,
        machine: &Machine,
        payee: &Recipient,
        named: &str,
        amount: u128,
        rng: &mut impl CryptoRng,
    ) -> Result<Post, String> {
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let rho: [Word; 2] = [rng.random(), rng.random()];
        // A reveal names an anchor, as a spend does ([`Self::anchor_at`]).
        let at = self.anchor_at(machine, 0)?;
        let anchor = (machine.ledger.records[at], at as u32);
        let note = seal_to(payee, amount, &rcm[0], rng);
        let recipe = json!({
            "anchor": hex(&anchor.0), "slot": anchor.1, "rho": [hex(&rho[0]), hex(&rho[1])],
            "payee": hex(&payee.owner), "rcm": [hex(&rcm[0]), hex(&rcm[1])], "note": hex(&note), "amount": amount.to_string(),
        });
        let blind: Word = rng.random();
        let tx = self.reveal_of(machine, &recipe)?;
        tx.check_opened().map_err(|why| format!("the transaction is not valid: {why:?}"))?;
        let c = tx.published().private_commitment(&blind);
        self.private.push(json!({
            "recipe": recipe, "blind": hex(&blind), "c": hex(&c), "deposit": amount.to_string(),
            "what": format!("private payment of {amount} to {named}"),
        }));
        Ok(Post { calldata: post_calldata(None, Some(&c)), value: amount, names: c })
    }

    /// The transaction of a private payment, from what [`Self::private`] kept: the same bytes each time, so its
    /// message's digest, and the commitment, are the same.
    fn reveal_of(&self, machine: &Machine, recipe: &Value) -> Result<Transaction, String> {
        let me = Recipient::of(&self.key);
        let amount: u128 = recipe["amount"].as_str().unwrap_or("0").parse().map_err(|_| "an amount is wei")?;
        let anchor = (word(&recipe["anchor"])?, recipe["slot"].as_u64().unwrap_or(0) as u32);
        let rcm = [word(&recipe["rcm"][0])?, word(&recipe["rcm"][1])?];
        let note: shielded::Ciphertext = unhex(recipe["note"].as_str().unwrap_or_default())?
            .try_into()
            .map_err(|_| "a note's ciphertext is of its length")?;
        let mut tx = Transaction::new(
            machine.place,
            anchor,
            [Spend::dummy(self.key, word(&recipe["rho"][0])?), Spend::dummy(self.key, word(&recipe["rho"][1])?)],
            [Output { owner: word(&recipe["payee"])?, value: amount, rcm: rcm[0] }, Output { owner: me.owner, value: 0, rcm: rcm[1] }],
            &[0; 20],
            0,
            shielded::Sealed { note, change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        tx.sealed.change = seal_change(&self.key, 0, &rcm[1], &tx.outputs[1].commitment());
        tx.deposit = amount;
        Ok(tx)
    }

    /// The cancels of each of the wallet's private payments the escrow holds, by its entry's index: posted from the
    /// account that posted the commitment, one pays the wei back to that account. Anyone may post a commitment of a `c`
    /// they saw, so every open entry under the payment's `c` is listed with its account. The wallet keeps the payment
    /// until it is revealed, so a cancel never sent loses nothing.
    pub fn cancels(&self, machine: &Machine) -> Result<Vec<Cancel>, String> {
        let mut out = Vec::new();
        for item in &self.private {
            let c = word(&item["c"])?;
            let what = item["what"].as_str().unwrap_or_default().to_string();
            for (index, origin, value) in machine.ledger.standard.escrow.under(&c) {
                let mut calldata = keccak256::hash(b"cancel(uint256)")[..4].to_vec();
                calldata.extend(aseity::index_word(index));
                let origin: [u8; 20] = origin[12..].try_into().unwrap();
                out.push(Cancel { what: what.clone(), index, origin, value, calldata });
            }
        }
        Ok(out)
    }

    /// The cancels of every entry of the escrow that the L1 account `origin` posted: a wallet restored without its
    /// private payments finds their wei here, posted from its own account, and takes it back.
    pub fn escrowed_from(machine: &Machine, origin: &[u8; 20]) -> Vec<Cancel> {
        let mut out = Vec::new();
        for (index, digest, from, value) in machine.ledger.standard.escrow.open() {
            if from[12..] != origin[..] {
                continue;
            }
            let mut calldata = keccak256::hash(b"cancel(uint256)")[..4].to_vec();
            calldata.extend(aseity::index_word(index));
            out.push(Cancel { what: format!("entry {index} of the escrow, under 0x{}..", &hex(&digest)[..12]), index, origin: *origin, value, calldata });
        }
        out
    }

    /// The reveals of the wallet's private payments whose commitment the escrow holds: for each, proven here, the entry
    /// that reveals the payment and claims the escrow's entry, with its credential's proof, the body an operator's
    /// `/api/entry` takes. A reveal names the first open entry under its commitment that holds the wei the payment
    /// brings in, so another account's commitment of the same `c` with other wei is passed over. The payment stays in
    /// the wallet until a settled batch reveals it ([`Self::reckon`]).
    pub fn reveals(&self, machine: &Machine, rng: &mut impl CryptoRng) -> Result<Vec<Reveal>, String> {
        let mut out = Vec::new();
        for item in &self.private {
            let c = word(&item["c"])?;
            let deposit: u128 = item["deposit"].as_str().unwrap_or("0").parse().map_err(|_| "a deposit is wei")?;
            let what = item["what"].as_str().unwrap_or_default().to_string();
            let under = machine.ledger.standard.escrow.under(&c);
            if machine.revealed.iter().any(|(r, _)| *r == c) {
                out.push(Reveal::Waiting { what, why: "revealed in the run: kept until a settlement takes it in".to_string() });
                continue;
            }
            if under.is_empty() {
                let why = "the escrow holds no entry under its commitment: post it, or reveal once the run takes it";
                out.push(Reveal::Waiting { what, why: why.to_string() });
                continue;
            }
            let Some(&(index, _, _)) = under.iter().find(|(_, _, value)| shielded::note_value(value) == Some(deposit)) else {
                let why = format!("no entry under its commitment holds the {deposit} wei the payment brings in: cancel it");
                out.push(Reveal::Waiting { what, why });
                continue;
            };
            let tx = self.reveal_of(machine, &item["recipe"])?;
            let blind = word(&item["blind"])?;
            let proof = shieldedapp::prove_reveal(&tx, &blind, index, rng).map_err(|why| format!("the reveal is not valid: {why:?}"))?;
            if proof.reveal.c != c {
                return Err(format!("{what}: the transaction made again is not the one committed to"));
            }
            let entry = proof.entry();
            let body = json!({
                "entry": {
                    "machine": entry.machine, "kind": entry.kind, "pid": format!("0x{}", hex(&entry.pid)),
                    "outputs": format!("0x{}", hex(&entry.outputs)), "payload": format!("0x{}", hex(&entry.payload)),
                },
                "proof": format!("0x{}", hex(&proof.proof.proof)),
            });
            out.push(Reveal::Ready { c, what, body, proof_bytes: proof.proof.proof.len() });
        }
        Ok(out)
    }

    /// Forget the private payment under `c`: an operator took its reveal.
    pub fn revealed(&mut self, c: &Word) {
        self.private.retain(|item| word(&item["c"]).ok().as_ref() != Some(c));
    }

    /// Make again each kept transaction anchored to a root the run no longer has, against the run as it stands; return
    /// the bodies to hand over, and what could not be made again. The old ones are forgotten: their notes are spendable
    /// again for the new ones.
    pub fn remake(&mut self, machine: &Machine, rng: &mut impl CryptoRng) -> (Vec<Handover>, Vec<String>) {
        let (stale_ones, waiting): (Vec<Pending>, Vec<Pending>) =
            std::mem::take(&mut self.pending).into_iter().partition(|p| stale(machine, p));
        self.pending = waiting;
        let (mut made, mut failed) = (Vec::new(), Vec::new());
        for pending in stale_ones {
            let amount = pending.remake["amount"].as_str().and_then(|text| text.parse::<u128>().ok());
            let result = match (pending.remake["kind"].as_str(), pending.remake["to"].as_str(), amount) {
                (Some("send"), Some(to), Some(amount)) => Recipient::parse(to)
                    .and_then(|payee| self.send(machine, &payee, &format!("{}..", &to[..16.min(to.len())]), amount, rng)),
                (Some("split"), _, _) => self
                    .split(machine, true, rng)
                    .and_then(|made| made.ok_or_else(|| "no note is worth splitting now".to_string())),
                (Some("withdraw"), Some(to), Some(amount)) => unhex(to)
                    .ok()
                    .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok())
                    .ok_or_else(|| "an L1 account is 20 bytes".to_string())
                    .and_then(|account| self.withdraw(machine, amount, &account, rng)),
                _ => Err("this wallet does not know how to make it again: its notes are spendable again".to_string()),
            };
            match result {
                Ok(handover) => made.push(handover),
                Err(why) => failed.push(format!("{}: {why}", pending.what)),
            }
        }
        (made, failed)
    }

    /// Forget the kept transaction `id` (its first note's commitment, in hex), one that can never apply: its anchor
    /// is not in the run (a run taken again, or a chain started over). What it was. A transaction that may still
    /// apply is not forgotten: its notes would look spendable while it could yet spend them.
    pub fn forget(&mut self, machine: &Machine, id: &str) -> Result<String, String> {
        let at = self.pending.iter().position(|p| p.id == id).ok_or("this wallet keeps no such transaction")?;
        if !stale(machine, &self.pending[at]) {
            return Err("that transaction may still enter the run: only one whose anchor left the run is forgotten".to_string());
        }
        Ok(self.pending.remove(at).what)
    }

    /// The bodies of the kept transactions to hand over again: those not anchored to a root the run lost.
    pub fn resubmissions(&self, machine: &Machine) -> Vec<(String, Value)> {
        self.pending
            .iter()
            .filter(|p| !stale(machine, p))
            .map(|p| (p.what.clone(), p.body.clone()))
            .collect()
    }
}

/// Whether pending spend `p` can no longer apply: the anchor it names is not in the run's history (a run taken
/// again), so every batch to come refuses it.
fn stale(machine: &Machine, p: &Pending) -> bool {
    let (anchor, slot) = p.anchor;
    machine.ledger.records.get(slot as usize) != Some(&anchor)
}

fn seal_to(recipient: &Recipient, value: u128, rcm: &Word, rng: &mut impl CryptoRng) -> shielded::Ciphertext {
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m);
    recipient.seal(value, rcm, m)
}
