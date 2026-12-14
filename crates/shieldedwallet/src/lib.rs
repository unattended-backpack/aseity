//! A wallet for a shielded coins machine of a hub, as a library: what the command-line wallet (`main.rs`) and the
//! client's WebAssembly prover (`crates/prover-wasm`, which Ark runs) both do, and nothing that touches a file or the
//! network. The caller reads an operator's state, keeps the wallet's state, and hands what this makes to operators.
//!
//! [`Machine::rebuild`] rebuilds a machine from an operator's state (`/api/state`): each message of its run, a
//! transaction's published data applied and anything else taken as the machine takes it (a deposit's note made, wei
//! paid back, or nothing but the inbox moved), checked against the configuration the operator says the run reaches.
//! [`Wallet::scan`] finds the wallet's notes in it: every note made travels sealed to its owner with ML-KEM-768
//! ([`seal`]), and a note that opens under the wallet's key, and commits to what the run holds, is the wallet's. A
//! transaction is proven here, in zero knowledge, and comes back as the body an operator's `/api/submit` takes: its
//! published data and note ciphertexts for the chain, its proof for the operators alone.
//!
//! A wallet's state ([`Wallet::state`]) is how many deposits it made (a deposit's note is found by its commitment,
//! which no ciphertext carries, and its `rcm` is derived from the key and the deposit's number), the transactions it
//! made that no settlement has taken in yet, and the private payments it has not revealed. Its spending key is kept
//! apart from it, by the caller. Its notes are not kept: they are found again in the run each time. A wallet restored
//! from its key alone finds every note again, its deposits' included; it loses only its private payments not yet
//! revealed, whose wei [`Wallet::escrowed_from`] still finds for a cancel.

pub mod seal;

use rand::{CryptoRng, Rng};
use seal::{Opener, Recipient, seal_change};
use serde_json::{Value, json};
use shielded::{
    Ledger, Note, Output, Published, Spend, SpendingKey, Taken, Transaction, Word, deposit_rho, inner, note_commitment,
    output_rho,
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
    pub ledger: Ledger,
    /// The deposits in the run: each note's commitment, slot, value and `rho`.
    pub deposits: Vec<(Word, u32, u128, Word)>,
    /// The machine as its last settlement left it: a root every operator has.
    pub settled_ledger: Ledger,
    /// The machine past its settled messages and then every queued message through the last routed fact that has
    /// landed: the hub takes the queue in order and a routed fact before anything batched (`LateFact`, reason 4), so
    /// whatever operator settles next, the roots those messages make are at the same places in the history, and a
    /// payment anchored there names a slot that holds (`docs/contention.md`). A posted message alone forces nothing:
    /// a batched step may go before it for half an hour.
    pub landed_ledger: Ledger,
    pub transactions: Vec<Made>,
    /// The commitments of the messages in the run.
    pub run: Vec<Word>,
    pub settled: usize,
    pub pool: usize,
    /// The commitments revealed in the run, and whether a settlement took each reveal in.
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
        let mut entries: Vec<&Value> =
            hub["timeline"].as_array().into_iter().flatten().filter(|e| e["machine"].as_u64() == Some(index)).collect();
        entries.sort_by_key(|e| e["index"].as_u64());
        let mut ledger = Ledger::default();
        let (mut transactions, mut run, mut settled, mut deposits) = (Vec::new(), Vec::new(), 0, Vec::new());
        let mut settled_ledger = None;
        let mut landed_ledger = Ledger::default();
        let mut forced = true;
        let mut revealed = Vec::new();
        for entry in &entries {
            let at = &entry["index"];
            // The settled messages come first: the ledger before the first that is not is the settled machine.
            if entry["settled"] != true && settled_ledger.is_none() {
                settled_ledger = Some(ledger.clone());
            }
            let queued_landed = !entry["queued"].is_null() && entry["at"]["tx"].as_str().is_some_and(|tx| !tx.is_empty());
            forced &= entry["settled"] == true || queued_landed;
            let fixes = forced && (entry["settled"] == true || entry["fact"] == true);
            let commitment = word(&entry["commitment"])?;
            run.push(commitment);
            let transaction = &entry["transaction"];
            if entry["fact"] == true {
                // A fact entry: the payment it applied, or nothing but the inbox.
                let published = if transaction.is_null() { None } else { Some(published_of(transaction).map_err(|e| format!("message {at}: {e}"))?) };
                let slot = ledger.count as u32;
                ledger.replay_fact(&commitment, published.as_ref());
                if let Some(published) = published {
                    transactions.push(Made { published, slot });
                }
            } else if entry["source"] == "reveal" {
                let c = word(&entry["reveals"]).map_err(|_| format!("message {at} reveals no commitment"))?;
                let claims = entry["claims"].as_u64().ok_or_else(|| format!("message {at} names no entry"))?;
                revealed.push((c, entry["settled"] == true));
                let published = published_of(transaction).map_err(|e| format!("message {at}: {e}"))?;
                let slot = ledger.count as u32;
                ledger
                    .open(&c, claims, &published, &mut aseity::Hints::default())
                    .map_err(|why| format!("message {at} of the run does not apply: {why:?}"))?;
                transactions.push(Made { published, slot });
            } else if transaction.is_null() {
                // A message the machine takes as it does every one not witnessed: its first stream matters only if it
                // is 32 bytes, a deposit's inner commitment, which the state shows whole.
                let taken = match entry["source"].as_str() {
                    Some("queued") => {
                        let origin: [u8; 20] = unhex(entry["origin"].as_str().unwrap_or_default())
                            .ok()
                            .and_then(|bytes| bytes.try_into().ok())
                            .ok_or_else(|| format!("message {at} has no origin"))?;
                        let value = wei(entry["value"].as_str().unwrap_or_default()).map_err(|why| format!("message {at}: {why}"))?;
                        aseity::Entry::Queued { origin: aseity::address(&origin), value }
                    }
                    _ => aseity::Entry::Whole,
                };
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
                if let (Taken::Deposited { commitment, slot }, aseity::Entry::Queued { value, .. }) = (did, taken) {
                    let value = u128::from_be_bytes(value[16..].try_into().unwrap());
                    deposits.push((commitment, slot, value, deposit_rho(&domain, &before)));
                }
            } else {
                let published = published_of(transaction).map_err(|e| format!("message {at}: {e}"))?;
                let slot = ledger.count as u32;
                ledger.apply(&published).map_err(|why| format!("message {at} of the run does not apply: {why:?}"))?;
                transactions.push(Made { published, slot });
            }
            if entry["settled"] == true {
                settled += 1;
            }
            if fixes {
                landed_ledger = ledger.clone();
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
        let pool = hub["pool"].as_array().into_iter().flatten().filter(|p| p["machine"].as_u64() == Some(index)).count();
        let settled_ledger = settled_ledger.unwrap_or_else(|| ledger.clone());
        Ok(Machine { index, domain, ledger, deposits, settled_ledger, landed_ledger, transactions, run, settled, pool, revealed })
    }

    /// Whether the run holds message `id`, settled or not.
    pub fn holds(&self, id: &str) -> bool {
        self.run.iter().any(|c| message_id(c) == id)
    }

    /// Whether a settlement took message `id` in: the settled messages come first in the run.
    pub fn settles(&self, id: &str) -> bool {
        self.run[..self.settled.min(self.run.len())].iter().any(|c| message_id(c) == id)
    }

    /// The machine as rebuilt, for a status line.
    pub fn status(&self) -> Value {
        let ledger = &self.ledger;
        json!({
            "machine": self.index, "run": self.run.len(), "settled": self.settled, "pool": self.pool,
            "slots": ledger.count, "spent": ledger.nullifiers.spent(),
            "held": u128::from_be_bytes(ledger.held()[16..].try_into().unwrap()).to_string(),
            "exits": ledger.standard.outbox.exits(), "roots": ledger.anchors.len(),
            "configuration": format!("0x{}", hex(&ledger.config())), "anchor": format!("0x{}", hex(&ledger.root())),
        })
    }
}

fn published_of(transaction: &Value) -> Result<Published, String> {
    let pair =
        |name: &str| -> Result<[Word; 2], String> { Ok([word(&transaction[name][0])?, word(&transaction[name][1])?]) };
    let bytes = |k: usize| -> Result<Vec<u8>, String> {
        let text = transaction["ciphertexts"][k].as_str().ok_or("no ciphertexts: the operator is older than this wallet")?;
        unhex(text)
    };
    let length = |_| "a ciphertext of another length: the operator is of another version than this wallet".to_string();
    Ok(Published {
        anchor: word(&transaction["anchor"])?,
        nullifiers: pair("nullifiers")?,
        commitments: pair("commitments")?,
        // The whole word the transaction published, whatever it pays: its commitment covers every byte.
        to: word(&transaction["to"])?,
        value: transaction["paid"].as_str().unwrap_or("0").parse().map_err(|_| "a payout is a number below 2^128")?,
        sealed: shielded::Sealed {
            note: bytes(0)?.try_into().map_err(length)?,
            change: bytes(1)?.try_into().map_err(length)?,
        },
    })
}

// ---------------------------------------------------------------- wallets

/// A transaction this wallet made that no settlement has taken in when it last looked. It is kept, its proof with
/// it, until one has: an operator that loses its unsettled run cannot lose it.
#[derive(Clone)]
pub struct Pending {
    pub id: String,
    pub nullifiers: [Word; 2],
    pub first: String,
    pub second: String,
    pub what: String,
    /// How to make it again, if the root it is anchored to leaves the run: `{kind: "send", to, amount}` with the
    /// payee's address, or `{kind: "withdraw", to, amount}` with the account paid.
    pub remake: Value,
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
    /// Payments through the vault this wallet proved and has not revealed: each `{first, proof, c, deposit, what}`,
    /// the transaction's message, its opened proof, its commitment and the wei it brings in.
    pub private: Vec<Value>,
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

/// What an operator's `/api/submit` takes, and the message's id.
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

/// A reveal to hand over, of the private payment under `c` (the operator proves it), or why it cannot be revealed yet.
pub enum Reveal {
    Ready { c: Word, what: String, body: Value, proof_bytes: usize },
    Waiting { what: String, why: String },
}

impl Wallet {
    /// A new wallet under `key`.
    pub fn new(key: SpendingKey) -> Self {
        Self { key, deposit_count: 0, deposits: Vec::new(), pending: Vec::new(), private: Vec::new() }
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
                    nullifiers: [word(&p["nullifiers"][0])?, word(&p["nullifiers"][1])?],
                    first: p["first"].as_str().unwrap_or_default().to_string(),
                    second: p["second"].as_str().unwrap_or_default().to_string(),
                    what: p["what"].as_str().unwrap_or_default().to_string(),
                    remake: p["remake"].clone(),
                })
            })
            .collect::<Result<_, String>>()?;
        let deposits = state["deposits"].as_array().into_iter().flatten().map(word).collect::<Result<_, _>>()?;
        let private = state["private"].as_array().cloned().unwrap_or_default();
        let deposit_count = state["deposit_count"].as_u64().unwrap_or(0);
        Ok(Self { key, deposit_count, deposits, pending, private })
    }

    /// The wallet's state, without its key.
    pub fn state(&self) -> Value {
        let pending: Vec<Value> = self
            .pending
            .iter()
            .map(|p| {
                json!({
                    "id": p.id, "nullifiers": [hex(&p.nullifiers[0]), hex(&p.nullifiers[1])],
                    "first": p.first, "second": p.second, "what": p.what, "remake": p.remake,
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
                let rho = output_rho(&p.nullifiers, k as u64);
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
        let nullifier = note.nullifier(&self.key);
        if machine.ledger.nullifiers.contains(&nullifier) {
            Standing::Spent
        } else if self.pending.iter().any(|p| p.nullifiers.contains(&nullifier)) {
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
            if machine.settles(&p.id) {
                return false;
            }
            if machine.holds(&p.id) {
                return true;
            }
            if p.nullifiers.iter().any(|nf| machine.ledger.nullifiers.contains(nf)) {
                said.push(format!("{} was dropped: another transaction spent a note of it first", p.what));
                return false;
            }
            if stale(machine, p) {
                said.push(format!("{} is anchored to a root the run no longer has: resubmit makes it again", p.what));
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
            .map(|p| json!({ "id": p.id, "what": p.what, "in_run": machine.holds(&p.id), "stale": stale(machine, p) }))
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
        json!({
            "address": self.address(), "notes": notes, "pending": pending, "private": private,
            "spendable": spendable.to_string(), "said": said,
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

    /// The notes to spend for `amount`: up to two, the largest first, and what they hold. Refuses, saying why, if they
    /// fall short.
    pub fn gather(&self, machine: &Machine, amount: u128) -> Result<(Vec<Found>, u128), String> {
        let found = self.scan(machine);
        let mut spendable: Vec<Found> = found
            .iter()
            .copied()
            .filter(|f| f.note.value > 0 && matches!(self.standing(machine, &f.note), Standing::Spendable))
            .collect();
        spendable.sort_by_key(|f| std::cmp::Reverse(f.note.value));
        spendable.truncate(2);
        let held: u128 = spendable.iter().map(|f| f.note.value).sum();
        if held < amount {
            let spending = found.iter().filter(|f| matches!(self.standing(machine, &f.note), Standing::Spending)).count();
            let mut why = format!("the two largest spendable notes hold {held}, short of {amount}");
            if spending > 0 {
                why += &format!("; {spending} notes are being spent by transactions not yet taken in");
            }
            if !self.pending.is_empty() {
                why += "; the notes its transactions make appear once they enter the run";
            }
            return Err(why);
        }
        Ok((spendable, held))
    }

    /// Whether a transaction this wallet made waits to enter the run, and may yet bring notes to spend.
    pub fn entering(&self, machine: &Machine) -> bool {
        self.pending.iter().any(|p| !machine.holds(&p.id) && !stale(machine, p))
    }

    /// The spends of `spendable`, anchored to the settled root if the notes are under it (every operator has that
    /// root, whatever order its run took since), otherwise to the run's tip: the anchor and the two spends.
    fn spends(&self, machine: &Machine, spendable: &[Found], rng: &mut impl CryptoRng) -> (Word, [Spend; 2]) {
        let settled = &machine.settled_ledger;
        let base = if spendable.iter().all(|f| u64::from(f.slot) < settled.count) { settled } else { &machine.ledger };
        let mut spend = |k: usize| match spendable.get(k) {
            Some(f) => Spend::at(f.note, self.key, f.slot, &base.commitments),
            None => Spend::dummy(self.key, rng.random()),
        };
        let spends = [spend(0), spend(1)];
        (base.root(), spends)
    }

    /// Prove `tx` here and keep it until a run holds it: the body to hand to the operators.
    fn prove(
        &mut self,
        machine: &Machine,
        tx: &Transaction,
        what: String,
        remake: Value,
        rng: &mut impl CryptoRng,
    ) -> Result<Handover, String> {
        let proof = shieldedapp::prove_transaction(tx, &machine.domain, rng)
            .map_err(|why| format!("the transaction is not valid: {why:?}"))?;
        let (first, second) = (hex(&proof.message()), hex(&proof.proof.proof));
        let id = message_id(&proof.published.commitment());
        let body = json!({ "machine": machine.index, "first": first, "second": second, "witnessed": true });
        let proof_bytes = proof.proof.proof.len();
        self.pending.push(Pending { id: id.clone(), nullifiers: proof.published.nullifiers, first, second, what: what.clone(), remake });
        Ok(Handover { body, id, what, proof_bytes })
    }

    /// A payment of `amount` to `payee` as a fact (`docs/contention.md`): anchored to the root past every landed
    /// message, at the history slot that root is sure to have, proven here once in zero knowledge, and handed over as
    /// a `payment` frame. An operator proves its fact node once; any history it lands in proves only its leaf. Every
    /// note it spends must be under that root.
    pub fn send_fact(
        &mut self,
        machine: &Machine,
        payee: &Recipient,
        named: &str,
        amount: u128,
        rng: &mut impl CryptoRng,
    ) -> Result<Handover, String> {
        let base = &machine.landed_ledger;
        let (spendable, held) = self.gather(machine, amount)?;
        if spendable.iter().any(|f| u64::from(f.slot) >= base.count) {
            return Err("a note this payment spends has not landed yet: wait for it, or pay as a transaction".to_string());
        }
        let mut spend = |k: usize| match spendable.get(k) {
            Some(f) => Spend::at(f.note, self.key, f.slot, &base.commitments),
            None => Spend::dummy(self.key, rng.random()),
        };
        let spends = [spend(0), spend(1)];
        let anchor = base.root();
        let slot = *base.anchors.get(&anchor).ok_or("the landed root is in no history")?;
        let me = Recipient::of(&self.key);
        let change = held - amount;
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let mut tx = Transaction::new(
            anchor,
            spends,
            [Output { owner: payee.owner, value: amount, rcm: rcm[0] }, Output { owner: me.owner, value: change, rcm: rcm[1] }],
            shielded::Sealed { note: seal_to(payee, amount, &rcm[0], rng), change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        tx.sealed.change = seal_change(&self.key, change, &rcm[1], &tx.outputs[1].commitment());
        let payment = shieldedapp::prove_payment(&tx, &machine.domain, slot, rng)
            .map_err(|why| format!("the transaction is not valid: {why:?}"))?;
        let first = hex(&payment.entry());
        let id = message_id(&aseity::fact_commitment(&aseity::flat(&payment.entry()), &payment.word()));
        let body = json!({ "type": "payment", "machine": machine.index, "first": first, "proof": hex(&payment.proof.proof) });
        let what = format!("payment of {amount} to {named}, as a fact");
        let remake = json!({ "kind": "send", "to": payee.text(), "amount": amount.to_string() });
        let proof_bytes = payment.proof.proof.len();
        // Kept as a transaction is: the entry's first stream, and the proof where a transaction's second stream goes.
        let second = hex(&payment.proof.proof);
        self.pending.push(Pending { id: id.clone(), nullifiers: payment.published.nullifiers, first, second, what: what.clone(), remake });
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
        let (anchor, spends) = self.spends(machine, &spendable, rng);
        let me = Recipient::of(&self.key);
        let change = held - amount;
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let mut tx = Transaction::new(
            anchor,
            spends,
            [Output { owner: payee.owner, value: amount, rcm: rcm[0] }, Output { owner: me.owner, value: change, rcm: rcm[1] }],
            shielded::Sealed { note: seal_to(payee, amount, &rcm[0], rng), change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        // The change is sealed under its `rho`, which the transaction derives.
        tx.sealed.change = seal_change(&self.key, change, &rcm[1], &tx.outputs[1].commitment());
        let remake = json!({ "kind": "send", "to": payee.text(), "amount": amount.to_string() });
        self.prove(machine, &tx, format!("payment of {amount} to {named}"), remake, rng)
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
        let (anchor, spends) = self.spends(machine, &spendable, rng);
        let me = Recipient::of(&self.key);
        let change = held - amount;
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let mut tx = Transaction::paying(
            anchor,
            spends,
            [Output { owner: me.owner, value: change, rcm: rcm[0] }, Output { owner: me.owner, value: 0, rcm: rcm[1] }],
            account,
            amount,
            shielded::Sealed { note: seal_to(&me, change, &rcm[0], rng), change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        tx.sealed.change = seal_change(&self.key, 0, &rcm[1], &tx.outputs[1].commitment());
        let remake = json!({ "kind": "withdraw", "to": hex(account), "amount": amount.to_string() });
        self.prove(machine, &tx, format!("withdrawal of {amount} to 0x{}", hex(account)), remake, rng)
    }

    /// A payment of `amount` new wei to `payee` through the machine's vault: a transaction spending nothing, bringing
    /// the wei in and making the payee's note, proven here under a fresh blind. The payment is kept, and the post of its
    /// private commitment returned, to be sent with the wei; the payee and the note stay hidden until
    /// [`Self::reveals`], and the wei is the vault's from the first.
    pub fn private(
        &mut self,
        machine: &Machine,
        payee: &Recipient,
        named: &str,
        amount: u128,
        rng: &mut impl CryptoRng,
    ) -> Result<Post, String> {
        let me = Recipient::of(&self.key);
        let rcm: [Word; 2] = [rng.random(), rng.random()];
        let mut tx = Transaction::new(
            machine.ledger.root(),
            [Spend::dummy(self.key, rng.random()), Spend::dummy(self.key, rng.random())],
            [Output { owner: payee.owner, value: amount, rcm: rcm[0] }, Output { owner: me.owner, value: 0, rcm: rcm[1] }],
            shielded::Sealed { note: seal_to(payee, amount, &rcm[0], rng), change: [0; shielded::CHANGE_CIPHERTEXT] },
        );
        tx.sealed.change = seal_change(&self.key, 0, &rcm[1], &tx.outputs[1].commitment());
        tx.deposit = amount;
        let blind: Word = rng.random();
        let proof = shieldedapp::prove_opened(&tx, &machine.domain, &blind, rng)
            .map_err(|why| format!("the transaction is not valid: {why:?}"))?;
        let (c, _) = proof.opens.ok_or("an opened proof opens nothing")?;
        self.private.push(json!({
            "first": hex(&proof.message()), "proof": hex(&proof.proof.proof), "c": hex(&c), "deposit": amount.to_string(),
            "what": format!("private payment of {amount} to {named}"),
        }));
        Ok(Post { calldata: post_calldata(None, Some(&c)), value: amount, names: c })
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

    /// The reveals of the wallet's private payments whose commitment the escrow holds: for each, the body that hands
    /// the operators the transaction, its opened proof and the escrow's entry it claims. The operator proves the leaf
    /// at the run's tip and lifts it beside the proof (a browser cannot: the two peak near 6 GB, past WebAssembly's
    /// 4); it learns nothing a payment's proof does not tell it. A reveal names the first open entry under its
    /// commitment that holds the wei the payment brings in, so another account's commitment of the same `c` with other
    /// wei is passed over. The payment stays in the wallet until a settled message reveals it ([`Self::reckon`]).
    pub fn reveals(&self, machine: &Machine) -> Result<Vec<Reveal>, String> {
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
            let (first, proof) = (item["first"].as_str().unwrap_or_default(), item["proof"].as_str().unwrap_or_default());
            let proof_bytes = proof.len() / 2;
            let body = json!({
                "machine": machine.index, "first": first, "second": proof, "witnessed": false,
                "reveal": hex(&c), "entry": index,
            });
            out.push(Reveal::Ready { c, what, body, proof_bytes });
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

    /// The bodies of the kept transactions to hand over again: those not anchored to a root the run lost.
    pub fn resubmissions(&self, machine: &Machine) -> Vec<(String, Value)> {
        self.pending
            .iter()
            .filter(|p| !stale(machine, p))
            .map(|p| {
                let body = if fact_entry(p).is_some() {
                    json!({ "type": "payment", "machine": machine.index, "first": p.first, "proof": p.second })
                } else {
                    json!({ "machine": machine.index, "first": p.first, "second": p.second, "witnessed": true })
                };
                (p.what.clone(), body)
            })
            .collect()
    }
}

/// Whether pending transaction `p` is anchored to a root the machine never had: it can never land.
fn stale(machine: &Machine, p: &Pending) -> bool {
    // A payment as a fact names the slot its anchor stands at: stale once the history holds another root there.
    if let Some((published, slot)) = fact_entry(p) {
        let slot = u32::from_le_bytes(slot[..4].try_into().unwrap());
        return u64::from(slot) <= machine.ledger.count / 2 && machine.ledger.history.leaf(slot) != published.anchor;
    }
    let anchor = unhex(&p.first).ok().and_then(|bytes| Published::from_message(&bytes)).map(|published| published.anchor);
    anchor.is_some_and(|anchor| !machine.ledger.anchors.contains_key(&anchor))
}

/// The payment and slot of a pending payment handed over as a fact, or `None` for a transaction.
fn fact_entry(p: &Pending) -> Option<(Published, Word)> {
    unhex(&p.first).ok().and_then(|bytes| shielded::read_fact_entry(&bytes))
}

fn seal_to(recipient: &Recipient, value: u128, rcm: &Word, rng: &mut impl CryptoRng) -> shielded::Ciphertext {
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m);
    recipient.seal(value, rcm, m)
}
