//! A wallet for a shielded coins machine of a hub.
//!
//! Every command first rebuilds the machine from an operator's state (`/api/state`): each message of its run, a
//! transaction's published data applied and anything else taken as the machine takes it (a deposit's note made, wei
//! paid back, or nothing but the inbox moved), checked against the configuration the operator says the run reaches. The wallet then scans the run for its notes: every note made travels sealed to its owner
//! with ML-KEM-768 (`seal.rs`), and a note that opens under this wallet's key, and commits to what the run holds, is
//! this wallet's. A transaction is proven on this computer, in zero knowledge, and handed to every operator named
//! (`/api/submit`) as a witnessed message: its published data and note ciphertexts for the chain, its proof for the
//! operators alone. Nothing secret leaves the computer, and no operator learns which note is spent.
//!
//! A wallet is a file in `SHIELDED_WALLETS` (default `artifacts/shielded-wallets`): its spending key, from which
//! its address and its encryption keys follow, the `rcm` of each deposit it made (a deposit's note is found by its
//! commitment, which no ciphertext carries), and the transactions it handed over that no settlement has taken in
//! yet. Its notes are not kept: they are found again in the run on every command. Beside it, `<name>.address`
//! holds its address, to give to whoever pays it.
//!
//!     shieldedwallet key <name>                  make a wallet, and write its address
//!     shieldedwallet address <name>              print the wallet's address
//!     shieldedwallet deposit <name> <wei>        the calldata of a deposit to the wallet, for the machine's vault
//!     shieldedwallet send <from> <to> <wei>      pay `to` (a wallet here, an address, or an address file)
//!     shieldedwallet withdraw <name> <wei> <to>  pay wei out to the L1 account `to` (20 bytes, hex)
//!     shieldedwallet balance <name>              the wallet's notes, and its transactions not yet taken in
//!     shieldedwallet resubmit <name>             hand the transactions not yet taken in to the operators again
//!     shieldedwallet status                      the machine as rebuilt, against the operator's word
//!     shieldedwallet private <name> <to> <wei>   a payment of new wei through the vault, its payee hidden: proves
//!                                                the transaction, and prints the calldata of its commitment
//!     shieldedwallet reveal <name>               once the commitment is in the escrow, prove the leaf that
//!                                                claims it at the run's tip and bring the reveal with that node
//!     shieldedwallet cancel <name>               the calldata that cancels the wallet's escrowed payments and
//!                                                pays their wei back
//!
//! `SHIELDED_OPERATOR` names the operators, comma-separated (default `http://127.0.0.1:18550`): the machine is read
//! from the first that answers, and a transaction is handed to all of them, so no one operator can sit on it.
//! `SHIELDED_MACHINE` picks the machine (default: the hub's first shielded machine).

mod seal;

use rand::{Rng, RngCore};
use seal::{Opener, Recipient, seal_change};
use serde_json::{Value, json};
use shielded::{
    Ledger, Note, Output, Published, Spend, SpendingKey, Taken, Transaction, Word, deposit_rho, inner, note_commitment,
    output_rho,
};
use std::path::PathBuf;
use std::time::Instant;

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

fn word(value: &Value) -> Result<Word, String> {
    let text = value.as_str().ok_or("a word is missing")?;
    unhex(text)?.try_into().map_err(|_| format!("{text} is no word"))
}

fn short(w: &Word) -> String {
    format!("{}..", &hex(w)[..12])
}

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("shieldedwallet: {message}");
    std::process::exit(1)
}

fn operators() -> Vec<String> {
    let list = std::env::var("SHIELDED_OPERATOR").unwrap_or_else(|_| "http://127.0.0.1:18550".into());
    let list: Vec<String> =
        list.split(',').map(|url| url.trim().trim_end_matches('/').to_string()).filter(|url| !url.is_empty()).collect();
    if list.is_empty() {
        fail("SHIELDED_OPERATOR names no operator");
    }
    list
}

fn wallets() -> PathBuf {
    PathBuf::from(std::env::var("SHIELDED_WALLETS").unwrap_or_else(|_| "artifacts/shielded-wallets".into()))
}

/// A message's id as operators name it: its commitment, in hex.
fn message_id(commitment: &Word) -> String {
    format!("0x{}", hex(commitment))
}

// ---------------------------------------------------------------- the machine

/// A transaction's place in the run, as the wallet rebuilds it.
struct Made {
    published: Published,
    /// The slot of its first commitment.
    slot: u32,
}

/// The machine as the wallet rebuilds it.
struct Machine {
    operator: String,
    index: u64,
    domain: Word,
    ledger: Ledger,
    /// The deposits in the run: each note's commitment, slot, value and `rho`.
    deposits: Vec<(Word, u32, u128, Word)>,
    /// The machine as its last settlement left it: a root every operator has.
    settled_ledger: Ledger,
    transactions: Vec<Made>,
    /// The commitments of the messages in the run.
    run: Vec<Word>,
    settled: usize,
    pool: usize,
}

fn state_of(operator: &str) -> Result<Value, String> {
    ureq::get(&format!("{operator}/api/state"))
        .timeout(std::time::Duration::from_secs(30))
        .call()
        .map_err(|e| e.to_string())?
        .into_json()
        .map_err(|e| format!("its state is no JSON: {e}"))
}

fn rebuild() -> Machine {
    let mut tried = Vec::new();
    let (operator, state) = operators()
        .into_iter()
        .find_map(|operator| match state_of(&operator) {
            Ok(state) => Some((operator, state)),
            Err(why) => {
                tried.push(format!("{operator} ({why})"));
                None
            }
        })
        .unwrap_or_else(|| fail(format!("no operator answers: {}", tried.join(", "))));
    let hub = &state["hub"];
    let machines = hub["machines"].as_array().cloned().unwrap_or_default();
    let chosen = match std::env::var("SHIELDED_MACHINE") {
        Ok(text) => {
            let index: u64 = text.parse().unwrap_or_else(|_| fail("SHIELDED_MACHINE is a machine's number"));
            machines.iter().find(|m| m["index"].as_u64() == Some(index)).cloned()
        }
        Err(_) => machines.iter().find(|m| m["kind"] == "shielded").cloned(),
    };
    let Some(machine) = chosen else {
        fail(
            "the hub has no shielded machine this operator follows: make one with `make machine KIND=shielded NAME=...`",
        )
    };
    if machine["kind"] != "shielded" {
        fail(format!("machine {} is no shielded machine", machine["index"]));
    }
    let index = machine["index"].as_u64().unwrap();
    let domain = word(&machine["domain"]).unwrap_or_else(|e| fail(e));
    let mut entries: Vec<&Value> =
        hub["timeline"].as_array().into_iter().flatten().filter(|e| e["machine"].as_u64() == Some(index)).collect();
    entries.sort_by_key(|e| e["index"].as_u64());
    let mut ledger = Ledger::default();
    let (mut transactions, mut run, mut settled, mut deposits) = (Vec::new(), Vec::new(), 0, Vec::new());
    let mut settled_ledger = None;
    for entry in &entries {
        // The settled messages come first: the ledger before the first that is not is the settled machine.
        if entry["settled"] != true && settled_ledger.is_none() {
            settled_ledger = Some(ledger.clone());
        }
        let commitment = word(&entry["commitment"]).unwrap_or_else(|e| fail(e));
        run.push(commitment);
        let transaction = &entry["transaction"];
        if entry["source"] == "reveal" {
            let Ok(c) = word(&entry["reveals"]) else { fail(format!("message {} reveals no commitment", entry["index"])) };
            let Some(index) = entry["claims"].as_u64() else { fail(format!("message {} names no entry", entry["index"])) };
            let published =
                published_of(transaction).unwrap_or_else(|e| fail(format!("message {}: {e}", entry["index"])));
            let slot = ledger.count as u32;
            ledger
                .open(&c, index, &published, &mut aseity::Hints::default())
                .unwrap_or_else(|why| fail(format!("message {} of the run does not apply: {why:?}", entry["index"])));
            transactions.push(Made { published, slot });
        } else if transaction.is_null() {
            // A message the machine takes as it does every one not witnessed: its first stream matters only if it is
            // 32 bytes, a deposit's inner commitment, which the state shows whole.
            let taken = match entry["source"].as_str() {
                Some("queued") => {
                    let origin: [u8; 20] = unhex(entry["origin"].as_str().unwrap_or_default())
                        .ok()
                        .and_then(|bytes| bytes.try_into().ok())
                        .unwrap_or_else(|| fail(format!("message {} has no origin", entry["index"])));
                    let value = wei(entry["value"].as_str().unwrap_or_default())
                        .unwrap_or_else(|why| fail(format!("message {}: {why}", entry["index"])));
                    aseity::Entry::Queued { origin: aseity::address(&origin), value }
                }
                _ => aseity::Entry::Whole,
            };
            let inner: Option<Word> = (entry["first_len"].as_u64() == Some(shielded::DEPOSIT_BYTES as u64))
                .then(|| word(&entry["first"]).unwrap_or_else(|e| fail(e)));
            let before = ledger.inbox();
            // A commitment's or a cancel's streams, for the escrow.
            let escrow = &entry["escrow_streams"];
            let escrow = (!escrow.is_null()).then(|| {
                let second = word(&escrow["second_digest"]).unwrap_or_else(|e| fail(e));
                let stream = escrow["second"].as_str().map(|_| word(&escrow["second"]).unwrap_or_else(|e| fail(e)).to_vec());
                let first = if entry["first_len"].as_u64() == Some(0) { aseity::flat(b"") } else { aseity::flat(aseity::CANCEL) };
                (first, second, stream.unwrap_or_default())
            });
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
            let published =
                published_of(transaction).unwrap_or_else(|e| fail(format!("message {}: {e}", entry["index"])));
            let slot = ledger.count as u32;
            ledger
                .apply(&published)
                .unwrap_or_else(|why| fail(format!("message {} of the run does not apply: {why:?}", entry["index"])));
            transactions.push(Made { published, slot });
        }
        if entry["settled"] == true {
            settled += 1;
        }
    }
    let said = word(&machine["tip"]["configuration"]).unwrap_or_else(|e| fail(e));
    if ledger.config() != said {
        fail(format!(
            "the run {operator} sent leads to {}, and it says {}: it is not to be trusted",
            short(&ledger.config()),
            short(&said)
        ));
    }
    let pool = hub["pool"].as_array().into_iter().flatten().filter(|p| p["machine"].as_u64() == Some(index)).count();
    let settled_ledger = settled_ledger.unwrap_or_else(|| ledger.clone());
    Machine { operator, index, domain, ledger, deposits, settled_ledger, transactions, run, settled, pool }
}

fn published_of(transaction: &Value) -> Result<Published, String> {
    let pair =
        |name: &str| -> Result<[Word; 2], String> { Ok([word(&transaction[name][0])?, word(&transaction[name][1])?]) };
    let bytes = |k: usize| -> Result<Vec<u8>, String> {
        let text =
            transaction["ciphertexts"][k].as_str().ok_or("no ciphertexts: the operator is older than this wallet")?;
        unhex(text)
    };
    let length = |_| "a ciphertext of another length: the operator is of another version than this wallet".to_string();
    let published = Published {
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
    };
    Ok(published)
}

/// Hand a transaction to every operator named. Returns the operators that took it.
fn hand_over(machine: u64, first: &str, second: &str) -> Vec<String> {
    hand_over_body(json!({ "machine": machine, "first": first, "second": second, "witnessed": true }))
}

/// Hand a message to every operator named, as `body` gives it. Returns the operators that took it.
fn hand_over_body(body: Value) -> Vec<String> {
    let mut took = Vec::new();
    for operator in operators() {
        match ureq::post(&format!("{operator}/api/submit"))
            .timeout(std::time::Duration::from_secs(60))
            .send_json(body.clone())
        {
            Ok(_) => took.push(operator),
            Err(ureq::Error::Status(_, response)) => {
                let why: Value = response.into_json().unwrap_or(Value::Null);
                let why = why["error"].as_str().unwrap_or("no reason given").to_string();
                // An operator that holds it already, or has taken it into a run, holds it.
                if why.contains("already") {
                    took.push(operator);
                } else {
                    eprintln!("  {operator} refused it: {why}");
                }
            }
            Err(e) => eprintln!("  {operator} does not answer: {e}"),
        }
    }
    took
}

// ---------------------------------------------------------------- wallets

/// A transaction this wallet handed over that no settlement has taken in when it last looked. It is kept, its
/// proof with it, until one has: an operator that loses its unsettled run cannot lose it.
struct Pending {
    id: String,
    nullifiers: [Word; 2],
    first: String,
    second: String,
    what: String,
    /// How to make it again, if the root it is anchored to leaves the run: `{kind: "send", to, amount}` with the
    /// payee's address, or `{kind: "withdraw", to, amount}` with the account paid.
    remake: Value,
}

struct Wallet {
    name: String,
    key: SpendingKey,
    /// The `rcm` of each deposit this wallet made.
    deposits: Vec<Word>,
    pending: Vec<Pending>,
    /// Payments through the vault this wallet proved and has not revealed: each `{first, proof, c, deposit, what}`,
    /// the transaction's message, its opened proof, its commitment and the wei it brings in.
    private: Vec<Value>,
}

/// A note of this wallet's, found in the run.
#[derive(Clone, Copy)]
struct Found {
    note: Note,
    slot: u32,
}

enum Standing {
    Spendable,
    Spent,
    /// A transaction this wallet handed over spends it, and waits to enter the run.
    Spending,
}

impl Wallet {
    fn path(name: &str) -> PathBuf {
        wallets().join(format!("{name}.json"))
    }

    fn load(name: &str) -> Self {
        let text = std::fs::read_to_string(Self::path(name))
            .unwrap_or_else(|_| fail(format!("there is no wallet {name}: make it with `shieldedwallet key {name}`")));
        let value: Value =
            serde_json::from_str(&text).unwrap_or_else(|e| fail(format!("wallet {name} is no JSON: {e}")));
        let key = word(&value["key"]).unwrap_or_else(|e| fail(e));
        let pending = value["pending"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| Pending {
                id: p["id"].as_str().unwrap_or_default().to_string(),
                nullifiers: [0, 1].map(|k| word(&p["nullifiers"][k]).unwrap_or_else(|e| fail(e))),
                first: p["first"].as_str().unwrap_or_default().to_string(),
                second: p["second"].as_str().unwrap_or_default().to_string(),
                what: p["what"].as_str().unwrap_or_default().to_string(),
                remake: p["remake"].clone(),
            })
            .collect();
        let deposits = value["deposits"].as_array().into_iter().flatten().map(|d| word(d).unwrap_or_else(|e| fail(e))).collect();
        let private = value["private"].as_array().cloned().unwrap_or_default();
        Self { name: name.to_string(), key, deposits, pending, private }
    }

    fn save(&self) {
        std::fs::create_dir_all(wallets()).unwrap_or_else(|e| fail(e));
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
        let value = json!({ "key": hex(&self.key), "deposits": deposits, "pending": pending, "private": self.private });
        std::fs::write(Self::path(&self.name), serde_json::to_string_pretty(&value).unwrap())
            .unwrap_or_else(|e| fail(e));
        let address = wallets().join(format!("{}.address", self.name));
        std::fs::write(address, Recipient::of(&self.key).text() + "\n").unwrap_or_else(|e| fail(e));
    }

    /// The notes sealed to this wallet that the run holds.
    fn scan(&self, machine: &Machine) -> Vec<Found> {
        let (opener, owner) = (Opener::of(&self.key), shielded::address(&self.key));
        let mut found = Vec::new();
        // A deposit's note is this wallet's if it commits to one of its `rcm`s.
        for &(commitment, slot, value, rho) in &machine.deposits {
            for rcm in &self.deposits {
                if note_commitment(&inner(&owner, rcm), value, &rho) == commitment {
                    found.push(Found { note: Note { owner, value, rho, rcm: *rcm }, slot });
                }
            }
        }
        for made in &machine.transactions {
            let p = &made.published;
            for k in 0..2 {
                let rho = output_rho(&p.nullifiers, k as u64);
                let opened =
                    if k == 0 { opener.open(&p.sealed.note) } else { opener.open_change(&p.sealed.change, &rho) };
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

    fn standing(&self, machine: &Machine, note: &Note) -> Standing {
        let nullifier = note.nullifier(&self.key);
        if machine.ledger.nullifiers.contains(&nullifier) {
            Standing::Spent
        } else if self.pending.iter().any(|p| p.nullifiers.contains(&nullifier)) {
            Standing::Spending
        } else {
            Standing::Spendable
        }
    }

    /// Settle the account of the transactions handed over: one a settlement took in is done; one the run holds
    /// unsettled is kept, in case the operator loses its run; one whose nullifier the run holds, and not the
    /// transaction, will never be (another transaction spent its note first). One anchored to a root the run no
    /// longer has (a settlement took in another operator's run) is kept, to be made again by `resubmit`. Returns
    /// what each came to.
    fn reckon(&mut self, machine: &Machine) -> Vec<String> {
        let mut said = Vec::new();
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
                said.push(format!(
                    "{} is anchored to a root the run no longer has: `resubmit {}` makes it again",
                    p.what, self.name
                ));
            }
            true
        });
        said
    }
}

impl Machine {
    /// Whether the run holds message `id`, settled or not.
    fn holds(&self, id: &str) -> bool {
        self.run.iter().any(|c| message_id(c) == id)
    }

    /// Whether a settlement took message `id` in: the settled messages come first in the run.
    fn settles(&self, id: &str) -> bool {
        self.run[..self.settled.min(self.run.len())].iter().any(|c| message_id(c) == id)
    }
}

/// Whether pending transaction `p` is anchored to a root the machine never had: it can never land.
fn stale(machine: &Machine, p: &Pending) -> bool {
    let anchor =
        unhex(&p.first).ok().and_then(|bytes| Published::from_message(&bytes)).map(|published| published.anchor);
    anchor.is_some_and(|anchor| !machine.ledger.anchors.contains_key(&anchor))
}

fn random_word() -> Word {
    rand::rng().random()
}

fn seal_to(recipient: &Recipient, value: u128, rcm: &Word) -> shielded::Ciphertext {
    let mut m = [0u8; 32];
    rand::rng().fill_bytes(&mut m);
    recipient.seal(value, rcm, m)
}

/// Prove `tx` here, hand it to the operators, and keep it until a run holds it.
fn prove_and_hand_over(machine: &Machine, wallet: &mut Wallet, tx: &Transaction, what: String, remake: Value) {
    let at = Instant::now();
    let proof = shieldedapp::prove_transaction(tx, &machine.domain, &mut rand::rng())
        .unwrap_or_else(|why| fail(format!("the transaction is not valid: {why:?}")));
    println!(
        "proven in zero knowledge on this computer: {} KB in {:.2} s",
        proof.proof.proof.len() / 1000,
        at.elapsed().as_secs_f64()
    );
    let p = &proof.published;
    println!(
        "it publishes: anchor {}, nullifiers {} {}, commitments {} {}, {} wei paid out, and two notes sealed to their owners",
        short(&p.anchor),
        short(&p.nullifiers[0]),
        short(&p.nullifiers[1]),
        short(&p.commitments[0]),
        short(&p.commitments[1]),
        p.value
    );
    let (first, second) = (hex(&proof.message()), hex(&proof.proof.proof));
    let took = hand_over(machine.index, &first, &second);
    if took.is_empty() {
        fail("no operator took the transaction");
    }
    let id = message_id(&p.commitment());
    println!(
        "handed to {} as message {}..: in the run within seconds, and spendable on from there; a settlement lands it on the chain later",
        took.join(", "),
        &id[..14]
    );
    wallet.pending.push(Pending { id, nullifiers: p.nullifiers, first, second, what, remake });
    wallet.save();
}

// ---------------------------------------------------------------- commands

fn key(name: &str) {
    if Wallet::path(name).exists() {
        fail(format!("wallet {name} exists"));
    }
    let wallet =
        Wallet { name: name.to_string(), key: random_word(), deposits: Vec::new(), pending: Vec::new(), private: Vec::new() };
    wallet.save();
    println!("{name}: kept in {}", Wallet::path(name).display());
    println!("its address, to give to a payer, is in {}", wallets().join(format!("{name}.address")).display());
}

fn address(name: &str) {
    println!("{}", Recipient::of(&Wallet::load(name).key).text());
}

/// Whom `to` names: a wallet here, an address, or a file holding one.
fn recipient(to: &str) -> (Recipient, String) {
    if let Ok(found) = Recipient::parse(to) {
        return (found, format!("{}..", &to[..16]));
    }
    if Wallet::path(to).exists() {
        return (Recipient::of(&Wallet::load(to).key), to.to_string());
    }
    match std::fs::read_to_string(to) {
        Ok(text) => (Recipient::parse(&text).unwrap_or_else(|e| fail(format!("{to}: {e}"))), to.to_string()),
        Err(_) => fail(format!("{to} is no wallet here, no address and no file")),
    }
}

/// A deposit to the wallet: its `rcm` is kept, and the calldata of `MachineVault.post(inner, "")` printed, to be sent
/// to the machine's vault with the wei by any L1 wallet. Its note is found in the run once the message is taken.
fn deposit(name: &str, amount: u128) {
    let mut wallet = Wallet::load(name);
    let rcm = random_word();
    let named = inner(&shielded::address(&wallet.key), &rcm);
    wallet.deposits.push(rcm);
    wallet.save();
    let mut calldata = keccak256::hash(b"post(bytes,bytes)")[..4].to_vec();
    for n in [64u64, 128, 32] {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&n.to_be_bytes());
        calldata.extend(word);
    }
    calldata.extend(named);
    calldata.extend([0u8; 32]);
    println!("{name} deposits {amount} wei: its owner stays hidden behind the inner commitment {}", short(&named));
    println!("send {amount} wei to the machine's vault with this calldata:");
    println!("0x{}", hex(&calldata));
}

/// The notes of `wallet` to spend for `amount`: up to two, the largest first, waiting a little for its own
/// transactions to enter the run. Returns the wallet as reloaded, the machine, every note found, the notes to spend
/// and what they hold.
fn gather(from: &str, amount: u128) -> (Wallet, Machine, Vec<Found>, Vec<Found>, u128) {
    let waited = Instant::now();
    loop {
        let mut sender = Wallet::load(from);
        let machine = rebuild();
        for line in sender.reckon(&machine) {
            println!("{line}");
        }
        let found = sender.scan(&machine);
        let mut spendable: Vec<Found> = found
            .iter()
            .copied()
            .filter(|f| f.note.value > 0 && matches!(sender.standing(&machine, &f.note), Standing::Spendable))
            .collect();
        spendable.sort_by_key(|f| std::cmp::Reverse(f.note.value));
        spendable.truncate(2);
        let held: u128 = spendable.iter().map(|f| f.note.value).sum();
        let entering = sender.pending.iter().any(|p| !machine.holds(&p.id) && !stale(&machine, p));
        if held >= amount || !entering || waited.elapsed() > std::time::Duration::from_secs(20) {
            if held < amount {
                let spending =
                    found.iter().filter(|f| matches!(sender.standing(&machine, &f.note), Standing::Spending)).count();
                let mut why = format!("{from}'s two largest spendable notes hold {held}, short of {amount}");
                if spending > 0 {
                    why += &format!("; {spending} of its notes are being spent by transactions not yet taken in");
                }
                if !sender.pending.is_empty() {
                    why += "; the notes its transactions make appear once they enter the run";
                }
                fail(why);
            }
            return (sender, machine, found, spendable, held);
        }
        if waited.elapsed() < std::time::Duration::from_millis(100) {
            println!("waiting for {from}'s transactions to enter the run ...");
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
}

/// The spends of `spendable`, anchored to the settled root if the notes are under it (every operator has that
/// root, whatever order its run took since), otherwise to the run's tip: the anchor and the two spends.
fn spends(machine: &Machine, wallet: &Wallet, spendable: &[Found]) -> (Word, [Spend; 2]) {
    let settled = &machine.settled_ledger;
    let base = if spendable.iter().all(|f| u64::from(f.slot) < settled.count) { settled } else { &machine.ledger };
    let spend = |k: usize| match spendable.get(k) {
        Some(f) => Spend::at(f.note, wallet.key, f.slot, &base.commitments),
        None => Spend::dummy(wallet.key, random_word()),
    };
    (base.root(), [spend(0), spend(1)])
}

fn withdraw(name: &str, amount: u128, to: &str) {
    let account: [u8; 20] =
        unhex(to).ok().and_then(|bytes| bytes.try_into().ok()).unwrap_or_else(|| fail("an L1 account is 20 bytes"));
    let (mut wallet, machine, _, spendable, held) = gather(name, amount);
    let (anchor, spends) = spends(&machine, &wallet, &spendable);
    let me = Recipient::of(&wallet.key);
    let change = held - amount;
    let rcm = [random_word(), random_word()];
    let mut tx = Transaction::paying(
        anchor,
        spends,
        [Output { owner: me.owner, value: change, rcm: rcm[0] }, Output { owner: me.owner, value: 0, rcm: rcm[1] }],
        &account,
        amount,
        shielded::Sealed { note: seal_to(&me, change, &rcm[0]), change: [0; shielded::CHANGE_CIPHERTEXT] },
    );
    tx.sealed.change = seal_change(&wallet.key, 0, &rcm[1], &tx.outputs[1].rho);
    println!("{name} pays {amount} wei out to 0x{} from machine {}, {change} back", hex(&account), machine.index);
    let remake = json!({ "kind": "withdraw", "to": hex(&account), "amount": amount.to_string() });
    prove_and_hand_over(&machine, &mut wallet, &tx, format!("{name}'s withdrawal of {amount}"), remake);
}

fn send(from: &str, to: &str, amount: u128) {
    let (payee, named) = recipient(to);
    // A transaction just handed over enters the run at the operator's next seal, within seconds: a payment that
    // needs its notes waits that long for them.
    let (mut sender, machine, _, spendable, held) = gather(from, amount);
    let (anchor, spends) = spends(&machine, &sender, &spendable);
    let me = Recipient::of(&sender.key);
    let change = held - amount;
    let rcm = [random_word(), random_word()];
    let mut tx = Transaction::new(
        anchor,
        spends,
        [
            Output { owner: payee.owner, value: amount, rcm: rcm[0] },
            Output { owner: me.owner, value: change, rcm: rcm[1] },
        ],
        shielded::Sealed { note: seal_to(&payee, amount, &rcm[0]), change: [0; shielded::CHANGE_CIPHERTEXT] },
    );
    // The change is sealed under its `rho`, which the transaction derives.
    tx.sealed.change = seal_change(&sender.key, change, &rcm[1], &tx.outputs[1].rho);
    println!("{from} pays {amount} to {named} on machine {}, {change} back as change", machine.index);
    let remake = json!({ "kind": "send", "to": payee.text(), "amount": amount.to_string() });
    prove_and_hand_over(&machine, &mut sender, &tx, format!("{from}'s payment of {amount} to {named}"), remake);
}

/// A payment of `amount` new wei to `to` through the machine's vault: a transaction spending nothing, bringing the
/// wei in and making the payee's note, proven here under a fresh blind. Its private commitment is posted with the wei
/// (the calldata printed); the payee and the note stay hidden until `reveal`, and the wei is the vault's from the
/// first.
fn private(name: &str, to: &str, amount: u128) {
    let (payee, named) = recipient(to);
    let mut wallet = Wallet::load(name);
    let machine = rebuild();
    let me = Recipient::of(&wallet.key);
    let rcm = [random_word(), random_word()];
    let mut tx = Transaction::new(
        machine.ledger.root(),
        [Spend::dummy(wallet.key, random_word()), Spend::dummy(wallet.key, random_word())],
        [Output { owner: payee.owner, value: amount, rcm: rcm[0] }, Output { owner: me.owner, value: 0, rcm: rcm[1] }],
        shielded::Sealed { note: seal_to(&payee, amount, &rcm[0]), change: [0; shielded::CHANGE_CIPHERTEXT] },
    );
    tx.sealed.change = seal_change(&wallet.key, 0, &rcm[1], &tx.outputs[1].rho);
    tx.deposit = amount;
    let blind = random_word();
    let at = Instant::now();
    let proof = shieldedapp::prove_opened(&tx, &machine.domain, &blind, &mut rand::rng())
        .unwrap_or_else(|why| fail(format!("the transaction is not valid: {why:?}")));
    let (c, _) = proof.opens.expect("an opened proof");
    println!("proven in zero knowledge on this computer in {:.2} s", at.elapsed().as_secs_f64());
    wallet.private.push(json!({
        "first": hex(&proof.message()), "proof": hex(&proof.proof.proof), "c": hex(&c), "deposit": amount.to_string(),
        "what": format!("{name}'s private payment of {amount} to {named}"),
    }));
    wallet.save();
    let mut calldata = keccak256::hash(b"post(bytes,bytes)")[..4].to_vec();
    for n in [64u64, 96, 0, 32] {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&n.to_be_bytes());
        calldata.extend(word);
    }
    calldata.extend(c);
    println!("{name} pays {amount} new wei to {named} through the vault, under the commitment 0x{}", hex(&c));
    println!("send {amount} wei to the machine's vault with this calldata, then `reveal {name}`:");
    println!("0x{}", hex(&calldata));
}

/// The calldata that cancels each of the wallet's private payments the escrow holds, by its entry's index: posted from
/// the account that posted the commitment, it pays the wei back to that account. Anyone may post a commitment of a
/// `c` they saw, so every open entry under the payment's `c` is listed with its account. The wallet keeps the payment
/// until it is revealed, so a cancel never sent loses nothing.
fn cancel(name: &str) {
    let wallet = Wallet::load(name);
    let machine = rebuild();
    for item in &wallet.private {
        let c = word(&item["c"]).unwrap_or_else(|e| fail(e));
        let what = item["what"].as_str().unwrap_or_default().to_string();
        let under = machine.ledger.standard.escrow.under(&c);
        if under.is_empty() {
            println!("{what}: the escrow holds no entry under its commitment; nothing to cancel yet");
        }
        for (index, origin, value) in under {
            let mut calldata = keccak256::hash(b"cancel(uint256)")[..4].to_vec();
            calldata.extend(aseity::index_word(index));
            println!(
                "{what}: entry {index} of the escrow, {} wei from 0x{}; from that account, call the vault with:",
                shielded::note_value(&value).map_or_else(|| format!("0x{}", hex(&value)), |v| v.to_string()),
                hex(&origin[12..])
            );
            println!("0x{}", hex(&calldata));
        }
    }
}

/// Reveal the wallet's private payments whose commitment the escrow holds: the leaf that claims the entry and applies
/// the transaction is proven here, at the run's tip, lifted beside the transaction's proof, and brought to the
/// operators as one node. The reveal names the first open entry under its commitment that holds the wei the payment
/// brings in, so another account's commitment of the same `c` with other wei is passed over. The run may move on
/// before an operator takes it; then it is proven again.
fn reveal(name: &str) {
    let mut wallet = Wallet::load(name);
    let machine = rebuild();
    let mut left = Vec::new();
    for item in std::mem::take(&mut wallet.private) {
        let c = word(&item["c"]).unwrap_or_else(|e| fail(e));
        let deposit: u128 = item["deposit"].as_str().unwrap_or("0").parse().unwrap_or_else(|_| fail("a deposit is wei"));
        let what = item["what"].as_str().unwrap_or_default().to_string();
        let under = machine.ledger.standard.escrow.under(&c);
        if under.is_empty() {
            println!("{what}: the escrow holds no entry under its commitment; post it, or reveal once the run takes it");
            left.push(item);
            continue;
        }
        let Some(&(index, _, _)) = under.iter().find(|(_, _, value)| shielded::note_value(value) == Some(deposit)) else {
            println!("{what}: no entry under its commitment holds the {deposit} wei the payment brings in: cancel it");
            left.push(item);
            continue;
        };
        let first = unhex(item["first"].as_str().unwrap_or_default()).unwrap_or_else(|e| fail(e));
        let published = Published::from_message(&first).unwrap_or_else(|| fail("a kept payment is no transaction"));
        let proof = hub::ClaimProof {
            program: shieldedapp::app().id(),
            claim: published.opened_claim(&machine.domain, &c, deposit),
            proof: unhex(item["proof"].as_str().unwrap_or_default()).unwrap_or_else(|e| fail(e)),
        };
        let tx = shieldedapp::TxProof { domain: machine.domain, published, proof, opens: Some((c, deposit)) };
        let message = shieldedapp::Message::Revealed { c, index, published };
        let at = Instant::now();
        let (leaf, _) = shieldedapp::prove_leaf(&machine.ledger, &message, &machine.domain)
            .unwrap_or_else(|why| fail(format!("{what}: the reveal does not apply at the tip: {why:?}")));
        let (node, _) = shieldedapp::lift(&leaf, Some(&tx), shieldedapp::LOG_INV_RATE)
            .unwrap_or_else(|why| fail(format!("{what}: the leaf does not lift beside its proof: {why:?}")));
        let bytes = hubsettle::node_bytes(&node);
        println!("{what}: the leaf proven and lifted here in {:.2} s, a node of {} KB", at.elapsed().as_secs_f64(), bytes.len() / 1000);
        let took = hand_over_body(json!({
            "machine": machine.index, "first": hex(&first), "second": "", "witnessed": false,
            "reveal": hex(&c), "entry": index, "node": hex(&bytes),
        }));
        if took.is_empty() {
            println!("{what}: no operator took the reveal");
            left.push(item);
        } else {
            println!("{what}: revealed to {}", took.join(", "));
        }
    }
    wallet.private = left;
    wallet.save();
}

fn balance(name: &str) {
    let mut wallet = Wallet::load(name);
    let machine = rebuild();
    let said = wallet.reckon(&machine);
    wallet.save();
    println!("{name} on machine {} (owner {})", machine.index, short(&shielded::address(&wallet.key)));
    for line in said {
        println!("  {line}");
    }
    let mut spendable = 0u128;
    for found in wallet.scan(&machine).iter().filter(|f| f.note.value > 0) {
        let line = match wallet.standing(&machine, &found.note) {
            Standing::Spendable => {
                spendable += found.note.value;
                let landed = if u64::from(found.slot) < machine.settled_ledger.count {
                    "settled on the chain"
                } else {
                    "in the run, not yet settled"
                };
                format!("spendable, at slot {} ({landed})", found.slot)
            }
            Standing::Spent => "spent".to_string(),
            Standing::Spending => "being spent: its transaction waits to enter the run".to_string(),
        };
        println!("  {:>24}  {line}", found.note.value);
    }
    for pending in &wallet.pending {
        if machine.holds(&pending.id) {
            println!("  in the run, kept here until a settlement takes it in: {}", pending.what);
        } else {
            println!("  waiting to enter the run: {}", pending.what);
        }
    }
    println!("spendable {spendable}");
}

fn resubmit(name: &str) {
    let mut wallet = Wallet::load(name);
    let machine = rebuild();
    for line in wallet.reckon(&machine) {
        println!("{line}");
    }
    // What is anchored to a root the run no longer has is made again, against the run as it stands.
    let (remade, waiting): (Vec<Pending>, Vec<Pending>) =
        std::mem::take(&mut wallet.pending).into_iter().partition(|p| stale(&machine, p));
    wallet.pending = waiting;
    wallet.save();
    for pending in &remade {
        println!("{}: anchored to a root the run no longer has, made again", pending.what);
        let amount = pending.remake["amount"].as_str().and_then(|text| text.parse::<u128>().ok());
        match (pending.remake["kind"].as_str(), pending.remake["to"].as_str(), amount) {
            (Some("send"), Some(to), Some(amount)) => send(name, to, amount),
            (Some("withdraw"), Some(to), Some(amount)) => withdraw(name, amount, to),
            _ => println!("  this wallet does not know how to make it again: its notes are spendable again"),
        }
    }
    let wallet = Wallet::load(name);
    if wallet.pending.is_empty() && remade.is_empty() {
        println!("{name} has no transaction waiting");
    }
    for pending in wallet.pending.iter().filter(|p| !remade.iter().any(|r| r.id == p.id)) {
        let took = hand_over(machine.index, &pending.first, &pending.second);
        println!(
            "{}: held by {}",
            pending.what,
            if took.is_empty() { "no operator".to_string() } else { took.join(", ") }
        );
    }
}

fn status() {
    let machine = rebuild();
    let ledger = &machine.ledger;
    println!("machine {} at {}, rebuilt from its state and checked against it", machine.index, machine.operator);
    println!("  {} messages in its run ({} settled), {} in its pool", machine.run.len(), machine.settled, machine.pool);
    println!(
        "  {} commitment slots taken, {} notes spent, {} wei held, {} exits, {} roots to anchor to",
        ledger.count,
        ledger.nullifiers.spent(),
        u128::from_be_bytes(ledger.held()[16..].try_into().unwrap()),
        ledger.standard.outbox.exits(),
        ledger.anchors.len()
    );
    println!("  configuration {}, anchor now {}", short(&ledger.config()), short(&ledger.root()));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["key", name] => key(name),
        ["address", name] => address(name),
        ["deposit", name, amount] => deposit(name, amount.parse().unwrap_or_else(|_| fail("an amount is wei below 2^128"))),
        ["send", from, to, amount] => send(from, to, amount.parse().unwrap_or_else(|_| fail("an amount is wei below 2^128"))),
        ["withdraw", name, amount, to] => {
            withdraw(name, amount.parse().unwrap_or_else(|_| fail("an amount is wei below 2^128")), to)
        }
        ["balance", name] => balance(name),
        ["resubmit", name] => resubmit(name),
        ["status"] => status(),
        ["private", name, to, amount] => private(name, to, amount.parse().unwrap_or_else(|_| fail("an amount is wei below 2^128"))),
        ["reveal", name] => reveal(name),
        ["cancel", name] => cancel(name),
        _ => {
            eprintln!(
                "usage: shieldedwallet key|address|balance|resubmit <name> | deposit <name> <wei> | send <from> <to> <wei> | withdraw <name> <wei> <to> | status"
            );
            eprintln!(
                "       SHIELDED_OPERATOR (comma-separated; default http://127.0.0.1:18550), SHIELDED_MACHINE, SHIELDED_WALLETS"
            );
            std::process::exit(2);
        }
    }
}
