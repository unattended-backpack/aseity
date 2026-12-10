//! A wallet for a shielded coins machine of a hub.
//!
//! Every command first rebuilds the machine from the operator's state (`/api/state`): each message of its run, a
//! transaction's published data applied and anything else passed, checked against the configuration the operator
//! says the run reaches. The wallet then proves on this computer, in zero knowledge, and hands the transaction to the
//! operator (`/api/submit`) as a witnessed message: its published data for the chain, its proof for the operator
//! alone. Nothing secret leaves the computer, and the operator is never asked which note is spent.
//!
//! A wallet is a file in `SHIELDED_WALLETS` (default `artifacts/shielded-wallets`): its spending key and the notes
//! it was given. There is no note encryption yet, so a payment writes the recipient's note into the recipient's
//! wallet file directly: both wallets live on this computer.
//!
//!     shieldedwallet key <name>                  make a wallet, and print its address
//!     shieldedwallet mint <name>                 mint 100 to the wallet
//!     shieldedwallet send <from> <to> <amount>   pay from one wallet to another, the change back
//!     shieldedwallet balance <name>              the wallet's notes, and where each stands
//!     shieldedwallet status                      the machine as rebuilt, against the operator's word
//!
//! The operator and the machine come from `SHIELDED_OPERATOR` (default `http://127.0.0.1:18550`) and
//! `SHIELDED_MACHINE` (default: the hub's first shielded machine).

use rand::Rng;
use serde_json::{Value, json};
use shielded::{Ledger, MINT, Note, Published, Spend, SpendingKey, Transaction, Word, address};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim_start_matches("0x");
    if text.len() % 2 != 0 {
        return Err(format!("{text} is no hex"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| format!("{text} is no hex")))
        .collect()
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

fn operator() -> String {
    std::env::var("SHIELDED_OPERATOR")
        .unwrap_or_else(|_| "http://127.0.0.1:18550".into())
        .trim_end_matches('/')
        .to_string()
}

fn wallets() -> PathBuf {
    PathBuf::from(std::env::var("SHIELDED_WALLETS").unwrap_or_else(|_| "artifacts/shielded-wallets".into()))
}

// ---------------------------------------------------------------- the machine

/// The machine as the wallet rebuilds it, and what it needs of it.
struct Machine {
    index: u64,
    domain: Word,
    ledger: Ledger,
    /// The slot of each commitment in the run.
    slots: HashMap<Word, u32>,
    /// The ids of the transactions in the operator's pool, which no run holds yet.
    pool: Vec<String>,
    pending: usize,
    settled: usize,
    messages: usize,
}

fn rebuild() -> Machine {
    let state: Value = ureq::get(&format!("{}/api/state", operator()))
        .call()
        .unwrap_or_else(|e| fail(format!("the operator at {} does not answer: {e}", operator())))
        .into_json()
        .unwrap_or_else(|e| fail(format!("the operator's state is no JSON: {e}")));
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
    let mut slots = HashMap::new();
    let mut settled = 0;
    for entry in &entries {
        let transaction = &entry["transaction"];
        if transaction.is_null() {
            ledger.pass_committed(&word(&entry["commitment"]).unwrap_or_else(|e| fail(e)));
        } else {
            let words =
                |name: &str| -> [Word; 2] { [0, 1].map(|k| word(&transaction[name][k]).unwrap_or_else(|e| fail(e))) };
            let published = Published {
                anchor: word(&transaction["anchor"]).unwrap_or_else(|e| fail(e)),
                nullifiers: words("nullifiers"),
                commitments: words("commitments"),
                mint: transaction["mint"].as_bool().unwrap_or(false),
            };
            let count = ledger.count as u32;
            ledger
                .apply(&published)
                .unwrap_or_else(|why| fail(format!("message {} of the run does not apply: {why:?}", entry["index"])));
            slots.insert(published.commitments[0], count);
            slots.insert(published.commitments[1], count + 1);
        }
        if entry["settled"] == true {
            settled += 1;
        }
    }
    let said = word(&machine["tip"]["configuration"]).unwrap_or_else(|e| fail(e));
    if ledger.config() != said {
        fail(format!(
            "the run the operator sent leads to {}, and it says {}: it is not to be trusted",
            short(&ledger.config()),
            short(&said)
        ));
    }
    let pool: Vec<String> = hub["pool"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["machine"].as_u64() == Some(index))
        .filter_map(|p| p["id"].as_str().map(str::to_string))
        .collect();
    let pending = pool.len();
    Machine { index, domain, ledger, slots, pool, pending, settled, messages: entries.len() }
}

fn submit(machine: &Machine, proof: &shieldedapp::TxProof) -> String {
    let body = json!({
        "machine": machine.index, "first": hex(&proof.message()), "second": hex(&proof.proof.proof), "witnessed": true,
    });
    match ureq::post(&format!("{}/api/submit", operator())).send_json(body) {
        Ok(response) => {
            response.into_json::<Value>().map(|v| v["id"].as_str().unwrap_or("").to_string()).unwrap_or_default()
        }
        Err(ureq::Error::Status(_, response)) => {
            let why: Value = response.into_json().unwrap_or(Value::Null);
            fail(format!(
                "the operator refused the transaction: {}",
                why["error"].as_str().unwrap_or("no reason given")
            ))
        }
        Err(e) => fail(format!("the operator at {} does not answer: {e}", operator())),
    }
}

// ---------------------------------------------------------------- wallets

struct Wallet {
    name: String,
    key: SpendingKey,
    notes: Vec<Note>,
    /// The nullifiers of notes this wallet has spent in transactions handed to the operator, with each
    /// transaction's id: a note stays unspendable while its transaction waits in the pool.
    spending: Vec<(Word, String)>,
    /// The commitment of each note given to this wallet, with the id of the transaction that makes it.
    made: Vec<(Word, String)>,
}

/// A message's id as the operator's pool names it.
fn message_id(id: &str) -> String {
    format!("0x{}", id.trim_start_matches("0x").to_lowercase())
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
        let owner = address(&key);
        let notes = value["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|n| Note {
                owner,
                value: n["value"].as_u64().unwrap_or(0) as u32,
                rho: word(&n["rho"]).unwrap_or_else(|e| fail(e)),
            })
            .collect();
        let spending = value["spending"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| (word(&s["nullifier"]).unwrap_or_else(|e| fail(e)), s["id"].as_str().unwrap_or("").to_string()))
            .collect();
        let made = value["made"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| (word(&s["commitment"]).unwrap_or_else(|e| fail(e)), s["id"].as_str().unwrap_or("").to_string()))
            .collect();
        Self { name: name.to_string(), key, notes, spending, made }
    }

    fn save(&self) {
        std::fs::create_dir_all(wallets()).unwrap_or_else(|e| fail(e));
        let notes: Vec<Value> = self.notes.iter().map(|n| json!({ "value": n.value, "rho": hex(&n.rho) })).collect();
        let spending: Vec<Value> =
            self.spending.iter().map(|(nf, id)| json!({ "nullifier": hex(nf), "id": id })).collect();
        let made: Vec<Value> = self.made.iter().map(|(cm, id)| json!({ "commitment": hex(cm), "id": id })).collect();
        let value = json!({
            "key": hex(&self.key), "address": hex(&address(&self.key)), "notes": notes, "spending": spending, "made": made,
        });
        std::fs::write(Self::path(&self.name), serde_json::to_string_pretty(&value).unwrap())
            .unwrap_or_else(|e| fail(e));
    }

    fn address(&self) -> Word {
        address(&self.key)
    }

    /// Take a note that the transaction `id` makes.
    fn receive(&mut self, note: Note, id: &str) {
        self.notes.push(note);
        self.made.push((note.commitment(), message_id(id)));
    }

    /// Where a note stands on the machine as rebuilt.
    fn standing(&self, machine: &Machine, note: &Note) -> Standing {
        let nullifier = note.nullifier(&self.key);
        if machine.ledger.nullifiers.contains(&nullifier) {
            Standing::Spent
        } else if self.spending.iter().any(|(nf, id)| *nf == nullifier && machine.pool.contains(id)) {
            Standing::Spending
        } else {
            let commitment = note.commitment();
            match machine.slots.get(&commitment) {
                Some(slot) => Standing::Spendable(*slot),
                None if self.made.iter().any(|(cm, id)| *cm == commitment && !machine.pool.contains(id)) => {
                    Standing::Dropped
                }
                None => Standing::Waiting,
            }
        }
    }
}

enum Standing {
    /// In the run, at this slot, and not spent.
    Spendable(u32),
    /// Its nullifier is in the run.
    Spent,
    /// A transaction that spends it waits in the operator's pool.
    Spending,
    /// Not in the run: its transaction waits in the operator's pool for a settlement to take it in.
    Waiting,
    /// Its transaction is in neither the run nor the pool: it no longer applied when a settlement came to take it
    /// in (another transaction spent a note of it first), and the operator dropped it.
    Dropped,
}

fn random_word() -> Word {
    rand::rng().random()
}

fn prove(machine: &Machine, tx: &Transaction) -> shieldedapp::TxProof {
    let at = Instant::now();
    let proof = shieldedapp::prove_transaction(tx, &machine.domain, &mut rand::rng())
        .unwrap_or_else(|why| fail(format!("the transaction is not valid: {why:?}")));
    println!(
        "proven in zero knowledge on this computer: {} KB in {:.2} s",
        proof.proof.proof.len() / 1000,
        at.elapsed().as_secs_f64()
    );
    let published = &proof.published;
    println!(
        "it publishes: anchor {}, nullifiers {} {}, commitments {} {}, mint {}",
        short(&published.anchor),
        short(&published.nullifiers[0]),
        short(&published.nullifiers[1]),
        short(&published.commitments[0]),
        short(&published.commitments[1]),
        published.mint
    );
    proof
}

// ---------------------------------------------------------------- commands

fn key(name: &str) {
    if Wallet::path(name).exists() {
        fail(format!("wallet {name} exists"));
    }
    let wallet = Wallet {
        name: name.to_string(),
        key: random_word(),
        notes: Vec::new(),
        spending: Vec::new(),
        made: Vec::new(),
    };
    wallet.save();
    println!("{name}: address {}, kept in {}", hex(&wallet.address()), Wallet::path(name).display());
}

fn mint(name: &str) {
    let mut wallet = Wallet::load(name);
    let machine = rebuild();
    let note = |value| Note { owner: wallet.address(), value, rho: random_word() };
    let outputs = [note(MINT), note(0)];
    let tx = Transaction {
        anchor: machine.ledger.root(),
        spends: [Spend::dummy(wallet.key, random_word()), Spend::dummy(wallet.key, random_word())],
        outputs,
        mint: true,
    };
    println!("{name} mints {MINT} on machine {}", machine.index);
    let proof = prove(&machine, &tx);
    let id = submit(&machine, &proof);
    wallet.receive(outputs[0], &id);
    wallet.save();
    println!("handed to the operator as message {}..: it settles with the next settlement", &id[..id.len().min(14)]);
}

fn send(from: &str, to: &str, amount: u32) {
    let mut sender = Wallet::load(from);
    let mut recipient = if from == to { None } else { Some(Wallet::load(to)) };
    let to_address = recipient.as_ref().map_or(sender.address(), Wallet::address);
    let machine = rebuild();
    // The notes to spend: up to two, the largest first.
    let mut spendable: Vec<(Note, u32)> = sender
        .notes
        .iter()
        .filter(|n| n.value > 0)
        .filter_map(|n| match sender.standing(&machine, n) {
            Standing::Spendable(slot) => Some((*n, slot)),
            _ => None,
        })
        .collect();
    spendable.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
    spendable.truncate(2);
    let held: u64 = spendable.iter().map(|(n, _)| u64::from(n.value)).sum();
    if held < u64::from(amount) {
        let count = |want: fn(&Standing) -> bool| {
            sender.notes.iter().filter(|n| n.value > 0 && want(&sender.standing(&machine, n))).count()
        };
        let (waiting, spending) =
            (count(|s| matches!(s, Standing::Waiting)), count(|s| matches!(s, Standing::Spending)));
        let mut why = format!("{from}'s two largest spendable notes hold {held}, short of {amount}");
        if waiting > 0 {
            why += &format!("; {waiting} of its notes wait for a settlement to take their transactions in");
        }
        if spending > 0 {
            why += &format!("; {spending} are being spent by transactions in the operator's pool");
        }
        fail(why);
    }
    let spend = |k: usize| match spendable.get(k) {
        Some((note, slot)) => Spend::at(*note, sender.key, *slot, &machine.ledger.commitments),
        None => Spend::dummy(sender.key, random_word()),
    };
    let paid = Note { owner: to_address, value: amount, rho: random_word() };
    let change = Note { owner: sender.address(), value: (held - u64::from(amount)) as u32, rho: random_word() };
    let tx = Transaction {
        anchor: machine.ledger.root(),
        spends: [spend(0), spend(1)],
        outputs: [paid, change],
        mint: false,
    };
    println!("{from} pays {amount} to {to} on machine {}, {} back as change", machine.index, change.value);
    let proof = prove(&machine, &tx);
    let id = submit(&machine, &proof);
    match &mut recipient {
        Some(recipient) => {
            recipient.receive(paid, &id);
            recipient.save();
        }
        None => sender.receive(paid, &id),
    }
    if change.value > 0 {
        sender.receive(change, &id);
    }
    // The notes it spends stay unspendable while the transaction waits; the pool names it by its commitment.
    let id = message_id(&id);
    for (note, _) in &spendable {
        sender.spending.push((note.nullifier(&sender.key), id.clone()));
    }
    sender.spending.retain(|(nf, _)| !machine.ledger.nullifiers.contains(nf));
    sender.save();
    println!("handed to the operator as message {}..: it settles with the next settlement", &id[..id.len().min(14)]);
}

fn balance(name: &str) {
    let wallet = Wallet::load(name);
    let machine = rebuild();
    let (mut spendable, mut waiting) = (0u64, 0u64);
    println!("{name} on machine {} (address {})", machine.index, short(&wallet.address()));
    for note in wallet.notes.iter().filter(|n| n.value > 0) {
        let line = match wallet.standing(&machine, note) {
            Standing::Spendable(slot) => {
                spendable += u64::from(note.value);
                format!("spendable, at slot {slot}")
            }
            Standing::Spent => "spent".to_string(),
            Standing::Spending => "being spent: its transaction waits in the operator's pool".to_string(),
            Standing::Dropped => "never made: another transaction spent a note of its transaction first".to_string(),
            Standing::Waiting => {
                waiting += u64::from(note.value);
                "waiting for a settlement to take its transaction in".to_string()
            }
        };
        println!("  {:>6}  {line}", note.value);
    }
    println!("spendable {spendable}, waiting {waiting}");
}

fn status() {
    let machine = rebuild();
    let ledger = &machine.ledger;
    println!("machine {} at {}, rebuilt from the operator's state and checked against it", machine.index, operator());
    println!(
        "  {} messages in its run ({} settled), {} transactions in the pool",
        machine.messages, machine.settled, machine.pending
    );
    println!(
        "  {} notes made, {} spent, supply {}, {} roots to anchor to",
        ledger.count,
        ledger.nullifiers.leaves.len() - 1,
        ledger.supply,
        ledger.anchors.len()
    );
    println!("  configuration {}, anchor now {}", short(&ledger.config()), short(&ledger.root()));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["key", name] => key(name),
        ["mint", name] => mint(name),
        ["send", from, to, amount] => send(from, to, amount.parse().unwrap_or_else(|_| fail("an amount is a number"))),
        ["balance", name] => balance(name),
        ["status"] => status(),
        _ => {
            eprintln!("usage: shieldedwallet key|mint|balance <name> | send <from> <to> <amount> | status");
            eprintln!("       SHIELDED_OPERATOR (default http://127.0.0.1:18550), SHIELDED_MACHINE, SHIELDED_WALLETS");
            std::process::exit(2);
        }
    }
}
