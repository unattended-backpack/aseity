//! A wallet for a shielded coins machine of a hub.
//!
//! Every command first rebuilds the machine from an operator's state (`/api/state`): each message of its run taken
//! as the machine takes it (a posted batch's marker and its spends, a deposit's note made, wei paid back, or nothing
//! but the inbox moved), checked against the configuration the operator says the run reaches. The wallet then scans
//! the run for its notes: every note made travels sealed to its owner with ML-KEM-768 (`seal.rs`), and a note that
//! opens under this wallet's key, and commits to what the run holds, is this wallet's. A spend is proven on this
//! computer, in zero knowledge, and handed to every operator named (`/api/entry`) as a posted entry with its
//! credential's proof; an operator pools it and posts it in a batch. Nothing secret leaves the computer, and no
//! operator learns which note is spent.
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
//!     shieldedwallet split <name>                pay the largest note ready to the wallet itself as two halves,
//!                                                so two payments can go at once
//!     shieldedwallet send-entry <from> <to> <wei>  a payment kept as `send` keeps it, its entry and proof printed
//!                                                as JSON and handed to no one: for a batch posted with no operator
//!     shieldedwallet balance <name>              the wallet's notes, and its transactions not yet taken in
//!     shieldedwallet resubmit <name>             hand the transactions not yet taken in to the operators again
//!     shieldedwallet forget <name>               forget the kept transactions that can never apply (their anchor
//!                                                left the run), rather than make them again
//!     shieldedwallet status                      the machine as rebuilt, against the operator's word
//!     shieldedwallet private <name> <to> <wei>   a payment of new wei through the vault, its payee hidden: proves
//!                                                the transaction, and prints the calldata of its commitment
//!     shieldedwallet reveal <name>               once the commitment is in the escrow, prove the reveal, an entry
//!                                                that claims its escrow entry, and hand it to the operators
//!     shieldedwallet cancel <name>               the calldata that cancels the wallet's escrowed payments and
//!                                                pays their wei back
//!
//! `SHIELDED_OPERATOR` names the operators, comma-separated (default `http://127.0.0.1:18550`): the machine is read
//! from the first that answers, and a transaction is handed to all of them, so no one operator can sit on it.
//! `SHIELDED_MACHINE` picks the machine (default: the hub's first shielded machine). A spend or a reveal anchors
//! to the end of a batch the hub has decided (a landing accepted it, or the judge did); `SHIELDED_OPTIMISTIC=1`
//! anchors to the newest batch end before any verdict, which a rejection can take back (decision 17 of
//! `docs/posted-batches.md`).

use serde_json::{Value, json};
use shieldedwallet::seal::Recipient;
use shieldedwallet::{Handover, Machine, Reveal, Wallet, hex, short, unhex, word};
use std::path::PathBuf;
use std::time::Instant;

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

fn state_of(operator: &str) -> Result<Value, String> {
    ureq::get(&format!("{operator}/api/state"))
        .timeout(std::time::Duration::from_secs(30))
        .call()
        .map_err(|e| e.to_string())?
        .into_json()
        .map_err(|e| format!("its state is no JSON: {e}"))
}

/// The machine, rebuilt from the first operator that answers, and that operator.
fn rebuild_from() -> (Machine, String) {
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
    let index = std::env::var("SHIELDED_MACHINE")
        .ok()
        .map(|text| text.parse::<u64>().unwrap_or_else(|_| fail("SHIELDED_MACHINE is a machine's number")));
    let machine = Machine::rebuild(&state, index).unwrap_or_else(|why| {
        if why.starts_with("the hub has no shielded machine") {
            fail(format!("{why}: make one with `make machine KIND=shielded NAME=...`"))
        }
        fail(format!("{operator}: {why}"))
    });
    (machine, operator)
}

fn rebuild() -> Machine {
    rebuild_from().0
}

/// Hand a message to every operator named, as `body` gives it. Returns the operators that took it.
fn hand_over(body: &Value) -> Vec<String> {
    let mut took = Vec::new();
    // A spend and a reveal are posted entries, for the operator's pool of entries.
    for operator in operators() {
        match ureq::post(&format!("{operator}/api/entry")).timeout(std::time::Duration::from_secs(60)).send_json(body.clone()) {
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

// ---------------------------------------------------------------- wallets as files

fn path(name: &str) -> PathBuf {
    wallets().join(format!("{name}.json"))
}

fn load(name: &str) -> Wallet {
    let text = std::fs::read_to_string(path(name))
        .unwrap_or_else(|_| fail(format!("there is no wallet {name}: make it with `shieldedwallet key {name}`")));
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|e| fail(format!("wallet {name} is no JSON: {e}")));
    let key = word(&value["key"]).unwrap_or_else(|e| fail(e));
    let mut wallet = Wallet::from_state(key, &value).unwrap_or_else(|e| fail(format!("wallet {name}: {e}")));
    wallet.optimistic = std::env::var("SHIELDED_OPTIMISTIC").is_ok_and(|v| v == "1");
    wallet
}

fn save(name: &str, wallet: &Wallet) {
    std::fs::create_dir_all(wallets()).unwrap_or_else(|e| fail(e));
    let mut value = wallet.state();
    value["key"] = json!(hex(&wallet.key));
    std::fs::write(path(name), serde_json::to_string_pretty(&value).unwrap()).unwrap_or_else(|e| fail(e));
    std::fs::write(wallets().join(format!("{name}.address")), wallet.address() + "\n").unwrap_or_else(|e| fail(e));
}

fn amount(text: &str) -> u128 {
    text.parse().unwrap_or_else(|_| fail("an amount is wei below 2^128"))
}

// ---------------------------------------------------------------- commands

fn key(name: &str) {
    if path(name).exists() {
        fail(format!("wallet {name} exists"));
    }
    let key: shielded::Word = rand::Rng::random(&mut rand::rng());
    save(name, &Wallet::new(key));
    println!("{name}: kept in {}", path(name).display());
    println!("its address, to give to a payer, is in {}", wallets().join(format!("{name}.address")).display());
}

fn address(name: &str) {
    println!("{}", load(name).address());
}

/// Whom `to` names: a wallet here, an address, or a file holding one.
fn recipient(to: &str) -> (Recipient, String) {
    if let Ok(found) = Recipient::parse(to) {
        return (found, format!("{}..", &to[..16]));
    }
    if path(to).exists() {
        return (Recipient::of(&load(to).key), to.to_string());
    }
    match std::fs::read_to_string(to) {
        Ok(text) => (Recipient::parse(&text).unwrap_or_else(|e| fail(format!("{to}: {e}"))), to.to_string()),
        Err(_) => fail(format!("{to} is no wallet here, no address and no file")),
    }
}

/// A deposit to the wallet: its `rcm` is kept, and the calldata of `MachineVault.post(inner, "")` printed, to be sent
/// to the machine's vault with the wei by any L1 wallet. Its note is found in the run once the message is taken.
fn deposit(name: &str, wei: u128) {
    let mut wallet = load(name);
    let post = wallet.deposit(wei);
    save(name, &wallet);
    println!("{name} deposits {wei} wei: its owner stays hidden behind the inner commitment {}", short(&post.names));
    println!("send {wei} wei to the machine's vault with this calldata:");
    println!("0x{}", hex(&post.calldata));
}

/// The wallet and the machine once the wallet's notes hold `wei`, waiting a little for its own transactions to enter
/// the run (a transaction just handed over enters at the operator's next seal, within seconds).
fn gather(from: &str, wei: u128) -> (Wallet, Machine) {
    let waited = Instant::now();
    loop {
        let mut wallet = load(from);
        let machine = rebuild();
        for line in wallet.reckon(&machine) {
            println!("{line}");
        }
        match wallet.gather(&machine, wei) {
            Ok(_) => return (wallet, machine),
            Err(why) if !wallet.entering(&machine) || waited.elapsed() > std::time::Duration::from_secs(20) => {
                fail(format!("{from}: {why}"))
            }
            Err(_) => {}
        }
        if waited.elapsed() < std::time::Duration::from_millis(100) {
            println!("waiting for {from}'s transactions to enter the run ...");
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
}

/// Hand what was proven to the operators, and keep the wallet with it once one took it.
fn hand_over_proven(name: &str, wallet: &Wallet, handover: &Handover, seconds: f64) {
    println!("proven in zero knowledge on this computer: {} KB in {seconds:.2} s", handover.proof_bytes / 1000);
    let took = hand_over(&handover.body);
    if took.is_empty() {
        fail("no operator took the transaction");
    }
    println!(
        "handed to {} as message {}..: in the run within seconds, and spendable on from there; a settlement lands it on the chain later",
        took.join(", "),
        &handover.id[..14]
    );
    save(name, wallet);
}

fn withdraw(name: &str, wei: u128, to: &str) {
    let account: [u8; 20] =
        unhex(to).ok().and_then(|bytes| bytes.try_into().ok()).unwrap_or_else(|| fail("an L1 account is 20 bytes"));
    let (mut wallet, machine) = gather(name, wei);
    println!("{name} pays {wei} wei out to 0x{} from machine {}", hex(&account), machine.index);
    let at = Instant::now();
    let handover = wallet.withdraw(&machine, wei, &account, &mut rand::rng()).unwrap_or_else(|why| fail(why));
    hand_over_proven(name, &wallet, &handover, at.elapsed().as_secs_f64());
}

fn send(from: &str, to: &str, wei: u128) {
    let (payee, named) = recipient(to);
    let (mut wallet, machine) = gather(from, wei);
    println!("{from} pays {wei} to {named} on machine {}", machine.index);
    let at = Instant::now();
    let handover = wallet.send(&machine, &payee, &named, wei, &mut rand::rng()).unwrap_or_else(|why| fail(why));
    hand_over_proven(from, &wallet, &handover, at.elapsed().as_secs_f64());
}

/// Forget every transaction `name` keeps that can never apply.
fn forget(name: &str) {
    let mut wallet = load(name);
    let machine = rebuild();
    let ids: Vec<String> = wallet.pending.iter().map(|p| p.id.clone()).collect();
    let forgot: Vec<String> = ids.iter().filter_map(|id| wallet.forget(&machine, id).ok()).collect();
    save(name, &wallet);
    if forgot.is_empty() {
        println!("{name} keeps no transaction that can never apply");
    }
    for what in forgot {
        println!("{name} forgets the {what}: it can never apply");
    }
}

/// Split the largest note `name` has ready into two, paid to itself, and hand the split to the operators.
fn split(name: &str) {
    let mut wallet = load(name);
    let machine = rebuild();
    wallet.reckon(&machine);
    let at = Instant::now();
    match wallet.split(&machine, true, &mut rand::rng()).unwrap_or_else(|why| fail(why)) {
        Some(handover) => {
            println!("{name} pays itself: the {} on machine {}", handover.what, machine.index);
            hand_over_proven(name, &wallet, &handover, at.elapsed().as_secs_f64())
        }
        None => fail(format!("{name} has no note of two wei or more ready to split")),
    }
}

/// A payment of `wei` new wei to `to` through the machine's vault, its payee hidden until `reveal`: the calldata of
/// its commitment is printed, to be posted with the wei.
fn private(name: &str, to: &str, wei: u128) {
    let (payee, named) = recipient(to);
    let mut wallet = load(name);
    let machine = rebuild();
    let at = Instant::now();
    let post = wallet.private(&machine, &payee, &named, wei, &mut rand::rng()).unwrap_or_else(|why| fail(why));
    println!("proven in zero knowledge on this computer in {:.2} s", at.elapsed().as_secs_f64());
    save(name, &wallet);
    println!("{name} pays {wei} new wei to {named} through the vault, under the commitment 0x{}", hex(&post.names));
    println!("send {wei} wei to the machine's vault with this calldata, then `reveal {name}`:");
    println!("0x{}", hex(&post.calldata));
}

fn cancel(name: &str) {
    let wallet = load(name);
    let machine = rebuild();
    let cancels = wallet.cancels(&machine).unwrap_or_else(|why| fail(why));
    if cancels.is_empty() {
        println!("the escrow holds no entry under any of {name}'s private payments; nothing to cancel");
    }
    for cancel in cancels {
        println!(
            "{}: entry {} of the escrow, {} wei from 0x{}; from that account, call the vault with:",
            cancel.what,
            cancel.index,
            shielded::note_value(&cancel.value).map_or_else(|| format!("0x{}", hex(&cancel.value)), |v| v.to_string()),
            hex(&cancel.origin)
        );
        println!("0x{}", hex(&cancel.calldata));
    }
}

fn reveal(name: &str) {
    let wallet = load(name);
    let machine = rebuild();
    let reveals = wallet.reveals(&machine, &mut rand::rng()).unwrap_or_else(|why| fail(why));
    for reveal in reveals {
        match reveal {
            Reveal::Waiting { what, why } => println!("{what}: {why}"),
            Reveal::Ready { what, body, proof_bytes, .. } => {
                println!("{what}: its reveal proven here ({} KB), an entry of the next batch", proof_bytes / 1000);
                let took = hand_over(&body);
                if took.is_empty() {
                    println!("{what}: no operator took the reveal");
                } else {
                    // Kept until a settled batch reveals it: a batch the judge rejects leaves it to reveal again.
                    println!("{what}: revealed to {}", took.join(", "));
                }
            }
        }
    }
    save(name, &wallet);
}

fn balance(name: &str) {
    let mut wallet = load(name);
    let machine = rebuild();
    let said = wallet.balance(&machine);
    save(name, &wallet);
    println!("{name} on machine {} (owner {})", machine.index, short(&shielded::address(&wallet.key)));
    for line in said["said"].as_array().into_iter().flatten() {
        println!("  {}", line.as_str().unwrap_or_default());
    }
    for note in said["notes"].as_array().into_iter().flatten() {
        let line = match note["standing"].as_str() {
            Some("spendable") => {
                let landed = if note["settled"] == true { "settled on the chain" } else { "in the run, not yet settled" };
                format!("spendable, at slot {} ({landed})", note["slot"])
            }
            Some("spent") => "spent".to_string(),
            _ => "being spent: its transaction waits to enter the run".to_string(),
        };
        println!("  {:>24}  {line}", note["value"].as_str().unwrap_or_default());
    }
    for pending in said["pending"].as_array().into_iter().flatten() {
        let what = pending["what"].as_str().unwrap_or_default();
        if pending["stale"] == true {
            println!("  anchored to a root the run no longer has: resubmit makes it again: {what}");
        } else if pending["in_run"] == true {
            println!("  in the run, kept here until a settlement takes it in: {what}");
        } else {
            println!("  waiting to enter the run: {what}");
        }
    }
    println!("spendable {}", said["spendable"].as_str().unwrap_or_default());
}

fn resubmit(name: &str) {
    let mut wallet = load(name);
    let machine = rebuild();
    for line in wallet.reckon(&machine) {
        println!("{line}");
    }
    let at = Instant::now();
    let (remade, failed) = wallet.remake(&machine, &mut rand::rng());
    for line in failed {
        println!("{line}");
    }
    for handover in &remade {
        println!("{}: anchored to a root the run no longer has, made again", handover.what);
        hand_over_proven(name, &wallet, handover, at.elapsed().as_secs_f64());
    }
    save(name, &wallet);
    let again = wallet.resubmissions(&machine);
    if again.is_empty() && remade.is_empty() {
        println!("{name} has no transaction waiting");
    }
    for (what, body) in again.iter().filter(|(_, body)| !remade.iter().any(|r| r.body["first"] == body["first"])) {
        let took = hand_over(body);
        println!("{what}: held by {}", if took.is_empty() { "no operator".to_string() } else { took.join(", ") });
    }
}

fn status() {
    let (machine, operator) = rebuild_from();
    let s = machine.status();
    println!("machine {} at {operator}, rebuilt from its state and checked against it", machine.index);
    println!("  {} messages in its run ({} settled), {} in its pool", s["run"], s["settled"], s["pool"]);
    println!(
        "  {} commitment slots taken, {} notes spent, {} wei held, {} exits, {} roots to anchor to",
        s["slots"],
        s["spent"],
        s["held"].as_str().unwrap_or_default(),
        s["exits"],
        s["roots"]
    );
    println!(
        "  configuration {}, anchor now {}",
        short(&word(&s["configuration"]).unwrap()),
        short(&word(&s["anchor"]).unwrap())
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["key", name] => key(name),
        ["address", name] => address(name),
        ["deposit", name, wei] => deposit(name, amount(wei)),
        ["send", from, to, wei] => send(from, to, amount(wei)),
        ["send-entry", from, to, wei] => {
            let (payee, named) = recipient(to);
            let (mut wallet, machine) = gather(from, amount(wei));
            let handover = wallet.send(&machine, &payee, &named, amount(wei), &mut rand::rng()).unwrap_or_else(|why| fail(why));
            save(from, &wallet);
            println!("{}", handover.body);
        }
        ["withdraw", name, wei, to] => withdraw(name, amount(wei), to),
        ["split", name] => split(name),
        ["forget", name] => forget(name),
        ["balance", name] => balance(name),
        ["resubmit", name] => resubmit(name),
        ["status"] => status(),
        ["private", name, to, wei] => private(name, to, amount(wei)),
        ["reveal", name] => reveal(name),
        ["cancel", name] => cancel(name),
        _ => {
            eprintln!(
                "usage: shieldedwallet key|address|balance|resubmit|forget|reveal|cancel|split <name> | deposit <name> <wei> | send <from> <to> <wei> | withdraw <name> <wei> <to> | private <name> <to> <wei> | status"
            );
            eprintln!("       SHIELDED_OPERATOR (comma-separated; default http://127.0.0.1:18550), SHIELDED_MACHINE, SHIELDED_WALLETS");
            std::process::exit(2);
        }
    }
}
