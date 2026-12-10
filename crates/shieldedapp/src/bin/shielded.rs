//! A shielded coins machine on this computer: wallets that mint and send notes, each transaction proven in zero
//! knowledge by its sender, and a chain log that an observer replays, verifying every proof.
//!
//! State lives in a directory (`SHIELDED_DIR`, default `./shielded-demo`): `chain` holds one transaction a line as
//! an observer receives it (the ends, what it publishes, the proof), and `wallets/<name>` a wallet's spending key
//! and the notes it was given. Notes are handed to their owner's wallet file directly: there is no note encryption
//! yet, so a recipient on another computer would be told the note out of band.
//!
//!     shielded key <name>                  a wallet, and its address
//!     shielded mint <name>                 mint 100 to the wallet
//!     shielded send <from> <to> <amount>   send from one wallet to another, the change back
//!     shielded balance <name>              the wallet's unspent notes
//!     shielded chain                       what an observer sees, every proof verified
//!     shielded respend <name>              try to spend the wallet's last spent note again
//!     shielded lift [n]                    lift transaction n (the last by default) to a plain proof of its word

use rand::Rng;
use shielded::{Ledger, MINT, Note, Published, Spend, SpendingKey, Transaction, Word, address};
use shieldedapp::{ZkLeaf, note_for, prove, prove_streams, witness_unchecked};
use std::path::PathBuf;
use std::time::Instant;

const DOMAIN_TAG: &[u8] = b"shielded coins, a demo machine on one computer";

fn domain() -> Word {
    keccak256::hash(DOMAIN_TAG)
}

fn dir() -> PathBuf {
    PathBuf::from(std::env::var("SHIELDED_DIR").unwrap_or_else(|_| "shielded-demo".into()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn word(text: &str) -> Word {
    unhex(text).try_into().expect("32 bytes")
}

fn short(w: &Word) -> String {
    format!("{}..", &hex(w)[..12])
}

fn random_word() -> Word {
    rand::rng().random()
}

// ---------------------------------------------------------------- the chain

fn encode(leaf: &ZkLeaf) -> String {
    let p = &leaf.published;
    [
        hex(&leaf.ends.before),
        hex(&leaf.ends.after),
        hex(&p.nullifiers[0]),
        hex(&p.nullifiers[1]),
        hex(&p.commitments[0]),
        hex(&p.commitments[1]),
        u8::from(p.mint).to_string(),
        hex(&leaf.proof),
    ]
    .join(" ")
}

fn decode(line: &str) -> ZkLeaf {
    let f: Vec<&str> = line.split(' ').collect();
    ZkLeaf {
        domain: domain(),
        ends: hub::Ends {
            before: word(f[0]),
            after: word(f[1]),
            inbox: [0; 32],
        },
        published: Published {
            nullifiers: [word(f[2]), word(f[3])],
            commitments: [word(f[4]), word(f[5])],
            mint: f[6] == "1",
        },
        proof: unhex(f[7]),
    }
}

fn chain() -> Vec<ZkLeaf> {
    std::fs::read_to_string(dir().join("chain"))
        .unwrap_or_default()
        .lines()
        .map(decode)
        .collect()
}

/// The state the chain leads to, each proof verified on the way.
fn replay() -> Ledger {
    let mut ledger = Ledger::default();
    for (i, leaf) in chain().iter().enumerate() {
        leaf.verify(&mut ledger)
            .unwrap_or_else(|e| panic!("transaction {i} is refused: {e:?}"));
    }
    ledger
}

fn append(leaf: &ZkLeaf) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir().join("chain"))
        .expect("open the chain");
    writeln!(file, "{}", encode(leaf)).expect("write the chain");
}

// ---------------------------------------------------------------- wallets

struct Wallet {
    name: String,
    key: SpendingKey,
    /// Notes given to the wallet and where they sit.
    notes: Vec<(Note, u32)>,
}

impl Wallet {
    fn path(name: &str) -> PathBuf {
        dir().join("wallets").join(name)
    }

    fn create(name: &str) -> Self {
        std::fs::create_dir_all(dir().join("wallets")).expect("make the wallets directory");
        assert!(!Self::path(name).exists(), "a wallet {name} exists");
        let wallet = Self {
            name: name.into(),
            key: random_word(),
            notes: vec![],
        };
        wallet.save();
        wallet
    }

    fn load(name: &str) -> Self {
        let text = std::fs::read_to_string(Self::path(name))
            .unwrap_or_else(|_| panic!("no wallet {name}: shielded key {name}"));
        let mut lines = text.lines();
        let key = word(lines.next().expect("a key"));
        let notes = lines
            .map(|line| {
                let f: Vec<&str> = line.split(' ').collect();
                let note = Note {
                    owner: address(&key),
                    value: f[0].parse().unwrap(),
                    rho: word(f[1]),
                };
                (note, f[2].parse().unwrap())
            })
            .collect();
        Self {
            name: name.into(),
            key,
            notes,
        }
    }

    fn save(&self) {
        let mut text = format!("{}\n", hex(&self.key));
        for (note, slot) in &self.notes {
            text += &format!("{} {} {}\n", note.value, hex(&note.rho), slot);
        }
        std::fs::write(Self::path(&self.name), text).expect("write the wallet");
    }

    fn unspent(&self, ledger: &Ledger) -> Vec<(Note, u32)> {
        let spent = |n: &Note| ledger.nullifiers.contains(&n.nullifier(&self.key));
        self.notes
            .iter()
            .filter(|(n, _)| n.value > 0 && !spent(n))
            .copied()
            .collect()
    }

    fn spend(&self, note: Note, slot: u32) -> Spend {
        Spend {
            note,
            key: self.key,
            slot,
        }
    }
}

// ---------------------------------------------------------------- commands

/// Prove `tx`, verify it as an observer would, append it, and hand its two notes to their wallets.
fn submit(ledger: &Ledger, tx: &Transaction, owners: [&mut Wallet; 2]) {
    let started = Instant::now();
    let leaf = prove(ledger, tx, &domain(), &mut rand::rng());
    let proving = started.elapsed();
    let mut check = ledger.clone();
    let started = Instant::now();
    leaf.verify(&mut check).expect("our own proof verifies");
    let verifying = started.elapsed();
    append(&leaf);
    for (i, owner) in owners.into_iter().enumerate() {
        if tx.outputs[i].value > 0 {
            owner
                .notes
                .push((tx.outputs[i], (ledger.count + i as u64) as u32));
            owner.save();
        }
    }
    println!(
        "proven in zero knowledge in {:.2} s, {} KB; verified in {:.0} ms",
        proving.as_secs_f64(),
        leaf.proof.len() / 1000,
        verifying.as_secs_f64() * 1000.0
    );
    println!(
        "published: nullifiers {} {}, commitments {} {}, mint {}",
        short(&leaf.published.nullifiers[0]),
        short(&leaf.published.nullifiers[1]),
        short(&leaf.published.commitments[0]),
        short(&leaf.published.commitments[1]),
        leaf.published.mint
    );
}

fn key(name: &str) {
    let wallet = Wallet::create(name);
    println!("{name}: address {}", hex(&address(&wallet.key)));
}

fn mint(name: &str) {
    let ledger = replay();
    let mut wallet = Wallet::load(name);
    let minted = note_for(&wallet.key, MINT, random_word());
    let tx = Transaction {
        spends: [
            Spend::dummy(random_word(), random_word()),
            Spend::dummy(random_word(), random_word()),
        ],
        outputs: [minted, note_for(&random_word(), 0, random_word())],
        mint: true,
    };
    let mut nobody = Wallet {
        name: String::new(),
        key: [0; 32],
        notes: vec![],
    };
    println!("{name} mints {MINT}");
    submit(&ledger, &tx, [&mut wallet, &mut nobody]);
}

fn send(from: &str, to: &str, amount: u32) {
    let ledger = replay();
    let mut sender = Wallet::load(from);
    let mut recipient = Wallet::load(to);
    // Two notes at most: the largest that cover the amount.
    let mut notes = sender.unspent(&ledger);
    notes.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
    notes.truncate(2);
    let have: u32 = notes.iter().map(|(n, _)| n.value).sum();
    assert!(
        have >= amount,
        "{from}'s two largest notes hold {have}, less than {amount}"
    );
    let mut spends = notes.iter().map(|&(n, slot)| sender.spend(n, slot));
    let first = spends.next().expect("a note");
    let second = spends
        .next()
        .unwrap_or_else(|| Spend::dummy(random_word(), random_word()));
    let tx = Transaction {
        spends: [first, second],
        outputs: [
            note_for(&recipient.key, amount, random_word()),
            note_for(&sender.key, have - amount, random_word()),
        ],
        mint: false,
    };
    println!(
        "{from} sends {amount} to {to}, {} back as change",
        have - amount
    );
    submit(&ledger, &tx, [&mut recipient, &mut sender]);
}

fn balance(name: &str) {
    let ledger = replay();
    let wallet = Wallet::load(name);
    let notes = wallet.unspent(&ledger);
    println!(
        "{name}: {} in {} notes",
        notes.iter().map(|(n, _)| n.value).sum::<u32>(),
        notes.len()
    );
    for (note, slot) in notes {
        println!("  {:>6} at slot {slot}", note.value);
    }
}

fn show_chain() {
    let mut ledger = Ledger::default();
    println!(
        "what an observer sees: per transaction, two nullifiers, two commitments, whether it mints, a proof"
    );
    for (i, leaf) in chain().iter().enumerate() {
        let started = Instant::now();
        let verdict = leaf.verify(&mut ledger);
        let p = &leaf.published;
        println!(
            "{i:>3}  {}  nf {} {}  cm {} {}  {} KB  {:?} in {:.0} ms",
            if p.mint { "mint" } else { "    " },
            short(&p.nullifiers[0]),
            short(&p.nullifiers[1]),
            short(&p.commitments[0]),
            short(&p.commitments[1]),
            leaf.proof.len() / 1000,
            verdict.map(|_| "verified"),
            started.elapsed().as_secs_f64() * 1000.0
        );
        // What the proofs announce in the clear: the same for every transaction.
        if i == 0 {
            let sizes: Vec<u64> = (0..8)
                .map(|k| u64::from_le_bytes(leaf.proof[16 * k..16 * k + 8].try_into().unwrap()))
                .collect();
            println!("     sizes in the clear (memory log, six tables' rows, rate): {sizes:?}");
        }
    }
    println!(
        "state: {} commitments, supply {}, config {}",
        ledger.count,
        ledger.supply,
        short(&ledger.config())
    );
}

fn respend(name: &str) {
    let ledger = replay();
    let wallet = Wallet::load(name);
    let spent: Vec<(Note, u32)> = wallet
        .notes
        .iter()
        .filter(|(n, _)| ledger.nullifiers.contains(&n.nullifier(&wallet.key)))
        .copied()
        .collect();
    let &(note, slot) = spent.last().expect("a spent note");
    let tx = Transaction {
        spends: [
            wallet.spend(note, slot),
            Spend::dummy(random_word(), random_word()),
        ],
        outputs: [
            note_for(&wallet.key, note.value, random_word()),
            note_for(&wallet.key, 0, random_word()),
        ],
        mint: false,
    };
    println!(
        "{name} tries to spend its note of {} at slot {slot} again",
        note.value
    );
    println!(
        "the reference refuses it: {:?}",
        tx.check(&ledger).unwrap_err()
    );
    let (ends, streams) = witness_unchecked(&ledger, &tx);
    match prove_streams(&domain(), &ends, streams, &mut rand::rng()) {
        Ok(_) => println!("and yet a proof was made: a bug"),
        Err(e) => println!(
            "and no proof exists: the leaf fails ({})",
            e.to_string().lines().next().unwrap_or("")
        ),
    }
}

/// Lift a transaction of the chain: the zero-knowledge lift verifies its proof in a program of its own, recomputes the
/// app's id from the app's rows, and proves plainly that a valid proof of the app publishes the transaction's word.
fn lift(n: Option<usize>) {
    let chain = chain();
    let n = n.unwrap_or(chain.len().checked_sub(1).expect("a transaction to lift"));
    let leaf = chain
        .get(n)
        .unwrap_or_else(|| panic!("the chain has {} transactions", chain.len()));
    let program = zklift::program();
    println!(
        "the zero-knowledge lift: {} instructions; it verifies transaction {n}'s proof and the app's rows",
        program.code_len()
    );
    let started = Instant::now();
    let lifted = zklift::prove(shieldedapp::app(), &leaf.domain, &leaf.ends, &leaf.proof)
        .expect("the transaction lifts");
    let proving = started.elapsed();
    let started = Instant::now();
    // The verifier's own statement: the app's id, the machine's domain, and the ends it read off the chain.
    lifted
        .verify_for(&shieldedapp::app().id(), &domain(), &leaf.ends)
        .expect("the lift's proof verifies");
    println!(
        "lifted in {:.2} s to a plain proof of {} KB, verified in {:.0} ms",
        proving.as_secs_f64(),
        lifted.proof.len() / 1000,
        started.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "it proves: a valid proof of app {} took the machine from {} to {} (word {})",
        short(&shieldedapp::app().id()),
        short(&leaf.ends.before),
        short(&leaf.ends.after),
        short(&lifted.word)
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["key", name] => key(name),
        ["mint", name] => mint(name),
        ["send", from, to, amount] => send(from, to, amount.parse().expect("an amount")),
        ["balance", name] => balance(name),
        ["chain"] => show_chain(),
        ["respend", name] => respend(name),
        ["lift"] => lift(None),
        ["lift", n] => lift(Some(n.parse().expect("a transaction number"))),
        _ => {
            eprintln!(
                "usage: shielded key|mint|balance|respend <name> | send <from> <to> <amount> | chain | lift [n]"
            );
            std::process::exit(2);
        }
    }
}
