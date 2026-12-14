//! A shielded coins machine on this computer: wallets that deposit, send and withdraw wei as notes, each transaction proven in zero
//! knowledge by its sender and applied by a leaf anyone can prove, and a chain log that an observer replays,
//! verifying every proof.
//!
//! State lives in a directory (`SHIELDED_DIR`, default `./shielded-demo`): `chain` holds one consumed message a line
//! as an observer receives it (the ends, the message, the leaf's proof, and for a transaction its own proof), and
//! `wallets/<name>` a wallet's spending key and the notes it was given. Notes are handed to their owner's wallet file
//! directly: there is no note encryption yet, so a recipient on another computer would be told the note out of band.
//!
//!     shielded key <name>                  a wallet, and its address
//!     shielded deposit <name> <wei>        deposit wei to the wallet, posted as its vault posts it from L1
//!     shielded send <from> <to> <wei>      send from one wallet to another, the change back
//!     shielded withdraw <name> <wei> <to>  pay wei out of the wallet to an L1 account (20 bytes, hex)
//!     shielded balance <name>              the wallet's unspent notes
//!     shielded chain                       what an observer sees, every proof verified
//!     shielded junk <text>                 a message posted whole: the machine passes it
//!     shielded respend <name>              try to spend the wallet's last spent note again
//!     shielded lift [n]                    lift entry n (the last by default) in the hub's join

use rand::Rng;
use shielded::{Ledger, Note, Published, Spend, SpendingKey, Transaction, Word, address, deposit_rho, inner};
use shieldedapp::{Leaf, Message, TxProof, app, leaf_streams, output_for, prove_leaf, prove_transaction, to_witness};
use std::path::PathBuf;
use std::time::Instant;

const DOMAIN_TAG: &[u8] = b"shielded coins, a demo machine on one computer";
/// The L1 account the demo's deposits stand in as posted from.
const DEPOSITOR: [u8; 20] = [0xde; 20];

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
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn word(text: &str) -> Word {
    unhex(text).try_into().expect("32 bytes")
}

/// A `uint256` word as the number of wei it is, if below 2^128.
fn replica_wei(word: &Word) -> String {
    if word[..16] != [0; 16] {
        return format!("0x{}", hex(word));
    }
    u128::from_be_bytes(word[16..].try_into().unwrap()).to_string()
}

fn short(w: &Word) -> String {
    format!("{}..", &hex(w)[..12])
}

fn random_word() -> Word {
    rand::rng().random()
}

// ---------------------------------------------------------------- the chain

/// A settled leaf as an observer receives it: the message it consumed, the leaf's proof and, for a transaction, the
/// transaction's own proof, which the hub's claim lift verifies beside the leaf.
struct Entry {
    leaf: Leaf,
    tx: Option<TxProof>,
}

fn encode(entry: &Entry) -> String {
    let ends = &entry.leaf.proof.ends;
    let head = [hex(&ends.before), hex(&ends.after), hex(&ends.inbox)].join(" ");
    match (&entry.leaf.message, &entry.tx) {
        (Message::Witnessed(published), Some(tx)) => {
            format!("tx {head} {} {} {}", hex(&published.message()), hex(&entry.leaf.proof.proof), hex(&tx.proof.proof))
        }
        (Message::Whole { first, second }, None) => {
            format!("whole {head} {}- {}- {}", hex(first), hex(second), hex(&entry.leaf.proof.proof))
        }
        (Message::Queued { first, second, origin, value }, None) => format!(
            "queued {head} {}- {}- {}",
            hex(first),
            hex(second),
            hex(&entry.leaf.proof.proof) + " " + &hex(origin) + " " + &hex(value)
        ),
        _ => unreachable!("a transaction travels with its proof"),
    }
}

fn decode(line: &str) -> Entry {
    let f: Vec<&str> = line.split(' ').collect();
    let ends = hub::Ends { before: word(f[1]), after: word(f[2]), inbox: word(f[3]) };
    let stream = |text: &str| unhex(text.trim_end_matches('-'));
    let (message, claim, tx) = if f[0] == "tx" {
        let published = Published::from_message(&unhex(f[4])).expect("a transaction's message");
        let claim = published.claim(&domain());
        let proof = hub::ClaimProof { program: app().id(), claim, proof: unhex(f[6]) };
        (Message::Witnessed(published), Some(claim), Some(TxProof { domain: domain(), published, proof, opens: None }))
    } else if f[0] == "queued" {
        let (first, second, origin, value) = (stream(f[4]), stream(f[5]), word(f[7]), word(f[8]));
        (Message::Queued { first, second, origin, value }, None, None)
    } else {
        (Message::Whole { first: stream(f[4]), second: stream(f[5]) }, None, None)
    };
    let proof_at = if f[0] == "tx" { 5 } else { 6 };
    let proof = hub::LeafProof { program: app().id(), domain: domain(), ends, claim, proof: unhex(f[proof_at]) };
    Entry { leaf: Leaf { message, proof }, tx }
}

fn chain() -> Vec<Entry> {
    std::fs::read_to_string(dir().join("chain")).unwrap_or_default().lines().map(decode).collect()
}

/// Check an entry as an observer does, and apply it: the leaf against the state, and a transaction's proof.
fn check(entry: &Entry, ledger: &mut Ledger) -> Result<(), String> {
    if let Some(tx) = &entry.tx {
        if !tx.verify() {
            return Err("the transaction's proof does not verify".into());
        }
    }
    entry.leaf.verify(ledger).map_err(|e| format!("{e:?}"))
}

/// The state the chain leads to, each proof verified on the way.
fn replay() -> Ledger {
    let mut ledger = Ledger::default();
    for (i, entry) in chain().iter().enumerate() {
        check(entry, &mut ledger).unwrap_or_else(|e| panic!("entry {i} is refused: {e}"));
    }
    ledger
}

fn append(entry: &Entry) {
    use std::io::Write;
    let mut file =
        std::fs::OpenOptions::new().create(true).append(true).open(dir().join("chain")).expect("open the chain");
    writeln!(file, "{}", encode(entry)).expect("write the chain");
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
        let wallet = Self { name: name.into(), key: random_word(), notes: vec![] };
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
                let note =
                    Note { owner: address(&key), value: f[0].parse().unwrap(), rho: word(f[1]), rcm: word(f[2]) };
                (note, f[3].parse().unwrap())
            })
            .collect();
        Self { name: name.into(), key, notes }
    }

    fn save(&self) {
        let mut text = format!("{}\n", hex(&self.key));
        for (note, slot) in &self.notes {
            text += &format!("{} {} {} {}\n", note.value, hex(&note.rho), hex(&note.rcm), slot);
        }
        std::fs::write(Self::path(&self.name), text).expect("write the wallet");
    }

    fn unspent(&self, ledger: &Ledger) -> Vec<(Note, u32)> {
        let spent = |n: &Note| ledger.nullifiers.contains(&n.nullifier(&self.key));
        self.notes.iter().filter(|(n, _)| n.value > 0 && !spent(n)).copied().collect()
    }

    fn spend(&self, note: Note, slot: u32, ledger: &Ledger) -> Spend {
        Spend::at(note, self.key, slot, &ledger.commitments)
    }
}

// ---------------------------------------------------------------- commands

/// Note ciphertexts for this demo, which hands each note to its wallet directly: random bytes, as long as real ones
/// (`crates/shieldedwallet` encrypts).
fn sealed() -> shielded::Sealed {
    let mut sealed =
        shielded::Sealed { note: [0; shielded::NOTE_CIPHERTEXT], change: [0; shielded::CHANGE_CIPHERTEXT] };
    rand::Rng::fill(&mut rand::rng(), &mut sealed.note[..]);
    rand::Rng::fill(&mut rand::rng(), &mut sealed.change[..]);
    sealed
}

/// Prove `tx` as its sender, apply it in a leaf as anyone may, verify both as an observer would, append it, and
/// hand its two notes to their wallets.
fn submit(ledger: &Ledger, tx: &Transaction, owners: [&mut Wallet; 2]) {
    let started = Instant::now();
    let proof = prove_transaction(tx, &domain(), &mut rand::rng()).expect("a valid transaction");
    let proving = started.elapsed();
    let started = Instant::now();
    let (leaf, _) = prove_leaf(ledger, &Message::Witnessed(proof.published), &domain()).expect("it applies");
    let leafing = started.elapsed();
    let entry = Entry { leaf, tx: Some(proof) };
    let started = Instant::now();
    check(&entry, &mut ledger.clone()).expect("our own proofs verify");
    let verifying = started.elapsed();
    append(&entry);
    for (i, owner) in owners.into_iter().enumerate() {
        if tx.outputs[i].value > 0 {
            owner.notes.push((tx.outputs[i], (ledger.count + i as u64) as u32));
            owner.save();
        }
    }
    let tx_proof = entry.tx.as_ref().unwrap();
    println!(
        "proven in zero knowledge in {:.2} s, {} KB; applied by a leaf in {:.2} s; both verified in {:.0} ms",
        proving.as_secs_f64(),
        tx_proof.proof.proof.len() / 1000,
        leafing.as_secs_f64(),
        verifying.as_secs_f64() * 1000.0
    );
    let published = tx.published();
    println!(
        "published: anchor {}, nullifiers {} {}, commitments {} {}, paid out {} to {}",
        short(&published.anchor),
        short(&published.nullifiers[0]),
        short(&published.nullifiers[1]),
        short(&published.commitments[0]),
        short(&published.commitments[1]),
        published.value,
        hex(&published.to[12..])
    );
}

fn key(name: &str) {
    let wallet = Wallet::create(name);
    println!("{name}: address {}", hex(&address(&wallet.key)));
}

fn deposit(name: &str, wei: u128) {
    let ledger = replay();
    let mut wallet = Wallet::load(name);
    let rcm = random_word();
    let note = Note { owner: address(&wallet.key), value: wei, rho: deposit_rho(&domain(), &ledger.accumulator()), rcm };
    let message = Message::Queued {
        first: inner(&note.owner, &rcm).to_vec(),
        second: vec![],
        origin: aseity::address(&DEPOSITOR),
        value: aseity::number(wei),
    };
    let (leaf, _) = prove_leaf(&ledger, &message, &domain()).expect("a deposit is consumed");
    let entry = Entry { leaf, tx: None };
    let mut after = ledger.clone();
    check(&entry, &mut after).expect("our own proof verifies");
    append(&entry);
    assert_eq!(after.commitments.leaf(ledger.count as u32), note.commitment(), "the deposit made the wallet's note");
    wallet.notes.push((note, ledger.count as u32));
    wallet.save();
    println!("{name} deposits {wei} wei: its note is public in value and hidden in owner");
}

/// The two largest notes of `wallet` that cover `amount`, as spends, and what they hold.
fn cover(wallet: &Wallet, ledger: &Ledger, amount: u128) -> ([Spend; 2], u128) {
    let mut notes = wallet.unspent(ledger);
    notes.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
    notes.truncate(2);
    let have: u128 = notes.iter().map(|(n, _)| n.value).sum();
    assert!(have >= amount, "{}'s two largest notes hold {have}, less than {amount}", wallet.name);
    let mut spends = notes.iter().map(|&(n, slot)| wallet.spend(n, slot, ledger));
    let first = spends.next().expect("a note");
    let second = spends.next().unwrap_or_else(|| Spend::dummy(random_word(), random_word()));
    ([first, second], have)
}

fn withdraw(name: &str, amount: u128, to: &str) {
    let ledger = replay();
    let mut wallet = Wallet::load(name);
    let to: [u8; 20] = unhex(to.trim_start_matches("0x")).try_into().expect("an account is 20 bytes");
    let (spends, have) = cover(&wallet, &ledger, amount);
    let tx = Transaction::paying(
        ledger.root(),
        spends,
        [output_for(&wallet.key, have - amount, random_word()), output_for(&wallet.key, 0, random_word())],
        &to,
        amount,
        sealed(),
    );
    println!("{name} pays {amount} wei out to {}, {} back as change", hex(&to), have - amount);
    let mut nobody = Wallet { name: String::new(), key: [0; 32], notes: vec![] };
    submit(&ledger, &tx, [&mut wallet, &mut nobody]);
}

fn send(from: &str, to: &str, amount: u128) {
    let ledger = replay();
    let mut sender = Wallet::load(from);
    let mut recipient = Wallet::load(to);
    // Two notes at most: the largest that cover the amount.
    let (spends, have) = cover(&sender, &ledger, amount);
    let tx = Transaction::new(
        ledger.root(),
        spends,
        [output_for(&recipient.key, amount, random_word()), output_for(&sender.key, have - amount, random_word())],
        sealed(),
    );
    println!("{from} sends {amount} to {to}, {} back as change", have - amount);
    submit(&ledger, &tx, [&mut recipient, &mut sender]);
}

fn balance(name: &str) {
    let ledger = replay();
    let wallet = Wallet::load(name);
    let notes = wallet.unspent(&ledger);
    println!("{name}: {} wei in {} notes", notes.iter().map(|(n, _)| n.value).sum::<u128>(), notes.len());
    for (note, slot) in notes {
        println!("  {:>6} at slot {slot}", note.value);
    }
}

fn junk(text: &str) {
    let ledger = replay();
    let message = Message::Whole { first: text.as_bytes().to_vec(), second: vec![] };
    let (leaf, _) = prove_leaf(&ledger, &message, &domain()).expect("a whole message passes");
    let entry = Entry { leaf, tx: None };
    check(&entry, &mut ledger.clone()).expect("our own proof verifies");
    append(&entry);
    println!("a message of {} bytes posted whole: the machine passes it, and nothing but its inbox moves", text.len());
}

fn show_chain() {
    let mut ledger = Ledger::default();
    println!("what an observer sees: per transaction, an anchor, two nullifiers, two commitments, what it pays out");
    for (i, entry) in chain().iter().enumerate() {
        let started = Instant::now();
        let verdict = check(entry, &mut ledger);
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        match (&entry.leaf.message, verdict) {
            (Message::Witnessed(p), Ok(())) => println!(
                "{i:>3}  {}  anchor {}  nf {} {}  cm {} {}  verified in {elapsed:.0} ms",
                if p.value != 0 { format!("pays {}", p.value) } else { "    ".to_string() },
                short(&p.anchor),
                short(&p.nullifiers[0]),
                short(&p.nullifiers[1]),
                short(&p.commitments[0]),
                short(&p.commitments[1]),
            ),
            (Message::Whole { first, second }, Ok(())) => {
                println!(
                    "{i:>3}  pass  a whole message of {} bytes  verified in {elapsed:.0} ms",
                    first.len() + second.len()
                )
            }
            (Message::Queued { value, .. }, Ok(())) => {
                println!("{i:>3}  deposit of {} wei  verified in {elapsed:.0} ms", replica_wei(value))
            }
            (Message::Revealed { c, .. }, Ok(())) => {
                println!("{i:>3}  revealed: a transaction through the vault, claiming {}  verified in {elapsed:.0} ms", short(c))
            }
            (Message::Fact { word, .. }, Ok(())) => {
                println!("{i:>3}  fact entry of word {}  verified in {elapsed:.0} ms", short(word))
            }
            (_, Err(e)) => println!("{i:>3}  REFUSED: {e}"),
        }
    }
    println!(
        "state: {} commitment slots, {} wei held, {} exits, config {}",
        ledger.count,
        replica_wei(&ledger.held()),
        ledger.standard.outbox.exits(),
        short(&ledger.config())
    );
    if let Some(tx) = chain().iter().find_map(|entry| entry.tx.as_ref()) {
        // What a transaction's proof announces in the clear: the same for every transaction.
        let sizes: Vec<u64> =
            (0..8).map(|k| u64::from_le_bytes(tx.proof.proof[16 * k..16 * k + 8].try_into().unwrap())).collect();
        println!("a transaction's sizes in the clear (memory log, six tables' rows, rate): {sizes:?}");
    }
}

fn respend(name: &str) {
    let ledger = replay();
    let wallet = Wallet::load(name);
    let spent: Vec<(Note, u32)> =
        wallet.notes.iter().filter(|(n, _)| ledger.nullifiers.contains(&n.nullifier(&wallet.key))).copied().collect();
    let &(note, slot) = spent.last().expect("a spent note");
    let tx = Transaction::new(
        ledger.root(),
        [wallet.spend(note, slot, &ledger), Spend::dummy(random_word(), random_word())],
        [output_for(&wallet.key, note.value, random_word()), output_for(&wallet.key, 0, random_word())],
        sealed(),
    );
    println!("{name} tries to spend its note of {} at slot {slot} again", note.value);
    // The transaction itself is valid: its proof can be made, for the note was in the tree.
    let proof = prove_transaction(&tx, &domain(), &mut rand::rng()).expect("its proof is made");
    println!("its proof is made ({} KB): the note was in the tree under the anchor", proof.proof.proof.len() / 1000);
    println!("the state refuses it: {:?}", ledger.check(&proof.published).unwrap_err());
    let published = proof.published;
    let ends = hub::Ends::of(&ledger.app(), &ledger.standard, &ledger.app(), &ledger.standard);
    let streams = leaf_streams(&ledger, &Message::Witnessed(published));
    match app().claim_leaf_refusal::<lean_vm_core::StableProver>(
        &domain(),
        ends,
        Some(published.claim(&domain())),
        to_witness(streams),
    ) {
        None => println!("and yet a leaf was made: a bug"),
        Some(e) => {
            println!("and no leaf consumes it: the leaf fails ({})", e.lines().next().unwrap_or(""))
        }
    }
}

/// Lift an entry of the chain in the hub's join: a transaction's leaf beside its proof, in the claim lift, which
/// verifies both and recomputes the app's id from the app's rows; a passed message's leaf plainly. The node is what a
/// settlement's root is built from.
fn lift(n: Option<usize>) {
    let chain = chain();
    let n = n.unwrap_or(chain.len().checked_sub(1).expect("an entry to lift"));
    let entry = chain.get(n).unwrap_or_else(|| panic!("the chain has {} entries", chain.len()));
    let join = hub::unified_guest();
    let how = if entry.tx.is_some() {
        "its claim lift verifies the leaf and the transaction's proof"
    } else {
        "its lift verifies the leaf"
    };
    println!("the hub's join: {} instructions; {how}", join.code_len());
    let started = Instant::now();
    let (node, _) = shieldedapp::lift(&entry.leaf, entry.tx.as_ref(), 1).expect("the entry lifts");
    let proving = started.elapsed();
    let started = Instant::now();
    assert!(node.verify(), "the node verifies");
    let ends = entry.leaf.proof.ends;
    assert_eq!(node.claim, hub::Claim::One { program: app().id(), domain: domain(), ends });
    println!(
        "lifted in {:.2} s to a plain proof of {} KB, verified in {:.0} ms",
        proving.as_secs_f64(),
        node.proof.len() / 1000,
        started.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "it proves: app {} took the machine from {} to {} (word {})",
        short(&app().id()),
        short(&ends.before),
        short(&ends.after),
        short(&node.claim.word())
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["key", name] => key(name),
        ["deposit", name, wei] => deposit(name, wei.parse().expect("an amount of wei")),
        ["send", from, to, amount] => send(from, to, amount.parse().expect("an amount of wei")),
        ["withdraw", name, wei, to] => withdraw(name, wei.parse().expect("an amount of wei"), to),
        ["balance", name] => balance(name),
        ["chain"] => show_chain(),
        ["junk", text] => junk(text),
        ["respend", name] => respend(name),
        ["lift"] => lift(None),
        ["lift", n] => lift(Some(n.parse().expect("a transaction number"))),
        _ => {
            eprintln!(
                "usage: shielded key|balance|respend <name> | deposit <name> <wei> | send <from> <to> <wei> | withdraw <name> <wei> <to> | junk <text> | chain | lift [n]"
            );
            std::process::exit(2);
        }
    }
}
