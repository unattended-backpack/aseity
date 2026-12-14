//! The shielded coins app as programs the hub takes (`guests/`): the leaf app under the hub's claim wrapper, the
//! spend's credential under its credential wrapper, and a reserve fact program.
//!
//! A spend is proven once, in zero knowledge, by whoever holds its secrets ([`prove_spend`]): the credential's proof,
//! publishing the standard's outputs (the message's hash, the place, the anchor's expiry and the two tags). It travels
//! as an entry of a posted batch ([`SpendProof::entry`]); the hub's message node verifies the proof, and the leaf
//! that consumes the entry names no claim. An opened transaction reveals a private commitment through the vault
//! ([`prove_opened`]): the app's proof in its claim mode, which the leaf that consumes the reveal names.
//!
//! A leaf consumes one message, and anyone can prove it ([`prove_leaf`]): a batch's marker, an entry of the open
//! batch (applied or refused, either proven), a reveal, or a message through the vault. Anyone holding the leaf's
//! message can check that it ends at the state the message leads to ([`Leaf::verify`]).

use aseity::Entry;
use aseity::posted::Verdict;
use coins::{Word, cell};
use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::{App, ClaimProof, CredentialProof, Ends, HubError, LeafProof, NodeProof};
use isa::{Program, Stats};
use lean_vm_core::StableProver;
use primitives::field::F128;
use shielded::{Ledger, Place, Published, Refusal, Transaction, Unapplied, address, value_cell};
use std::sync::OnceLock;

/// The transaction and what it shares with the leaf.
const TX: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/shielded.py"));

/// The leaf, compiled after the transaction into the app.
const LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/shielded_leaf.py"));

/// The spend's credential, compiled after the transaction alone.
const SPEND: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/shielded_spend.py"));

/// The spend's credential program (`guests/shielded_spend.py`): the program a shielded machine fixes for kind
/// [`shielded::SPEND`].
pub fn spend_program() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::credential(&format!("{TX}\n\n{SPEND}")).expect("the spend's credential compiles"))
}

/// The app's source: the transaction, then the leaf.
fn source() -> &'static str {
    static SOURCE: OnceLock<String> = OnceLock::new();
    SOURCE.get_or_init(|| format!("{TX}\n\n{LEAF}"))
}

/// A fact program about a shielded machine: a note worth at least a floor is held unspent (`guests/reserve.py`),
/// compiled after the shielded guest, whose functions it uses.
const RESERVE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/reserve.py"));

/// The reserve program, compiled as a fact program of the hub.
pub fn reserve() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| {
        App::fact_with_upstream("", &format!("{}\n\n{RESERVE}", source()), &[]).expect("the reserve program compiles as a fact program")
    })
}

/// The place's six cells, as the guests take them: the chain's word, the hub's, the machine's.
fn place_cells(place: &Place) -> Vec<F128> {
    [aseity::posted::number(place.chain), aseity::posted::address(&place.hub), aseity::posted::number(place.machine)]
        .iter()
        .flat_map(word_cells)
        .collect()
}

/// A reserve fact of `ledger`'s configuration, the machine at `place`: the note `spend` names is held there unspent
/// and is worth at least `floor`, for `payload`. The fact, the tag it publishes, and the program's own witness;
/// `None` if the fact does not hold.
pub fn reserve_fact(
    ledger: &Ledger,
    place: &Place,
    spend: &shielded::Spend,
    floor: u128,
    payload: &Word,
) -> Option<(Word, Word, hub::Witness)> {
    let note = &spend.note;
    let held = ledger.commitments.leaf(spend.slot) == note.commitment();
    if !held || note.value < floor {
        return None;
    }
    let mut told = aseity::Hints::default();
    ledger.standard.fresh_tag(&note.tag(&spend.key, place), &mut told)?;
    let tag = shielded::reserve_tag(&spend.key, &note.rho, payload);
    let statement = shielded::reserve_statement(payload, floor, &tag, &place.domain());
    let fact = aseity::fact(&ledger.config(), &statement);
    let [r0, r1] = word_cells(&note.rho);
    let [c0, c1] = word_cells(&note.rcm);
    let mut h = Hints::default();
    h.push("rs_config", config_cells(ledger));
    h.push("as_ledger", ledger.standard.cells().into_iter().map(|e| F128::new(e.c0, e.c1)).collect());
    h.push("sh_place", place_cells(place));
    h.push("sh_key", word_cells(&spend.key).to_vec());
    h.push("sh_note", vec![value(note.value), r0, r1, c0, c1]);
    h.push("sh_slot", vec![number(spend.slot.into())]);
    h.push("sh_cm_path", path_cells(&ledger.commitments.path(spend.slot)));
    h.push("rs_floor", vec![value(floor)]);
    h.push("rs_payload", word_cells(payload).to_vec());
    h.merge(told);
    Some((fact, tag, to_witness(h.0)))
}

/// The rate the leaves and the transactions' proofs are proven at.
pub const LOG_INV_RATE: usize = 1;

/// The app: the guest under the hub's claim wrapper, padded to the hub's bytecode size.
pub fn app() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::with_upstream_claims("", source(), &[]).expect("the shielded guest compiles as an app"))
}

/// The program, for its sizes.
pub fn program() -> &'static Program {
    app().program()
}

/// Named hint streams, as the prover takes them.
pub type Streams = Vec<(String, Vec<Vec<F128>>)>;

fn cell_of(bytes: &[u8]) -> F128 {
    F128::new(u64::from_le_bytes(bytes[..8].try_into().unwrap()), u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
}

fn word_cells(word: &Word) -> [F128; 2] {
    [cell_of(&word[..16]), cell_of(&word[16..])]
}

fn number(n: u64) -> F128 {
    cell_of(&cell(n))
}

/// A value's cell: the low half of its `uint256` word.
fn value(v: u128) -> F128 {
    cell_of(&value_cell(v))
}

fn path_cells(path: &[Word]) -> Vec<F128> {
    path.iter().flat_map(word_cells).collect()
}

#[derive(Default)]
struct Hints(Streams);

impl Hints {
    fn push(&mut self, name: &str, entry: Vec<F128>) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, entries)) => entries.push(entry),
            None => self.0.push((name.to_string(), vec![entry])),
        }
    }

    /// What the standard's guest functions are told, after what this has of the same names.
    fn merge(&mut self, standard: aseity::Hints) {
        for (name, entries) in standard.0 {
            for entry in entries {
                self.push(&name, entry.into_iter().map(|e| F128::new(e.c0, e.c1)).collect());
            }
        }
    }

    /// A stream as the leaf loads it: its chunk count, its length and its chunks.
    fn stream(&mut self, stream: &[u8]) {
        let count = stream.len().div_ceil(coins::CHUNK);
        let power = aseity::gpow(count as u64);
        self.push("sh_chunks", vec![F128::new(power.c0, power.c1)]);
        self.push("sh_length", vec![number(stream.len() as u64)]);
        let mut padded = stream.to_vec();
        padded.resize(count * coins::CHUNK, 0);
        for chunk in padded.chunks(coins::CHUNK) {
            self.push("sh_block", chunk.chunks(16).map(cell_of).collect());
        }
    }
}

/// Streams as the hub's provers take them.
pub fn to_witness(streams: Streams) -> hub::Witness {
    streams
        .into_iter()
        .map(|(name, entries)| {
            let entries = entries.into_iter().map(|e| e.into_iter().map(|x| verifier::E::new(x.c0, x.c1)).collect());
            (name, entries.collect())
        })
        .collect()
}

/// The note ciphertexts as the message's cells after its head: the note's, then the change's.
fn ciphertext_cells(sealed: &shielded::Sealed) -> Vec<F128> {
    sealed.note.chunks(16).chain(sealed.change.chunks(16)).map(cell_of).collect()
}

/// The transaction's hint streams, in the order `sh_transaction` pops them.
fn transaction_hints(tx: &Transaction, h: &mut Hints) {
    let [a0, a1] = word_cells(&tx.anchor);
    let [s0, s1] = word_cells(&aseity::posted::number(tx.slot.into()));
    h.push("sh_anchor", vec![a0, a1, s0, s1]);
    let [t0, t1] = word_cells(&tx.to);
    h.push("sh_pay", vec![t0, t1, value(tx.value)]);
    for s in &tx.spends {
        h.push("sh_key", word_cells(&s.key).to_vec());
        let [r0, r1] = word_cells(&s.note.rho);
        let [c0, c1] = word_cells(&s.note.rcm);
        h.push("sh_note", vec![value(s.note.value), r0, r1, c0, c1]);
        h.push("sh_slot", vec![number(s.slot.into())]);
        h.push("sh_cm_path", path_cells(&s.path));
    }
    for note in &tx.outputs {
        let [o0, o1] = word_cells(&note.owner);
        let [c0, c1] = word_cells(&note.rcm);
        h.push("sh_out", vec![o0, o1, value(note.value), c0, c1]);
    }
    h.push("sh_ct", ciphertext_cells(&tx.sealed));
}

/// A spend's credential: the transaction's outputs and the zero-knowledge proof of the spend's credential program.
#[derive(Clone, Debug)]
pub struct SpendProof {
    pub tx: Transaction,
    pub proof: CredentialProof,
}

impl SpendProof {
    /// The entry the spend travels as.
    pub fn entry(&self) -> aseity::posted::Entry {
        self.tx.entry(&spend_program().id())
    }

    /// Whether the proof is the spend's credential's, of these outputs, and verifies, natively.
    pub fn verify(&self) -> bool {
        self.proof.program == spend_program().id()
            && self.proof.outputs == keccak256::hash(&self.tx.outputs().bytes())
            && self.proof.verify(spend_program())
    }

    /// The message node over the credential: what the hub's batch node takes.
    pub fn node(&self, log_inv_rate: usize) -> Result<(NodeProof, Stats), HubError> {
        hub::prove_message::<StableProver>(spend_program(), &self.proof, self.tx.place.machine, shielded::SPEND, log_inv_rate)
    }
}

/// The spend's credential's hint streams for `tx`.
pub fn spend_streams(tx: &Transaction) -> Streams {
    let mut h = Hints::default();
    h.push("sh_place", place_cells(&tx.place));
    h.push("sh_expiry", word_cells(&aseity::posted::number(tx.expiry)).to_vec());
    transaction_hints(tx, &mut h);
    h.0
}

/// Prove `tx` as a spend's credential, in zero knowledge, with randomness from `rng` (a fresh generator from the
/// operating system for any proof that leaves the machine). Fails if `tx` is not valid.
pub fn prove_spend(tx: &Transaction, rng: &mut impl rand::CryptoRng) -> Result<SpendProof, shielded::Invalid> {
    if tx.deposit != 0 {
        return Err(shielded::Invalid::Unbalanced);
    }
    tx.check()?;
    let proof = prove_credential(&keccak256::hash(&tx.outputs().bytes()), spend_streams(tx), rng)
        .expect("a valid spend proves");
    Ok(SpendProof { tx: *tx, proof })
}

/// The zero-knowledge proof of the spend's credential program told `streams`, publishing outputs whose hash is
/// `outputs`; the prover's refusal if the program fails. For tests that hand it what an honest maker would not.
#[doc(hidden)]
pub fn prove_credential(
    outputs: &Word,
    streams: Streams,
    rng: &mut impl rand::CryptoRng,
) -> Result<CredentialProof, lean_vm_core::cpu::ProveError> {
    let made = CredentialProof { program: spend_program().id(), outputs: *outputs, proof: Vec::new() };
    let mut witness = spend_program().fact_head();
    witness.extend(streams);
    let (proof, _) =
        lean_vm_core::cpu::prove_zk(spend_program().program(), &witness, made.public_input_scalars(), LOG_INV_RATE, rng)?;
    Ok(CredentialProof { proof, ..made })
}

/// An opened transaction's proof: what it published, on the machine of `domain`, opening the private commitment `c`
/// and bringing in `deposit` wei, and the zero-knowledge proof of its claim.
#[derive(Clone, Debug)]
pub struct TxProof {
    pub domain: Word,
    pub published: Published,
    pub proof: ClaimProof,
    pub opens: (Word, u128),
}

impl TxProof {
    /// Whether the proof makes the claim of what was published on this machine, verified natively.
    pub fn verify(&self) -> bool {
        self.proof.claim == self.claim() && self.proof.verify(app())
    }

    /// The claim it makes.
    pub fn claim(&self) -> Word {
        self.published.opened_claim(&self.domain, &self.opens.0, self.opens.1)
    }

    /// The reveal's first stream: the transaction's message.
    pub fn message(&self) -> Vec<u8> {
        self.published.message()
    }
}

/// The opened transaction's proof's hint streams, in the order its claim mode pops them.
pub fn opened_streams(tx: &Transaction, blind: &Word) -> Streams {
    let mut h = Hints::default();
    h.push("sh_place", place_cells(&tx.place));
    let [b0, b1] = word_cells(blind);
    h.push("sh_open", vec![value(tx.deposit), b0, b1]);
    transaction_hints(tx, &mut h);
    h.0
}

/// Prove `tx`, posted through the vault under the private commitment its message's digest and `blind` make, which
/// brings in `tx.deposit` wei: what the poster brings with its reveal. Fails if `tx` is not a valid opened
/// transaction (its second input worth nothing).
pub fn prove_opened(tx: &Transaction, blind: &Word, rng: &mut impl rand::CryptoRng) -> Result<TxProof, shielded::Invalid> {
    tx.check_opened()?;
    let domain = tx.place.domain();
    let published = tx.published();
    let c = published.private_commitment(blind);
    let claim = published.opened_claim(&domain, &c, tx.deposit);
    let proof = prove_claim(&domain, &claim, opened_streams(tx, blind), rng).expect("a valid opened transaction proves");
    Ok(TxProof { domain, published, proof, opens: (c, tx.deposit) })
}

/// The zero-knowledge proof of the app's claim mode told `streams`, claiming `claim`; the prover's refusal if the
/// program fails. For tests that hand it what an honest maker would not.
#[doc(hidden)]
pub fn prove_claim(
    domain: &Word,
    claim: &Word,
    streams: Streams,
    rng: &mut impl rand::CryptoRng,
) -> Result<ClaimProof, lean_vm_core::cpu::ProveError> {
    let made = ClaimProof { program: app().id(), claim: *claim, proof: Vec::new() };
    let mut witness = app().claim_head(domain);
    witness.extend(streams);
    let (proof, _) =
        lean_vm_core::cpu::prove_zk(app().program(), &witness, made.public_input_scalars(), LOG_INV_RATE, rng)?;
    Ok(ClaimProof { proof, ..made })
}

/// A message as a leaf consumes it. A reveal holds its transaction's published message inline: a leaf takes one
/// message at a time, so the size is no cost.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A message staged whole: its two streams.
    Whole { first: Vec<u8>, second: Vec<u8> },
    /// A message posted through the machine's vault from `origin`, bringing `value` wei.
    Queued { first: Vec<u8>, second: Vec<u8>, origin: Word, value: Word },
    /// The reveal of a private commitment posted through the vault, an opened transaction's message: it claims the
    /// escrow's entry `index`, open under `c`, whose wei goes into the transaction's balance.
    Revealed { c: Word, index: u64, published: Published },
    /// A batch's marker for this machine.
    Marker { batch: Word, e_m: Word, time: u64, verdict: Verdict },
    /// An entry of the open batch.
    Entry(aseity::posted::Entry),
}

impl Message {
    /// Consume it as the leaf does: the claim the leaf names. A reveal that does not apply is one no leaf consumes.
    pub fn consume(&self, ledger: &mut Ledger, domain: &Word) -> Result<Option<Word>, Refusal> {
        match self {
            Message::Revealed { c, index, published } => {
                let deposit = ledger.open(c, *index, published, &mut aseity::Hints::default())?;
                Ok(Some(published.opened_claim(domain, c, deposit)))
            }
            Message::Marker { batch, e_m, time, verdict } => {
                ledger.take_marker(batch, e_m, *time, *verdict, &mut aseity::Hints::default());
                Ok(None)
            }
            Message::Entry(entry) => {
                ledger.take_entry(entry, &mut aseity::Hints::default());
                Ok(None)
            }
            Message::Whole { first, second } => {
                ledger.take(domain, Entry::Whole, first, second);
                Ok(None)
            }
            Message::Queued { first, second, origin, value } => {
                ledger.take(domain, Entry::Queued { origin: *origin, value: *value }, first, second);
                Ok(None)
            }
        }
    }
}

fn config_cells(ledger: &Ledger) -> Vec<F128> {
    let mut cells = word_cells(&ledger.commitments.root()).to_vec();
    cells.push(number(ledger.count));
    cells.extend(word_cells(&ledger.history.root()));
    cells.push(number(ledger.records.len() as u64));
    cells
}

/// The leaf's hint streams for consuming `message` against `ledger`, the ends it proves and the claim it names.
/// A reveal that does not apply is refused.
pub fn leaf_witness(
    ledger: &Ledger,
    message: &Message,
    domain: &Word,
) -> Result<(Ends, Option<Word>, Streams), Refusal> {
    let mut after = ledger.clone();
    let claim = message.consume(&mut after, domain)?;
    let ends = Ends::of(&ledger.app(), &ledger.standard, &after.app(), &after.standard);
    Ok((ends, claim, leaf_streams_on(ledger, message, domain)))
}

/// The leaf's hint streams for `message` against `ledger`, whether or not it applies: what a cheating prover would
/// tell the leaf.
#[doc(hidden)]
pub fn leaf_streams(ledger: &Ledger, message: &Message) -> Streams {
    leaf_streams_on(ledger, message, &[0; 32])
}

/// [`leaf_streams`] on the machine of `domain`, which a deposit's note depends on.
#[doc(hidden)]
pub fn leaf_streams_on(ledger: &Ledger, message: &Message, domain: &Word) -> Streams {
    let mut h = Hints::default();
    h.push("sh_config", config_cells(ledger));
    h.push("as_ledger", ledger.standard.cells().into_iter().map(|e| F128::new(e.c0, e.c1)).collect());
    let mut after = ledger.clone();
    let mut told = aseity::Hints::default();
    let what = match message {
        Message::Whole { .. } | Message::Queued { .. } => 0,
        Message::Revealed { .. } => 1,
        Message::Marker { .. } => 2,
        Message::Entry(_) => 3,
    };
    h.push("sh_what", vec![number(what)]);
    match message {
        Message::Whole { first, second } | Message::Queued { first, second, .. } => {
            let entry = match message {
                Message::Queued { origin, value, .. } => Entry::Queued { origin: *origin, value: *value },
                _ => Entry::Whole,
            };
            h.stream(first);
            h.push("sh_second", word_cells(&coins::flat(second)).to_vec());
            let taken = after.standard.take(&entry, &coins::flat(first), &coins::flat(second), &mut told);
            let small = taken.value[..16] == [0; 16];
            if taken.paid && first.len() == shielded::DEPOSIT_BYTES && small && ledger.count + 2 < shielded::CAPACITY {
                let value = u128::from_be_bytes(taken.value[16..].try_into().unwrap());
                let rho = shielded::deposit_rho(domain, &ledger.standard.inbox);
                let cm = shielded::note_commitment(&first[..].try_into().unwrap(), value, &rho);
                make_hints(ledger, &[cm, shielded::ZERO], &mut h);
            } else {
                after.standard.wei(&coins::flat(first), &coins::flat(second), second, &taken, taken.paid, &mut told);
            }
        }
        Message::Revealed { c, index, published } => {
            let bytes = published.message();
            h.stream(&bytes);
            h.push("sh_open_c", word_cells(c).to_vec());
            after.standard.reveal(&coins::flat(&bytes), c, *index, &mut told);
            h.push("sh_hist_path", path_cells(&ledger.history.path(published.slot)));
            let expiry = ledger.records.get(published.slot as usize).map_or(0, |r| r.1);
            h.push("sh_hist_expiry", vec![number(expiry)]);
            for tag in &published.tags {
                if after.standard.tags.contains(tag) {
                    break;
                }
                after.standard.spend_tag(tag, &mut told);
            }
            make_hints(ledger, &published.commitments, &mut h);
            after.standard.exit(published.value != 0, &published.to, &aseity::number(published.value), &mut told);
        }
        Message::Marker { batch, e_m, time, verdict } => {
            after.take_marker(batch, e_m, *time, *verdict, &mut told);
        }
        Message::Entry(entry) => {
            let consumed = after.take_entry(entry, &mut told);
            h.push("sh_outcome", vec![number(consumed.applied.is_some() as u64)]);
            if let Some(published) = &consumed.applied {
                h.push("sh_hist_path", path_cells(&ledger.history.path(published.slot)));
                make_hints(ledger, &published.commitments, &mut h);
            } else if let Some(why) = consumed.unapplied {
                let power = aseity::gpow(why.number());
                h.push("sh_reason", vec![F128::new(power.c0, power.c1)]);
                match why {
                    Unapplied::History => {
                        let published = Published::from_message(&entry.payload).unwrap();
                        let expiry = aseity::posted::Outputs::read(&entry.outputs).unwrap().expiry;
                        let other = ledger.history.leaf(published.slot);
                        h.push("sh_hist_other", word_cells(&other).to_vec());
                        h.push("sh_hist_path", path_cells(&ledger.history.path(published.slot)));
                        let expected = shielded::history_leaf(&published.anchor, expiry);
                        differ(word_cells(&other), word_cells(&expected), &mut h);
                    }
                    Unapplied::Exit => {
                        let published = Published::from_message(&entry.payload).unwrap();
                        let mut standard = ledger.standard.clone();
                        standard.exit(true, &published.to, &aseity::number(published.value), &mut told);
                    }
                    Unapplied::Kind | Unapplied::Length | Unapplied::Slot | Unapplied::Full => {}
                }
            }
            if consumed.standard.closed {
                h.push("sh_hist_append", path_cells(&ledger.history.path(ledger.records.len() as u32)));
            }
        }
    }
    h.merge(told);
    h.0
}

/// The siblings two commitments take in the next two slots of `ledger`'s tree (`sh_make_two`).
fn make_hints(ledger: &Ledger, commitments: &[Word; 2], h: &mut Hints) {
    let mut tree = ledger.commitments.clone();
    for (i, cm) in commitments.iter().enumerate() {
        let slot = (ledger.count + i as u64) as u32;
        h.push("sh_cm_path", path_cells(&tree.path(slot)));
        tree.set(slot, *cm);
    }
}

/// Which of two words' cells differs, and the inverse of the difference there (`sh_differ`).
fn differ(a: [F128; 2], b: [F128; 2], h: &mut Hints) {
    let which = (a[0] == b[0]) as usize;
    let d = a[which] + b[which];
    h.push("sh_differ", vec![number(which as u64), if d == F128::ZERO { F128::ZERO } else { d.inv() }]);
}

/// A proven leaf: the message it consumes and its plain proof.
#[derive(Clone, Debug)]
pub struct Leaf {
    pub message: Message,
    pub proof: LeafProof,
}

/// Prove a leaf consuming `message` against `ledger` on the machine of `domain`. A reveal that does not apply is
/// refused.
pub fn prove_leaf(ledger: &Ledger, message: &Message, domain: &Word) -> Result<(Leaf, Stats), Refusal> {
    let (ends, claim, streams) = leaf_witness(ledger, message, domain)?;
    let (proof, stats) = app()
        .prove_claim_leaf::<StableProver>(domain, ends, claim, to_witness(streams), LOG_INV_RATE)
        .expect("a leaf of a message that applies proves");
    Ok((Leaf { message: message.clone(), proof }, stats))
}

/// Why a leaf is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The leaf is not against the ledger's configuration.
    Stale,
    /// Its message does not apply.
    Refusal(Refusal),
    /// Its message leads elsewhere than it proves, or it names another claim.
    Mismatch,
    /// The proof does not verify.
    Proof,
}

impl Leaf {
    /// Check the leaf against `ledger` as an observer does, and apply it: that it starts at the ledger's
    /// configuration, that its message ends at the configuration it proves and names the claim it names, and the
    /// proof, natively.
    pub fn verify(&self, ledger: &mut Ledger) -> Result<(), Refused> {
        if self.proof.ends.before != ledger.config() {
            return Err(Refused::Stale);
        }
        let mut after = ledger.clone();
        let claim = self.message.consume(&mut after, &self.proof.domain).map_err(Refused::Refusal)?;
        if after.config() != self.proof.ends.after || after.inbox() != self.proof.ends.inbox || claim != self.proof.claim
        {
            return Err(Refused::Mismatch);
        }
        if !self.proof.verify(app()) {
            return Err(Refused::Proof);
        }
        *ledger = after;
        Ok(())
    }
}

/// Lift a leaf: beside the transaction's proof if it names a claim, plainly if it passes a message.
pub fn lift(leaf: &Leaf, tx: Option<&TxProof>, log_inv_rate: usize) -> Result<(NodeProof, Stats), HubError> {
    match (&leaf.proof.claim, tx) {
        (Some(_), Some(tx)) => hub::prove_claim_lift::<StableProver>(app(), &leaf.proof, &tx.proof, log_inv_rate),
        (Some(_), None) => Err(HubError::InvalidInput("a leaf that names a claim lifts beside its proof")),
        (None, _) => hub::prove_lift::<StableProver>(app(), &leaf.proof, log_inv_rate),
    }
}

/// A note to make for `key`'s holder, its commitment hidden by `rcm`.
pub fn output_for(key: &shielded::SpendingKey, value: u128, rcm: Word) -> shielded::Output {
    shielded::Output { owner: address(key), value, rcm }
}

/// The scalars a word is as a public input, for tests.
#[doc(hidden)]
pub fn word_scalars(word: &Word) -> [F128; 2] {
    hash_to_scalars::<F128>(word)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_programs_compile() {
        hub::unified_guest();
        println!("app: {} pages", super::app().pages());
        println!("spend: {} instructions", super::spend_program().program().code_len());
        println!("reserve: {} instructions", super::reserve().program().code_len());
    }
}
