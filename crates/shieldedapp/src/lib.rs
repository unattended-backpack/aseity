//! The shielded coins app as a program the hub lifts (`guests/shielded.py`), under the hub's claim wrapper.
//!
//! A transaction is proven once, in zero knowledge, by whoever holds its secrets ([`prove_transaction`]): the proof
//! of the app in its claim mode, claiming the machine's domain and what the transaction publishes. It travels as a
//! witnessed message: its published data ([`shielded::Published::message`]) is the message's first stream, and the
//! proof its witness, which the hub's contract never sees.
//!
//! A leaf consumes one message, and anyone can prove it ([`prove_leaf`]): a witnessed transaction's message, which
//! it applies and whose claim it names, or a message posted or staged whole, which deposits the wei it brings, pays
//! it back, or changes nothing but the inbox. The hub lifts a leaf that names a claim
//! with its claim lift, beside the transaction's proof ([`lift`]); a leaf that passes a message lifts plainly.
//! Anyone holding the leaf's message can check that it ends at the state the message leads to ([`Leaf::verify`]).

use coins::{Word, cell};
use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::{App, ClaimProof, Ends, HubError, LeafProof, NodeProof};
use isa::{Program, Stats};
use lean_vm_core::StableProver;
use primitives::field::F128;
use aseity::Entry;
use shielded::{Ledger, Published, Refusal, Transaction, Unapplied, address, value_cell};
use std::sync::OnceLock;

/// The transaction and what it shares with the leaf.
const TX: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/shielded.py"));

/// The leaf, compiled after the transaction into the app.
const LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/shielded_leaf.py"));

/// The payment fact program, compiled after the transaction alone.
const FACT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/shielded_fact.py"));

/// The payment fact program (`guests/shielded_fact.py`): a transaction stated as a fact of the hub, which the hub's
/// fact node verifies once whatever the machine does meanwhile.
pub fn fact_program() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| {
        App::fact_with_upstream("", &format!("{TX}\n\n{FACT}"), &[]).expect("the payment fact program compiles")
    })
}

/// The app's source: the transaction, with the payment fact program's id set, then the leaf.
fn source() -> &'static str {
    static SOURCE: OnceLock<String> = OnceLock::new();
    SOURCE.get_or_init(|| {
        let id = fact_program().id();
        let cell = |half: &[u8]| u128::from_le_bytes(half.try_into().unwrap());
        let tx = TX
            .replacen("SH_FACT_P0 = 0\n", &format!("SH_FACT_P0 = {}\n", cell(&id[..16])), 1)
            .replacen("SH_FACT_P1 = 0\n", &format!("SH_FACT_P1 = {}\n", cell(&id[16..])), 1);
        assert!(tx != TX || id == [0; 32], "the transaction's source names the fact program's id");
        format!("{tx}\n\n{LEAF}")
    })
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

/// A reserve fact of `ledger`'s configuration: the note `spend` names is held there unspent and is worth at least
/// `floor`, for `payload`. The fact, the tag it publishes, and the program's own witness; `None` if the fact does
/// not hold.
pub fn reserve_fact(
    ledger: &Ledger,
    spend: &shielded::Spend,
    floor: u128,
    payload: &Word,
) -> Option<(Word, Word, hub::Witness)> {
    let note = &spend.note;
    let held = ledger.commitments.leaf(spend.slot) == note.commitment();
    let nullifier = note.nullifier(&spend.key);
    if !held || ledger.nullifiers.contains(&nullifier) || note.value < floor {
        return None;
    }
    let tag = shielded::reserve_tag(&spend.key, &note.rho, payload);
    let fact = aseity::fact(&ledger.config(), &shielded::reserve_statement(payload, floor, &tag));
    let low_slot = ledger.nullifiers.low(&nullifier);
    let low = ledger.nullifiers.leaves[&low_slot];
    let [r0, r1] = word_cells(&note.rho);
    let [c0, c1] = word_cells(&note.rcm);
    let entries: Vec<(&str, Vec<F128>)> = vec![
        ("rs_config", config_cells(ledger)),
        ("sh_key", word_cells(&spend.key).to_vec()),
        ("sh_note", vec![value(note.value), r0, r1, c0, c1]),
        ("sh_slot", vec![number(spend.slot.into())]),
        ("sh_cm_path", path_cells(&ledger.commitments.path(spend.slot))),
        ("sh_low", [&low.value, &low.next].into_iter().flat_map(word_cells).collect()),
        ("sh_low_slot", vec![number(low_slot.into())]),
        ("sh_low_path", path_cells(&ledger.nullifiers.tree.path(low_slot))),
        ("rs_floor", vec![value(floor)]),
        ("rs_payload", word_cells(payload).to_vec()),
    ];
    let mut witness: hub::Witness = entries
        .into_iter()
        .map(|(name, cells)| (name.to_string(), vec![cells.into_iter().map(|c| verifier::E::new(c.c0, c.c1)).collect()]))
        .collect();
    witness.push(("as_ledger".to_string(), vec![ledger.standard.cells()]));
    Some((fact, tag, witness))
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

/// The note ciphertexts as the message's cells after its first eleven: the note's, then the change's.
fn ciphertext_cells(sealed: &shielded::Sealed) -> Vec<F128> {
    sealed.note.chunks(16).chain(sealed.change.chunks(16)).map(cell_of).collect()
}

/// The transaction's proof's hint streams, in the order its claim mode pops them.
pub fn proof_streams(tx: &Transaction, blind: Option<Word>) -> Streams {
    let mut h = Hints::default();
    h.push("sh_anchor", word_cells(&tx.anchor).to_vec());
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
    let [b0, b1] = word_cells(&blind.unwrap_or_default());
    h.push("sh_open", vec![number(blind.is_some() as u64), value(tx.deposit), b0, b1]);
    h.push("sh_ct", ciphertext_cells(&tx.sealed));
    h.0
}

/// A transaction's proof: what it published, on the machine of `domain`, and the zero-knowledge proof of its claim.
#[derive(Clone, Debug)]
pub struct TxProof {
    pub domain: Word,
    pub published: Published,
    pub proof: ClaimProof,
    /// The private commitment it opens, posted through the vault, and the wei that brings in.
    pub opens: Option<(Word, u128)>,
}

impl TxProof {
    /// Whether the proof makes the claim of what was published on this machine, verified natively.
    pub fn verify(&self) -> bool {
        self.proof.claim == self.claim() && self.proof.verify(app())
    }

    /// The claim it makes: a plain transaction's, or one that opens a commitment.
    pub fn claim(&self) -> Word {
        match self.opens {
            Some((c, deposit)) => self.published.opened_claim(&self.domain, &c, deposit),
            None => self.published.claim(&self.domain),
        }
    }

    /// The witnessed message the transaction travels as: its first stream. Its witness is [`Self::proof`]'s bytes.
    pub fn message(&self) -> Vec<u8> {
        self.published.message()
    }
}

/// Prove `tx` for the machine of `domain`, with randomness from `rng` (a fresh generator from the operating system for
/// any proof that leaves the machine: two proofs under one seed share their keys). Fails if `tx` is not valid.
pub fn prove_transaction(
    tx: &Transaction,
    domain: &Word,
    rng: &mut impl rand::CryptoRng,
) -> Result<TxProof, shielded::Invalid> {
    if tx.deposit != 0 {
        return Err(shielded::Invalid::Unbalanced);
    }
    tx.check()?;
    let published = tx.published();
    let proof =
        prove_claim(domain, &published.claim(domain), proof_streams(tx, None), rng).expect("a valid transaction proves");
    Ok(TxProof { domain: *domain, published, proof, opens: None })
}

/// Prove `tx`, posted through the vault under the private commitment its message's digest and `blind` make, which
/// brings in `tx.deposit` wei: what the poster brings with its reveal. The commitment is [`TxProof::opens`]'s.
pub fn prove_opened(
    tx: &Transaction,
    domain: &Word,
    blind: &Word,
    rng: &mut impl rand::CryptoRng,
) -> Result<TxProof, shielded::Invalid> {
    tx.check()?;
    let published = tx.published();
    let c = published.private_commitment(blind);
    let claim = published.opened_claim(domain, &c, tx.deposit);
    let proof = prove_claim(domain, &claim, proof_streams(tx, Some(*blind)), rng).expect("a valid transaction proves");
    Ok(TxProof { domain: *domain, published, proof, opens: Some((c, tx.deposit)) })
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

/// A payment's proof: the payment fact program's zero-knowledge proof that a transaction holds on the machine of
/// `domain`, its anchor standing at history slot `slot`. The hub's fact node verifies it once; the leaf that applies
/// the payment, in whatever history, names no claim and lifts plainly.
#[derive(Clone, Debug)]
pub struct PaymentProof {
    pub domain: Word,
    pub slot: u32,
    pub published: Published,
    pub proof: hub::FactProof,
}

impl PaymentProof {
    /// The fact it states (`Published::payment_fact`).
    pub fn fact(&self) -> Word {
        self.published.payment_fact(&self.domain, self.slot)
    }

    /// The word the hub states the fact by.
    pub fn word(&self) -> Word {
        self.proof.word()
    }

    /// Whether the proof is the payment fact program's, states this payment's fact, and verifies, natively.
    pub fn verify(&self) -> bool {
        self.proof.program == fact_program().id() && self.proof.fact == self.fact() && self.proof.verify(fact_program())
    }

    /// The first stream of the fact entry the payment travels as.
    pub fn entry(&self) -> Vec<u8> {
        self.published.fact_entry(self.slot)
    }

    /// The fact entry as a leaf consumes it.
    pub fn message(&self) -> Message {
        Message::Fact { first: self.entry(), word: self.word() }
    }
}

/// The payment fact program's hint streams for `tx` on the machine of `domain`, its anchor at history slot `slot`.
pub fn payment_streams(tx: &Transaction, domain: &Word, slot: u32) -> Streams {
    let mut streams = vec![("shf_domain".to_string(), vec![word_cells(domain).to_vec()])];
    streams.extend(proof_streams(tx, None));
    streams.push(("shf_slot".to_string(), vec![vec![number(slot.into()), F128::ZERO]]));
    streams
}

/// Prove `tx` as a payment fact for the machine of `domain`, naming its anchor's history slot `slot`, in zero
/// knowledge, with randomness from `rng`. Fails if `tx` is not valid. That the anchor stands at `slot` is the leaf's
/// to check: a payment that names the wrong slot applies nowhere.
pub fn prove_payment(
    tx: &Transaction,
    domain: &Word,
    slot: u32,
    rng: &mut impl rand::CryptoRng,
) -> Result<PaymentProof, shielded::Invalid> {
    if tx.deposit != 0 {
        return Err(shielded::Invalid::Unbalanced);
    }
    tx.check()?;
    let published = tx.published();
    let made =
        hub::FactProof { program: fact_program().id(), fact: published.payment_fact(domain, slot), zk: true, proof: Vec::new() };
    let mut witness = fact_program().fact_head();
    witness.extend(payment_streams(tx, domain, slot));
    let (proof, _) = lean_vm_core::cpu::prove_zk(
        fact_program().program(),
        &witness,
        made.public_input_scalars(),
        LOG_INV_RATE,
        rng,
    )
    .expect("a valid transaction proves as a payment fact");
    Ok(PaymentProof { domain: *domain, slot, published, proof: hub::FactProof { proof, ..made } })
}

/// The fact node over a payment's proof: what any operator puts in any root, once.
pub fn payment_node(payment: &PaymentProof, log_inv_rate: usize) -> Result<(NodeProof, Stats), HubError> {
    hub::prove_fact::<StableProver>(fact_program(), &payment.proof, log_inv_rate)
}

/// A message as a leaf consumes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A transaction's witnessed message, by what it published.
    Witnessed(Published),
    /// A message staged whole: its two streams.
    Whole { first: Vec<u8>, second: Vec<u8> },
    /// A message posted through the machine's vault from `origin`, bringing `value` wei.
    Queued { first: Vec<u8>, second: Vec<u8>, origin: Word, value: Word },
    /// The reveal of a private commitment posted through the vault, a transaction's message: it claims the escrow's
    /// entry `index`, open under `c`, whose wei goes into the transaction's balance.
    Revealed { c: Word, index: u64, published: Published },
    /// A fact entry, routed to the machine's queue or staged: its first stream (a transaction's message and its
    /// anchor's slot, if it is what it says) and the word of the fact it carries. It is consumed whatever it holds.
    Fact { first: Vec<u8>, word: Word },
}

impl Message {
    /// How the inbox takes it.
    pub fn entry(&self) -> Entry {
        match self {
            Message::Witnessed(_) => Entry::Witnessed,
            Message::Whole { .. } => Entry::Whole,
            Message::Queued { origin, value, .. } => Entry::Queued { origin: *origin, value: *value },
            Message::Revealed { c, index, .. } => Entry::Reveal { c: *c, index: *index },
            Message::Fact { .. } => Entry::Whole,
        }
    }

    /// What the inbox commits to of it.
    pub fn commitment(&self) -> Word {
        match self {
            Message::Witnessed(published) => published.commitment(),
            Message::Revealed { published, .. } => self.entry().commitment(&coins::flat(&published.message()), &[0; 32]),
            Message::Fact { first, word } => aseity::fact_commitment(&coins::flat(first), word),
            Message::Whole { first, second } | Message::Queued { first, second, .. } => {
                self.entry().commitment(&coins::flat(first), &coins::flat(second))
            }
        }
    }

    /// Consume it as the leaf does: what it changes, and the claim the leaf names. A witnessed message that does not
    /// apply is one no leaf consumes.
    pub fn consume(&self, ledger: &mut Ledger, domain: &Word) -> Result<Option<Word>, Refusal> {
        match self {
            Message::Witnessed(published) => {
                ledger.apply(published)?;
                Ok(Some(published.claim(domain)))
            }
            Message::Revealed { c, index, published } => {
                let deposit = ledger.open(c, *index, published, &mut aseity::Hints::default())?;
                Ok(Some(published.opened_claim(domain, c, deposit)))
            }
            Message::Fact { first, word } => {
                let _ = ledger.apply_fact(domain, &fact_program().id(), first, word);
                Ok(None)
            }
            Message::Whole { first, second } | Message::Queued { first, second, .. } => {
                ledger.take(domain, self.entry(), first, second);
                Ok(None)
            }
        }
    }
}

fn config_cells(ledger: &Ledger) -> Vec<F128> {
    let (cm, nf) = (ledger.commitments.root(), ledger.nullifiers.root());
    let mut cells = word_cells(&cm).to_vec();
    cells.push(number(ledger.count));
    cells.extend(word_cells(&nf));
    cells.extend(word_cells(&ledger.history.root()));
    cells
}

/// The leaf's hint streams for consuming `message` against `ledger`, the ends it proves and the claim it names.
/// A witnessed message that does not apply is refused.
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

/// [`leaf_streams`] on the machine of `domain`, which a fact entry's outcome depends on.
#[doc(hidden)]
pub fn leaf_streams_on(ledger: &Ledger, message: &Message, domain: &Word) -> Streams {
    let mut h = Hints::default();
    h.push("sh_config", config_cells(ledger));
    h.push("as_ledger", ledger.standard.cells().into_iter().map(|e| F128::new(e.c0, e.c1)).collect());
    let mut standard = ledger.standard.clone();
    let mut told = aseity::Hints::default();
    h.push("sh_opens", vec![number(matches!(message, Message::Revealed { .. }) as u64)]);
    match message {
        Message::Whole { first, second } | Message::Queued { first, second, .. } => {
            h.stream(first);
            h.push("sh_fact", vec![F128::ZERO]);
            h.push("sh_second", word_cells(&coins::flat(second)).to_vec());
            let taken = standard.take(&message.entry(), &coins::flat(first), &coins::flat(second), &mut told);
            let small = taken.value[..16] == [0; 16];
            if taken.paid && first.len() == shielded::DEPOSIT_BYTES && small && ledger.count + 2 < shielded::CAPACITY {
                h.push("sh_cm_path", path_cells(&ledger.commitments.path(ledger.count as u32)));
                h.push("sh_hist_append", path_cells(&ledger.history.path((ledger.count / 2 + 1) as u32)));
            } else {
                standard.wei(&coins::flat(first), &coins::flat(second), second, &taken, taken.paid, &mut told);
            }
        }
        Message::Revealed { c, index, published } => {
            let bytes = published.message();
            h.stream(&bytes);
            h.push("sh_open_c", word_cells(c).to_vec());
            standard.reveal(&coins::flat(&bytes), c, *index, &mut told);
            let at = ledger.anchors.get(&published.anchor).copied().unwrap_or(0);
            h.push("sh_anchor_at", vec![number(at.into())]);
            apply_hints(ledger, published, at, &mut h);
            standard.exit(published.value != 0, &published.to, &aseity::number(published.value), &mut told);
        }
        Message::Witnessed(published) => {
            let bytes = published.message();
            h.stream(&bytes);
            h.push("sh_fact", vec![F128::ZERO]);
            h.push("sh_second", vec![F128::ZERO, F128::ZERO]);
            standard.take(&Entry::Witnessed, &coins::flat(&bytes), &[0; 32], &mut told);
            let at = ledger.anchors.get(&published.anchor).copied().unwrap_or(0);
            h.push("sh_anchor_at", vec![number(at.into())]);
            apply_hints(ledger, published, at, &mut h);
            standard.exit(published.value != 0, &published.to, &aseity::number(published.value), &mut told);
        }
        Message::Fact { first, word } => {
            h.stream(first);
            h.push("sh_fact", vec![F128::ONE]);
            h.push("sh_word", word_cells(word).to_vec());
            standard.take(&Entry::Whole, &aseity::h(&coins::flat(first), word), &aseity::FACTED, &mut told);
            fact_hints(ledger, domain, first, word, &mut standard, &mut told, &mut h);
        }
    }
    h.merge(told);
    h.0
}

/// Which of two words' cells differs, and the inverse of the difference there (`sh_differ`).
fn differ(a: [F128; 2], b: [F128; 2], h: &mut Hints) {
    let which = (a[0] == b[0]) as usize;
    let d = a[which] + b[which];
    h.push("sh_differ", vec![number(which as u64), if d == F128::ZERO { F128::ZERO } else { d.inv() }]);
}

/// What the leaf is told of a fact entry after it takes it: the outcome, and what applying the payment needs or what
/// proves the reason it does not apply (`sh_fact`, `sh_refuse`). `standard` is the ledger's standard part after the
/// entry is taken.
fn fact_hints(
    ledger: &Ledger,
    domain: &Word,
    first: &[u8],
    word: &Word,
    standard: &mut aseity::Ledger,
    told: &mut aseity::Hints,
    h: &mut Hints,
) {
    let outcome = ledger.fact_outcome(domain, &fact_program().id(), first, word);
    h.push("sh_outcome", vec![number(outcome.is_ok() as u64)]);
    match outcome {
        Ok(published) => {
            let (_, slot) = shielded::read_fact_entry(first).unwrap();
            let at = u32::from_le_bytes(slot[..4].try_into().unwrap());
            apply_hints(ledger, &published, at, h);
            standard.exit(published.value != 0, &published.to, &aseity::number(published.value), told);
        }
        Err(why) => {
            let power = aseity::gpow(why.number());
            h.push("sh_reason", vec![F128::new(power.c0, power.c1)]);
            let entry = shielded::read_fact_entry(first);
            match why {
                Unapplied::Length => {
                    let count = first.len().div_ceil(coins::CHUNK) as u64;
                    let chunks = aseity::gpow(count);
                    let six = aseity::gpow(6);
                    differ(
                        [F128::new(chunks.c0, chunks.c1), number(first.len() as u64)],
                        [F128::new(six.c0, six.c1), number(shielded::FACT_BYTES as u64)],
                        h,
                    );
                }
                Unapplied::Word => {
                    let (published, slot) = entry.unwrap();
                    let fact = shielded::fact_of(&published.claim(domain), &slot);
                    differ(word_cells(word), word_cells(&aseity::fact_word(&fact_program().id(), &fact)), h);
                }
                Unapplied::AnchorZero | Unapplied::Full => {}
                Unapplied::History => {
                    let (published, slot) = entry.unwrap();
                    let at = u32::from_le_bytes(slot[..4].try_into().unwrap());
                    let other = ledger.history.leaf(at);
                    h.push("sh_hist_other", word_cells(&other).to_vec());
                    h.push("sh_hist_path", path_cells(&ledger.history.path(at)));
                    differ(word_cells(&other), word_cells(&published.anchor), h);
                }
                Unapplied::FirstSpent => {
                    let published = entry.unwrap().0;
                    member_hints(&ledger.nullifiers, &published.nullifiers[0], h);
                }
                Unapplied::SecondSpent => {
                    let published = entry.unwrap().0;
                    let mut nullifiers = ledger.nullifiers.clone();
                    let insertion = nullifiers.insert(&published.nullifiers[0], (ledger.count + 1) as u32);
                    let low = insertion.low;
                    h.push("sh_low", [&low.value, &low.next].into_iter().flat_map(word_cells).collect());
                    h.push("sh_low_slot", vec![number(insertion.low_slot.into())]);
                    h.push("sh_low_path", path_cells(&insertion.low_path));
                    h.push("sh_nf_path", path_cells(&insertion.path));
                    member_hints(&nullifiers, &published.nullifiers[1], h);
                }
                Unapplied::Exit => {
                    let published = entry.unwrap().0;
                    standard.exit(true, &published.to, &aseity::number(published.value), told);
                }
            }
        }
    }
}

/// What the leaf is told to apply `published` against `ledger`, its anchor at history slot `at`, whether or not it
/// applies: what a prover that means to apply a payment that does not would tell the leaf.
#[doc(hidden)]
pub fn apply_streams(ledger: &Ledger, published: &Published, at: u32) -> Streams {
    let mut h = Hints::default();
    apply_hints(ledger, published, at, &mut h);
    h.0
}

/// What the leaf is told to show `nullifier` is in the list (`sh_member`): its leaf's next, its slot, its path.
fn member_hints(nullifiers: &shielded::NullifierTree, nullifier: &Word, h: &mut Hints) {
    let slot = nullifiers.slot_of(nullifier).expect("the nullifier is in the list");
    h.push("sh_member_next", word_cells(&nullifiers.leaves[&slot].next).to_vec());
    h.push("sh_member_slot", vec![number(slot.into())]);
    h.push("sh_member_path", path_cells(&nullifiers.tree.path(slot)));
}

/// What the leaf is told to apply a transaction's `published` data against `ledger`, its anchor at history slot
/// `at`: where they cannot be had (an anchor never a root, a spent nullifier), the nearest, and the leaf's assertion
/// is what refuses.
fn apply_hints(ledger: &Ledger, published: &Published, at: u32, h: &mut Hints) {
    {
            let [first, _] = word_cells(&published.anchor);
            h.push("sh_anchor_inv", vec![if first == F128::ZERO { F128::ZERO } else { first.inv() }]);
            h.push("sh_hist_path", path_cells(&ledger.history.path(at)));
            let mut nullifiers = ledger.nullifiers.clone();
            for (i, nf) in published.nullifiers.iter().enumerate() {
                let slot = (ledger.count + 1 + i as u64) as u32;
                let insertion = if nullifiers.contains(nf) || nullifiers.leaves.contains_key(&slot) {
                    let low_slot = nullifiers.low(nf);
                    shielded::Insertion {
                        low: nullifiers.leaves[&low_slot],
                        low_slot,
                        low_path: nullifiers.tree.path(low_slot),
                        slot,
                        path: nullifiers.tree.path(slot),
                    }
                } else {
                    nullifiers.insert(nf, slot)
                };
                let low = insertion.low;
                h.push("sh_low", [&low.value, &low.next].into_iter().flat_map(word_cells).collect());
                h.push("sh_low_slot", vec![number(insertion.low_slot.into())]);
                h.push("sh_low_path", path_cells(&insertion.low_path));
                h.push("sh_nf_path", path_cells(&insertion.path));
            }
            let mut commitments = ledger.commitments.clone();
            for (i, cm) in published.commitments.iter().enumerate() {
                let slot = (ledger.count + i as u64) as u32;
                h.push("sh_cm_path", path_cells(&commitments.path(slot)));
                commitments.set(slot, *cm);
            }
            h.push("sh_hist_append", path_cells(&ledger.history.path((ledger.count / 2 + 1) as u32)));
    }
}

/// A proven leaf: the message it consumes and its plain proof.
#[derive(Clone, Debug)]
pub struct Leaf {
    pub message: Message,
    pub proof: LeafProof,
}

/// Prove a leaf consuming `message` against `ledger` on the machine of `domain`. A witnessed message that does not
/// apply is refused.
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
