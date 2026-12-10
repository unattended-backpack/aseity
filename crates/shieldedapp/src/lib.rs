//! The shielded coins app as a program the hub lifts: its leaf (`guests/shielded.py`) is one transaction, proven in
//! zero knowledge by the transaction's maker, who alone holds its secrets.
//!
//! A leaf's proof is a zero-knowledge execution proof (`lean_vm_core::cpu::prove_zk`) of the app's program, whose
//! public input is the hub's word for the leaf: the app's id, the machine's domain, and the configuration's hash
//! before and after. What the transaction publishes beside it ([`shielded::Published`]) lets anyone check that the
//! after hash is the state it rebuilds ([`ZkLeaf::verify`]).
//!
//! The hub's lift verifies plain proofs only. `crates/zklift` is the lift with the zero-knowledge verifier in its
//! place: a program of its own that takes a leaf to a plain proof of its word. Taking those proofs into the hub's
//! tree is a change to the join's bytecode and is not made here.

use coins::{Word, cell};
use fiat_shamir_prover::merkle::hash_to_scalars;
use hub::{App, Ends, statement, word_one};
use isa::Program;
use primitives::field::F128;
use shielded::{Ledger, Note, Published, Transaction, address};
use std::sync::OnceLock;

const LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/shielded.py"));

/// The rate the leaves are proven at.
pub const LOG_INV_RATE: usize = 1;

/// The app: the leaf under the hub's wrapper, padded to the hub's bytecode size.
pub fn app() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| {
        App::with_upstream("", LEAF, &[]).expect("the shielded leaf compiles as an app")
    })
}

/// Named hint streams, as the prover takes them.
pub type Streams = Vec<(String, Vec<Vec<F128>>)>;

fn cell_of(bytes: &[u8]) -> F128 {
    F128::new(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
    )
}

fn word_cells(word: &Word) -> [F128; 2] {
    [cell_of(&word[..16]), cell_of(&word[16..])]
}

fn number(n: u64) -> F128 {
    cell_of(&cell(n))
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
}

/// The leaf's hint streams for `tx` against `ledger`, in the order the leaf pops them, and the ends it proves.
/// Panics if `tx` is not valid against `ledger`.
pub fn witness(ledger: &Ledger, tx: &Transaction) -> (Ends, Streams) {
    tx.check(ledger).expect("a valid transaction");
    witness_unchecked(ledger, tx)
}

/// [`witness`] whether or not `tx` is valid: what a cheating maker would tell the leaf. Its ends are what the
/// published data would lead to, applied without the reference's checks.
#[doc(hidden)]
pub fn witness_unchecked(ledger: &Ledger, tx: &Transaction) -> (Ends, Streams) {
    let mut h = Hints::default();
    let (cm, nf) = (ledger.commitments.root(), ledger.nullifiers.root());
    let [c0, c1] = word_cells(&cm);
    let [f0, f1] = word_cells(&nf);
    h.push(
        "sh_config",
        vec![c0, c1, number(ledger.count), f0, f1, number(ledger.supply)],
    );
    h.push("sh_mint", vec![number(tx.mint.into())]);
    // The spends: each against the commitment tree before, each nullifier written in turn.
    let mut nullifiers = ledger.nullifiers.clone();
    for s in &tx.spends {
        h.push("sh_key", word_cells(&s.key).to_vec());
        let [r0, r1] = word_cells(&s.note.rho);
        h.push("sh_note", vec![number(s.note.value.into()), r0, r1]);
        h.push("sh_slot", vec![number(s.slot.into())]);
        h.push("sh_cm_path", path_cells(&ledger.commitments.path(s.slot)));
        let nullifier = s.note.nullifier(&s.key);
        let key = shielded::nullifier_key(&nullifier);
        h.push("sh_nf_path", path_cells(&nullifiers.path(key)));
        nullifiers.insert(key, nullifier);
    }
    // The notes made, in slots count and count + 1.
    let mut commitments = ledger.commitments.clone();
    for (i, note) in tx.outputs.iter().enumerate() {
        let slot = (ledger.count + i as u64) as u32;
        let [o0, o1] = word_cells(&note.owner);
        let [r0, r1] = word_cells(&note.rho);
        h.push("sh_out", vec![o0, o1, number(note.value.into()), r0, r1]);
        h.push("sh_cm_path", path_cells(&commitments.path(slot)));
        commitments.set(slot, note.commitment());
    }
    let mut after = ledger.clone();
    let _ = after.apply(&tx.published());
    let ends = Ends {
        before: ledger.config(),
        after: after.config(),
        inbox: [0; 32],
    };
    (ends, h.0)
}

/// A proven transaction: the leaf's ends, what it publishes, and the zero-knowledge proof.
#[derive(Clone, Debug)]
pub struct ZkLeaf {
    pub domain: Word,
    pub ends: Ends,
    pub published: Published,
    pub proof: Vec<u8>,
}

/// The word a leaf of the app publishes.
fn public_input(domain: &Word, ends: &Ends) -> [F128; 2] {
    hash_to_scalars::<F128>(&word_one(&app().id(), &statement(domain, ends)))
}

/// Prove `tx` against `ledger`, on the machine of `domain`, with randomness from `rng` (a fresh generator from the
/// operating system for any proof that leaves the machine: two proofs under one seed share their keys).
pub fn prove(
    ledger: &Ledger,
    tx: &Transaction,
    domain: &Word,
    rng: &mut impl rand::CryptoRng,
) -> ZkLeaf {
    let (ends, streams) = witness(ledger, tx);
    let proof = prove_streams(domain, &ends, streams, rng).expect("a valid transaction proves");
    ZkLeaf {
        domain: *domain,
        ends,
        published: tx.published(),
        proof,
    }
}

/// The zero-knowledge proof of the leaf told `streams`, claiming `ends`; the prover's refusal if the leaf fails.
pub fn prove_streams(
    domain: &Word,
    ends: &Ends,
    streams: Streams,
    rng: &mut impl rand::CryptoRng,
) -> Result<Vec<u8>, lean_vm_core::cpu::ProveError> {
    let mut witness: Streams = vec![(
        "app_head".into(),
        vec![[word_cells(&app().id()), word_cells(domain)].concat()],
    )];
    witness.extend(streams);
    lean_vm_core::cpu::prove_zk(
        app().program(),
        &witness,
        public_input(domain, ends),
        LOG_INV_RATE,
        rng,
    )
    .map(|(proof, _)| proof)
}

/// Why a leaf is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The leaf is not against the ledger's configuration.
    Stale,
    /// What it publishes does not apply to the ledger.
    Published(shielded::Refusal),
    /// What it publishes does not lead to the configuration it proves.
    Mismatch,
    /// The zero-knowledge proof does not verify.
    Proof,
}

impl ZkLeaf {
    /// The bytes the proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        lean_vm_core::cpu::public_input_bytes(&public_input(&self.domain, &self.ends))
    }

    /// Check the leaf against `ledger` as an observer does, and apply it: the proof, natively; that it starts at the
    /// ledger's configuration; that what it publishes applies and ends at the configuration it proves.
    pub fn verify(&self, ledger: &mut Ledger) -> Result<(), Refused> {
        if self.ends.before != ledger.config() {
            return Err(Refused::Stale);
        }
        let mut after = ledger.clone();
        after.apply(&self.published).map_err(Refused::Published)?;
        if after.config() != self.ends.after || self.ends.inbox != [0; 32] {
            return Err(Refused::Mismatch);
        }
        zk::execution::verify_execution(
            app().program().bytecode(),
            &self.public_input(),
            &self.proof,
        )
        .map_err(|_| Refused::Proof)?;
        *ledger = after;
        Ok(())
    }
}

/// The program, for its sizes.
pub fn program() -> &'static Program {
    app().program()
}

/// A note for `key`'s holder.
pub fn note_for(key: &shielded::SpendingKey, value: u32, rho: Word) -> Note {
    Note {
        owner: address(key),
        value,
        rho,
    }
}
