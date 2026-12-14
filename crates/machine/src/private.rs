//! Private messages (`guests/private.py`): a witnessed message's program and input, run in segments, each a leaf
//! that names a claim and a zero-knowledge proof of the guest that makes it.
//!
//! The message's first stream is its residue, the tape it leaves from cell zero to the last cell that is not zero;
//! the machine after it is that tape, with the output, the inbox word and the counters of the machine before, and the
//! program's and the input's roots zero. Between segments the kind's word is a running word
//! ([`aseity::running`]) over the configuration it was taken at and a blinded commitment to the run so far. A span
//! that ends at one states an inbox no run consumes ([`aseity::unsettled`]), so the run settles whole or not at all.

use crate::witness::{Leaf, Streams, cells, leaf_cut, stream_hints};
use crate::{Config, LEAVES, MAX_BYTES, Machine, Message, Mode, TooLong, Tree, Word, ZERO, flat, power};
use verifier::E;

/// What a segment weighs at most, in the guest's cycles by the witness's estimates ([`crate::witness::STEP_WEIGHT`],
/// [`crate::witness::LOAD_WEIGHT`]): what [`Machine::run_private`] cuts at by default. A segment's zero-knowledge proof
/// held 7,238,068 cycles of a tight loop and refused 8,444,340; the estimates bound the cycles from above, and the
/// margin is for the proof's own work around the run.
pub const SEGMENT_WEIGHT: u64 = 6_000_000;
/// The most micro-steps the guest takes in one proof: one short of `2^BF_MAX_STEPS_LOG`.
const MOST_STEPS: u64 = (1 << 17) - 1;

/// The tag of a hidden state, "bf/hiddn".
pub const TAG_HIDDEN: u64 = u64::from_le_bytes(*b"bf/hiddn");

/// One segment of a private run.
#[derive(Clone, Debug)]
pub struct Segment {
    pub role: aseity::Role,
    /// The run's state where it starts: for a first segment, the configuration the message is taken at.
    pub start: Config,
    /// The kind's words before and after it.
    pub before: Word,
    pub after: Word,
    /// Its micro-steps, the consume of a first segment not among them.
    pub steps: u64,
    /// The claim its leaf names and its proof makes.
    pub claim: Word,
    /// The hidden commitment the running word after it holds, if it does not end the run: then its span is one no
    /// settlement takes, and the inbox it states is [`aseity::unsettled`].
    pub hidden: Option<Word>,
    /// The streams of its zero-knowledge proof (`app_proof`), the wrapper's head not among them.
    pub proof: Streams,
    /// The streams of its leaf, the standard's ledger among them.
    pub leaf: Streams,
    /// The standard's ledger before and after it.
    pub ledgers: (aseity::Ledger, aseity::Ledger),
}

/// A private message's run, as the machine took it.
#[derive(Clone, Debug)]
pub struct Run {
    /// The message's first stream: the tape it leaves.
    pub residue: Vec<u8>,
    /// The configuration it was taken at, and the one after.
    pub public: Config,
    pub after: Config,
    pub segments: Vec<Segment>,
    /// The commitment it opens and the escrow's entry it claims, if it was posted through the vault.
    pub opens: Option<(Word, u64)>,
}

/// A private message posted through the vault: the blind its commitment hides the program and the input under, and
/// the number of the escrow's entry the commitment's wei waits in, which the reveal claims.
#[derive(Clone, Copy, Debug)]
pub struct Opening {
    pub blind: Word,
    pub entry: u64,
}

/// The commitment a private message of `program` and `input` is posted under: `H(H(program's root, input's root) |
/// blind | "pcs/priv")`, the second stream of a queued message whose first is empty.
pub fn commitment(program: &[u8], input: &[u8], blind: &Word) -> Result<Word, Refused> {
    let message = Message::new(program, input)?;
    Ok(aseity::private_commitment(&aseity::h(&message.program_root(), &message.input_root()), blind))
}

/// Why a private message cannot be run.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The program or the input is longer than a stream holds.
    TooLong,
    /// The machine is busy with a message, or is not on the standard.
    NotIdle,
    /// The run leaves the tape's last cell not zero: no residue holds it.
    Unheld,
    /// Through the vault: the escrow holds no entry under the commitment.
    NoEntry,
}

impl From<TooLong> for Refused {
    fn from(_: TooLong) -> Self {
        Refused::TooLong
    }
}

/// The commitment to a run's state `state`, under the residue's digest `first` and root `root`, blinded.
pub fn hidden(state: &Config, first: &Word, root: &Word, blind: &Word) -> Word {
    let words = state.words();
    let mut bytes: Vec<u8> = words.iter().flatten().copied().collect();
    for word in [first, root, blind] {
        bytes.extend_from_slice(word);
    }
    bytes.extend_from_slice(&aseity::tag_cell(TAG_HIDDEN));
    keccak256::hash(&bytes)
}

/// The tape a residue stands for: its root.
pub fn residue_root(residue: &[u8]) -> Word {
    Tree::new(residue.iter().map(|&byte| power(byte as u64)), power(0)).root()
}

fn bit(b: bool) -> E {
    E::new(b as u64, 0)
}

fn named(name: &str, entries: Vec<Vec<E>>) -> (String, Vec<Vec<E>>) {
    (name.to_string(), entries)
}

fn take(streams: &mut Streams, name: &str) -> Vec<Vec<E>> {
    streams.iter_mut().find(|(n, _)| n == name).map(|(_, entries)| std::mem::take(entries)).unwrap_or_default()
}

impl Machine {
    /// Take the private message of `program` and `input` now, and run it to its end in segments that weigh at most
    /// `weight` cycles by the witness's estimates ([`SEGMENT_WEIGHT`] fits one zero-knowledge proof), for the machine
    /// of `domain`. A segment takes one micro-step whatever it weighs. Each blind is the hash of `seed` and the
    /// segment's index.
    pub fn run_private(
        &mut self,
        program: &[u8],
        input: &[u8],
        weight: u64,
        domain: &Word,
        seed: &Word,
        opening: Option<&Opening>,
    ) -> Result<Run, Refused> {
        let message = Message { entry: aseity::Entry::Witnessed, ..Message::new(program, input)? };
        let opens = match opening {
            Some(opening) => Some((commitment(program, input, &opening.blind)?, opening.entry)),
            None => None,
        };
        if self.config.mode != Mode::Idle || self.standard.is_none() {
            return Err(Refused::NotIdle);
        }
        let public = self.config.clone();
        let mut scratch = Machine {
            config: public.clone(),
            cells: self.cells.clone(),
            tape: self.tape.clone(),
            output: Vec::new(),
            ..Machine::default()
        };
        scratch.pending.push_back(crate::Item::Message(message));
        // The run, cut by weight: the first segment's consume weighs its loads, as a leaf's does.
        let mut leaves: Vec<Leaf> = vec![leaf_cut(&mut scratch, MOST_STEPS, weight, false)];
        while scratch.config.mode != Mode::Idle {
            leaves.push(leaf_cut(&mut scratch, MOST_STEPS, weight, false));
        }
        if scratch.cells[LEAVES - 1] != 0 {
            return Err(Refused::Unheld);
        }
        let used = scratch.cells.iter().rposition(|&cell| cell != 0).map_or(0, |last| last + 1);
        let residue = scratch.cells[..used].to_vec();
        debug_assert!(residue.len() <= MAX_BYTES);
        let first = flat(&residue);
        let root = residue_root(&residue);
        assert_eq!(root, scratch.config.tape, "the residue's tree is the tape's");
        let after = Config {
            tape: root,
            output: public.output,
            program: ZERO,
            input: ZERO,
            inbox: public.inbox,
            dp: 0,
            ip: 0,
            mode: Mode::Idle,
            depth: 0,
            cursor: 0,
            steps: 0,
        };
        let public_word = public.hash();
        let residue_cells = cells(&[first, root]);
        let mut ledger = self.standard.clone().unwrap();
        let mut segments = Vec::new();
        let mut before_word = public_word;
        let count = leaves.len();
        for (index, mut leaf) in leaves.into_iter().enumerate() {
            let role = aseity::Role { first: index == 0, last: index + 1 == count, opens: index == 0 && opens.is_some() };
            let blind = |k: usize| aseity::h(seed, &aseity::number(k as u128));
            let (hidden_after, after_word) = if role.last {
                (None, after.hash())
            } else {
                let h = hidden(&leaf.after, &first, &root, &blind(index));
                (Some(h), aseity::running(&public_word, &h))
            };
            let steps = if role.first { leaf.steps - 1 } else { leaf.steps };
            // The proof's streams: the run's own, from the cut.
            let mut proof: Streams = vec![
                named("bf_role", vec![vec![bit(role.first), bit(role.last), bit(role.opens)]]),
                named("bf_residue", vec![residue_cells.clone()]),
                named("bf_steps", vec![vec![crate::gpow(steps).into()]]),
                named("bf_public", vec![cells(&public.words())]),
            ];
            let mut blinds = Vec::new();
            if !role.first {
                proof.push(named("bf_state", vec![cells(&leaf.before.words())]));
                blinds.push(cells(&[blind(index - 1)]));
            }
            if !role.last {
                blinds.push(cells(&[blind(index)]));
            }
            proof.push(named("bf_blind", blinds));
            if let (true, Some(opening)) = (role.opens, opening) {
                proof.push(named("bf_open_blind", vec![cells(&[opening.blind])]));
            }
            for name in ["bf_len", "bf_chunks", "bf_block", "bf_op", "bf_path", "bf_byte", "bf_cell"] {
                proof.push(named(name, take(&mut leaf.streams, name)));
            }
            // The leaf's streams.
            let from = ledger.clone();
            let mut streams: Streams = vec![
                named("bf_leaf", vec![vec![crate::gpow(1).into()]]),
                named("bf_role", vec![vec![bit(role.first), bit(role.last), bit(role.opens)]]),
                named("bf_ends", vec![cells(&[before_word, after_word])]),
                named("as_ledger", vec![from.cells()]),
            ];
            if role.first {
                let (mut lens, mut chunks, mut blocks) = (vec![], vec![], vec![]);
                stream_hints(&residue, &mut lens, &mut chunks, &mut blocks);
                streams.push(named("bf_len", lens));
                streams.push(named("bf_chunks", chunks));
                streams.push(named("bf_block", blocks));
                let mut hints = aseity::Hints::default();
                match (opens, opening) {
                    (Some((c, entry)), Some(_)) => {
                        streams.push(named("bf_open_c", vec![cells(&[c])]));
                        // The reveal claims the escrow's entry, whose wei Brainfuck pays back as it does every deposit.
                        let (origin, value) = ledger.reveal(&first, &c, entry, &mut hints).ok_or(Refused::NoEntry)?;
                        ledger.exit(value != aseity::ZERO, &origin, &value, &mut hints);
                    }
                    _ => {
                        ledger.take(&aseity::Entry::Witnessed, &first, &aseity::WITNESSED, &mut hints);
                    }
                }
                streams.extend(hints.0);
            } else {
                streams.push(named("bf_residue", vec![residue_cells.clone()]));
            }
            let claimed_first = match opens {
                Some((c, _)) if role.opens => aseity::h(&first, &c),
                _ => first,
            };
            let claim = aseity::segment(domain, &before_word, &after_word, &claimed_first, &root, role);
            segments.push(Segment {
                role,
                start: leaf.before.clone(),
                before: before_word,
                after: after_word,
                steps,
                claim,
                hidden: hidden_after,
                proof,
                leaf: streams,
                ledgers: (from, ledger.clone()),
            });
            before_word = after_word;
        }
        // The chain's view of the same message: its residue, taken in one micro-step; through the vault, the reveal of
        // the commitment, which claims the escrow's entry.
        match (opens, opening) {
            (Some((c, index)), Some(_)) => {
                let second = aseity::reveal_stream(&c, index);
                self.pending.push_front(crate::Item::Message(Message { entry: aseity::Entry::Reveal { c, index }, ..Message::new(&residue, &second)? }));
            }
            _ => self.pending.push_front(crate::Item::Message(Message { entry: aseity::Entry::Witnessed, ..Message::new(&residue, b"")? })),
        }
        self.step();
        assert_eq!((&self.config, self.standard.as_ref()), (&after, Some(&ledger)), "the residue stands for the run");
        assert_eq!(self.cells, scratch.cells);
        Ok(Run { residue, public, after, segments, opens })
    }
}
