// CREDIT: the duplex challenger of https://github.com/Plonky3/Plonky3 (`challenger`), MIT OR Apache-2.0.
//! The prover's Fiat-Shamir state and proof transport, for both provers. The state is a chain of Keccak-256 hashes;
//! the verifier's is `verifier`'s transcript, which reads the bytes it writes.
//!
//! The state is a digest, 32 bytes. Absorbed scalars wait, up to four, and a step takes them all: it hashes the
//! state, the waiting scalars (16 bytes each, low limb first) and their domain tags as four bytes, a zero for none,
//! and its digest is the next state. A fifth scalar, or a challenge, takes a step; every challenge takes a step of
//! its own and is the first two lanes of its digest. A grinding nonce waits like a scalar, and the challenge drawn
//! next carries the proof of work in its digest's third lane, so a grind costs no step of its own. So sending a
//! round's coefficients and drawing its challenge is one hash of at most 100 bytes, which a guest replays as one
//! `KECCAK` instruction and the EVM as one `KECCAK256`.
//!
//! A step's message is `36 + 16k` bytes for `k` scalars: never the 64 bytes of a Merkle node nor the multiple of 8
//! of a leaf. The seed is `iv || public input || ff 00 00 00`, whose tag word no step's is.

pub mod merkle;
mod transcript;

pub use transcript::ProverState;
pub use verifier::{RATE_SCALARS, SECURITY_BITS, grinding_bits};

use verifier::Digest;

use keccak256::STATE_LANES;

/// A field element of the challenge field `E`, as its two `K` limbs: what each prover's field implements to run on
/// this transcript.
pub trait Scalar: Copy {
    fn to_limbs(self) -> [u64; 2];
    fn from_limbs(limbs: [u64; 2]) -> Self;
}

impl Scalar for verifier::E {
    fn to_limbs(self) -> [u64; 2] {
        [self.c0, self.c1]
    }

    fn from_limbs([c0, c1]: [u64; 2]) -> Self {
        Self::new(c0, c1)
    }
}

/// Where a long grind searches: the least `i < n` with `f(i)`, if any. Each prover runs it on its own pool.
pub trait Search {
    fn find_first(n: usize, f: &(dyn Fn(usize) -> bool + Sync)) -> Option<usize>;
}

/// A search on the calling thread.
pub struct Sequential;

impl Search for Sequential {
    fn find_first(n: usize, f: &(dyn Fn(usize) -> bool + Sync)) -> Option<usize> {
        (0..n).find(|&i| f(i))
    }
}

// Domain tags, a byte a waiting scalar. Nonzero, so a scalar never reads as none, and distinct, so a grinding nonce
// never reads as a sent scalar.
const DS_OBSERVE: u8 = 1;
const DS_POW_NONCE: u8 = 4;
/// The seed's tag word: a byte no scalar's tag is.
const DS_SEED: u64 = 0xff;
/// The lanes of the state, which a step's block starts with.
const STATE: usize = 4;

/// The shared Fiat-Shamir state (see the module docs). Protocol functions take
/// `&mut FiatShamirState`; all proof DATA travels on separate transport channels (the
/// callers'), so the state only ever absorbs and squeezes.
#[derive(Clone)]
pub struct FiatShamirState<F> {
    /// The next step's block, but for its tags and padding: the state in lanes `0..4`, then the `n_pending` scalars
    /// absorbed since, two lanes each, then zeros.
    state: [u64; STATE_LANES],
    tags: [u8; RATE_SCALARS],
    n_pending: usize,
    /// The challenge a grind's step drew, which the next [`Self::sample`] returns.
    ground: Option<F>,
}

/// Finish a block whose message is `lanes` whole lanes: its four tag bytes, then Keccak-256's padding to the end of
/// the 136-byte rate.
fn finish(block: &mut [u64; STATE_LANES], lanes: usize, tags: u64) {
    debug_assert!(lanes <= 12 && tags < 1 << 32);
    block[lanes] = tags | 1 << 32;
    block[16] |= 0x80 << 56;
}

impl<F: Scalar> FiatShamirState<F> {
    /// Seed from two 256-bit digests, as their words: `iv` names everything fixed about the proving
    /// environment (the domain, the circuit, the program), and `public_input` is the
    /// statement. The first hash takes both, so the whole statement is bound before anything is sampled; there
    /// is no mid-protocol "observe public data" step to get wrong (or forget).
    pub fn new(iv: [u64; 4], public_input: [u64; 4]) -> Self {
        let mut block = [0; STATE_LANES];
        block[..8].copy_from_slice([iv, public_input].as_flattened());
        finish(&mut block, 8, DS_SEED);
        keccak256::keccak_f(&mut block);
        let mut fs = Self {
            state: [0; STATE_LANES],
            tags: [0; RATE_SCALARS],
            n_pending: 0,
            ground: None,
        };
        fs.state[..STATE].copy_from_slice(&block[..STATE]);
        fs
    }

    /// Seed a protocol that has no public input of its own from `label`, whose hash
    /// is all a domain separator has to be.
    pub fn from_label(label: &[u8]) -> Self {
        Self::new(Digest(keccak256::hash(label)).words(), [0; 4])
    }

    /// The next step's whole block: the state, the waiting scalars, their tags and the padding.
    fn block(&self) -> [u64; STATE_LANES] {
        let mut block = self.state;
        let tags = u32::from_le_bytes(self.tags) as u64;
        finish(&mut block, STATE + 2 * self.n_pending, tags);
        block
    }

    /// Step, taking the waiting scalars, and return the digest's first two lanes.
    fn duplex(&mut self) -> F {
        let mut block = self.block();
        keccak256::keccak_f(&mut block);
        self.state = [0; STATE_LANES];
        self.state[..STATE].copy_from_slice(&block[..STATE]);
        self.tags = [0; RATE_SCALARS];
        self.n_pending = 0;
        F::from_limbs([block[0], block[1]])
    }

    fn absorb(&mut self, x: F, tag: u8) {
        assert!(self.ground.is_none(), "a grind is followed by a challenge");
        if self.n_pending == RATE_SCALARS {
            self.duplex();
        }
        let i = STATE + 2 * self.n_pending;
        self.state[i..i + 2].copy_from_slice(&x.to_limbs());
        self.tags[self.n_pending] = tag;
        self.n_pending += 1;
    }

    /// The state as the five cells a guest carries it in: the digest in the first two, two lanes a cell, and
    /// three it does not read. With nothing waiting, it is all a later step keeps, so it is what a guest
    /// needs of a seeded state.
    pub fn capacity_cells(&self) -> [F; 5] {
        assert_eq!(self.n_pending, 0, "the state is the whole transcript only with nothing waiting");
        std::array::from_fn(|c| match c {
            0 | 1 => F::from_limbs([self.state[2 * c], self.state[2 * c + 1]]),
            _ => F::from_limbs([0, 0]),
        })
    }

    /// The state, as the 32 bytes a step hashes first.
    pub fn state(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (bytes, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.state) {
            *bytes = lane.to_le_bytes();
        }
        out
    }

    /// Absorb one scalar.
    pub fn observe(&mut self, x: F) {
        self.absorb(x, DS_OBSERVE);
    }

    /// Squeeze a challenge: a permutation of its own, taking whatever waits, whose
    /// output's first two lanes are the challenge. In Fiat-Shamir everything is
    /// public; soundness comes from each challenge being a random-oracle image of
    /// the entire prior transcript.
    pub fn sample(&mut self) -> F {
        self.ground.take().unwrap_or_else(|| self.duplex())
    }

    /// Squeeze `n` challenges, in order.
    pub fn sample_vec(&mut self, n: usize) -> Vec<F> {
        (0..n).map(|_| self.sample()).collect()
    }

    /// Prover-side PoW grind: find the smallest `u64` nonce whose step, the one drawing the next challenge,
    /// leaves the low `bits` bits of its digest's third lane zero; bind it, and keep that challenge for the next
    /// [`Self::sample`]. `bits = 0` is no grind at all. A CONTIGUOUS low-bit window, so a recursive verifier
    /// re-checks it with one bit decomposition (`grind_check` in `guests/lean_ethereum.py`). A long search runs on
    /// `S`.
    pub fn grind<S: Search>(&mut self, bits: u32) -> Option<u64> {
        self.grind_from::<S>(bits, 0)
    }

    /// [`Self::grind`] from the nonce `from` on: the smallest passing nonce at least `from`.
    pub(crate) fn grind_from<S: Search>(&mut self, bits: u32, from: u64) -> Option<u64> {
        assert!(bits < 64, "the grinding window fits a lane");
        if bits == 0 {
            return None;
        }
        #[cfg(feature = "test-util")]
        if fault::fires() {
            return Some(self.grind_failing(bits));
        }
        // Every candidate's block is this one with a zero nonce absorbed, its nonce written into that scalar's
        // first lane.
        let mut base = self.clone();
        base.absorb(F::from_limbs([0, 0]), DS_POW_NONCE);
        let (base, lane) = (base.block(), STATE + 2 * (base.n_pending - 1));
        // The smallest passing nonce of batch `b`, the nonces `b * BATCH..(b + 1) * BATCH`.
        const BATCH: u64 = 64;
        let batch = |b: u64| {
            keccak256::first_nonce(
                &base,
                lane,
                (b * BATCH).max(from)..(b * BATCH).saturating_add(BATCH),
                2,
                (1 << bits) - 1,
            )
        };
        // A short search, a few batches, is not worth a dispatch to the pool.
        let nonce = if bits < 10 {
            (from / BATCH..).find_map(batch)
        } else {
            // Windows of a quarter of the expected search; the first window holding a hit holds the smallest.
            let window = (1u64 << (bits.min(26) - 2)).div_ceil(BATCH);
            (from / BATCH..).step_by(window as usize).find_map(|w: u64| {
                S::find_first(window as usize, &|i| batch(w + i as u64).is_some()).and_then(|i| batch(w + i as u64))
            })
        };
        let nonce = nonce.expect("a nonce exists");
        self.absorb(F::from_limbs([nonce, 0]), DS_POW_NONCE);
        self.ground = Some(self.duplex());
        Some(nonce)
    }
}

#[cfg(feature = "test-util")]
impl<F: Scalar> FiatShamirState<F> {
    /// A faulty grind: bind the smallest nonce that passes `bits - 1` bits and fails `bits`, so a check of too few
    /// bits would accept it; keep its challenge as a passing one is kept.
    fn grind_failing(&mut self, bits: u32) -> u64 {
        let fails = |nonce: u64| {
            let mut probe = self.clone();
            probe.absorb(F::from_limbs([nonce, 0]), DS_POW_NONCE);
            let mut block = probe.block();
            keccak256::keccak_f(&mut block);
            block[2] & ((1u64 << bits) - 1) == 1 << (bits - 1)
        };
        let nonce = (0..).find(|&n| fails(n)).expect("a failing nonce exists");
        self.absorb(F::from_limbs([nonce, 0]), DS_POW_NONCE);
        self.ground = Some(self.duplex());
        nonce
    }
}

/// A test-only grind fault: a prover that sends one failing nonce and is honest everywhere else, so the grind check
/// alone stands between it and acceptance.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod fault {
    use std::cell::Cell;

    thread_local! {
        static GRIND: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// This thread's provers send a failing nonce at their `k`-th grind of nonzero bits, counted from 0; `None` clears
    /// the fault.
    pub fn fail_grind(k: Option<usize>) {
        GRIND.set(k);
    }

    /// Whether this grind is the faulty one; counts it down.
    pub(crate) fn fires() -> bool {
        GRIND.with(|g| match g.get() {
            Some(0) => {
                g.set(None);
                true
            }
            Some(k) => {
                g.set(Some(k - 1));
                false
            }
            None => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use verifier::E;

    type State = FiatShamirState<E>;

    fn f(k: u64) -> E {
        E::new(k, k ^ 0x1234)
    }

    fn pi(k: u64) -> [u64; 4] {
        std::array::from_fn(|i| k + i as u64)
    }

    /// The chain is Keccak-256 of the bytes the module states: the seed, a step at every count of waiting scalars,
    /// and a grind's step, whose nonce is tagged as one.
    #[test]
    fn a_step_is_keccak256_of_its_message() {
        let (iv, public_input) = (Digest(keccak256::hash(b"t")), Digest(keccak256::hash(b"u")));
        let mut fs = State::new(iv.words(), public_input.words());
        let mut state = keccak256::hash(&[&iv.0[..], &public_input.0[..], &[0xff, 0, 0, 0]].concat());
        assert_eq!(fs.state(), state);
        let lane = |digest: &[u8; 32], i: usize| u64::from_le_bytes(digest[8 * i..8 * i + 8].try_into().unwrap());
        let bytes = |x: E| [x.c0.to_le_bytes(), x.c1.to_le_bytes()].concat();
        for k in 0..=RATE_SCALARS {
            let mut message = state.to_vec();
            for i in 0..k {
                fs.observe(f(i as u64 + 1));
                message.extend(bytes(f(i as u64 + 1)));
            }
            message.extend(std::array::from_fn::<u8, 4, _>(|i| u8::from(i < k)));
            assert_eq!(message.len(), 36 + 16 * k);
            let challenge = fs.sample();
            state = keccak256::hash(&message);
            assert_eq!(fs.state(), state, "{k} scalars");
            assert_eq!(challenge, E::new(lane(&state, 0), lane(&state, 1)));
        }
        // A fifth scalar steps the four before it, and joins the next step alone.
        let mut message = state.to_vec();
        for i in 0..5 {
            fs.observe(f(i + 9));
            if i < 4 {
                message.extend(bytes(f(i + 9)));
            }
        }
        message.extend([1, 1, 1, 1]);
        let full = keccak256::hash(&message);
        // A grind: the nonce waits after the fifth scalar, under its own tag.
        let nonce = fs.grind::<Sequential>(6).expect("six bits send a nonce");
        let message = [&full[..], &bytes(f(13)), &bytes(E::new(nonce, 0)), &[1, 4, 0, 0]].concat();
        state = keccak256::hash(&message);
        assert_eq!(fs.state(), state);
        assert_eq!(lane(&state, 2) & 63, 0, "the proof of work is the digest's third lane");
        assert_eq!(fs.sample(), E::new(lane(&state, 0), lane(&state, 1)));
    }

    #[test]
    fn fs_binds_the_public_input() {
        let iv = Digest(keccak256::hash(b"t")).words();
        let mut a = State::new(iv, pi(1));
        let mut b = State::new(iv, pi(2));
        assert_ne!(a.sample(), b.sample());
    }

    #[test]
    fn fs_binds_the_iv() {
        let mut a = State::new(Digest(keccak256::hash(b"t")).words(), pi(1));
        let mut b = State::new(Digest(keccak256::hash(b"u")).words(), pi(1));
        assert_ne!(a.sample(), b.sample());
    }

    #[test]
    fn fs_binds_order() {
        let mut a = State::from_label(b"t");
        a.observe(f(1));
        a.observe(f(2));
        let mut b = State::from_label(b"t");
        b.observe(f(2));
        b.observe(f(1));
        assert_ne!(a.sample(), b.sample());
    }

    /// The tags keep a sent zero apart from the zeroed rate, at every fill.
    #[test]
    fn fs_binds_length() {
        for n in 0..9u64 {
            let mut a = State::from_label(b"t");
            let mut b = State::from_label(b"t");
            for k in 0..n {
                a.observe(f(k + 1));
                b.observe(f(k + 1));
            }
            b.observe(E::new(0, 0));
            assert_ne!(a.sample(), b.sample(), "{n} scalars");
        }
    }

    #[test]
    fn grinding_bits_is_the_ceiling_log() {
        assert_eq!(
            [0, 1, 2, 8, 9, 31, 46, 64, 65, 1 << 20].map(grinding_bits),
            [0, 0, 0, 0, 1, 2, 3, 3, 4, 17]
        );
    }

    /// Whether `nonce` passes a `bits` grind from `state`, one permutation at a time.
    fn pow_bits_ok(state: &State, nonce: u64, bits: u32) -> bool {
        let mut probe = state.clone();
        probe.absorb(E::new(nonce, 0), DS_POW_NONCE);
        let mut block = probe.block();
        keccak256::keccak_f(&mut block);
        block[2] & ((1u64 << bits) - 1) == 0
    }

    #[test]
    fn pow_predicate() {
        let mut sp = State::new(Digest(keccak256::hash(b"t")).words(), pi(1));
        sp.observe(f(7));
        for bits in [2, 8, 10, 13, 17] {
            let mut clone = sp.clone();
            let good = clone.grind::<Sequential>(bits).unwrap();
            let expected = (0..=good).find(|&n| pow_bits_ok(&sp, n, bits)).unwrap();
            assert_eq!(good, expected, "smallest nonce at {bits} bits");
            // From inside a batch, as `grind_sample` resumes: the smallest passing nonce at least `from`.
            for from in [good + 1, 63] {
                let next = (from..).find(|&n| pow_bits_ok(&sp, n, bits)).unwrap();
                assert_eq!(
                    sp.clone().grind_from::<Sequential>(bits, from),
                    Some(next),
                    "from {from} at {bits} bits"
                );
            }
            // The grind's own permutation draws the next challenge, and the one after is fresh.
            let mut expected_state = sp.clone();
            expected_state.absorb(E::new(good, 0), DS_POW_NONCE);
            assert_eq!(clone.sample(), expected_state.sample());
            assert_eq!(clone.sample(), expected_state.sample());
        }
    }

    /// A grind of no bits is nothing: no nonce sent, the next challenge unchanged.
    #[test]
    fn a_zero_bit_grind_is_nothing() {
        let mut ground = ProverState::<E, Sequential>::from_label(b"t");
        let mut plain = ProverState::<E, Sequential>::from_label(b"t");
        ground.grind(0);
        assert_eq!(ground.sample(), plain.sample());
        assert!(ground.into_proof().is_empty());
    }
}
