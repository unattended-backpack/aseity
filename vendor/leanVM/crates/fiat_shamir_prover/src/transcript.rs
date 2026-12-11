//! Fiat-Shamir proof transport, prover side. `add_scalar` transmits and binds together, which is the only way anything enters the state: a transmitted value needs no separate absorb, a value derived from transmitted ones needs none either, and the statement rides the seed the state starts from. So there is no absorb-only method at all. A Merkle opening is authenticated by its tree and is not absorbed. The reading side is the `verifier` crate's transcript.

use std::marker::PhantomData;

use crate::merkle::{Hash, hash_to_scalars};
use crate::{FiatShamirState, Scalar, Search, grinding_bits};

/// Writes the proof's bytes, a scalar as the verifier's field element's two words and a Merkle opening as
/// [`crate::merkle::open`] gives it. The verifier reads the scalars from the front and the openings from the back, so
/// the openings follow the scalars, the last one first. A long grind searches on `S`.
///
/// # Hidden scalars
///
/// A zero-knowledge prover sends some scalars under a one-time pad (upstream's #620, ported to `main`).
///
/// - While hiding is on, each scalar travels as `x + key`, the pad's next key, used once. A key is one element of
///   `E`, so it pads one scalar: in `E`, addition is XOR of the two words.
/// - The state binds the padded value, which is all the proof carries.
/// - A grind's nonce is public and travels in the clear. A root is no scalar of the protocol: sending one while hiding
///   is on panics, as do running out of keys and hiding without keys.
pub struct ProverState<F, S> {
    fs: FiatShamirState<F>,
    proof: Vec<u8>,
    /// The openings so far, in protocol order.
    openings: Vec<Vec<u8>>,
    /// The one-time pad of a zero-knowledge prover.
    pad: Option<OneTimePad<F>>,
    search: PhantomData<S>,
}

/// One-time-pad keys, each used once, in order, while hiding is on.
struct OneTimePad<F> {
    keys: Vec<F>,
    /// Keys used so far.
    used: usize,
    /// Whether the next scalar travels under a key.
    hiding: bool,
}

impl<F: Scalar> OneTimePad<F> {
    /// `x + key`, the next key, used up.
    ///
    /// # Panics
    ///
    /// Panics when the keys run out.
    fn apply(&mut self, x: F) -> F {
        let key = *self.keys.get(self.used).expect("a key for every hidden scalar");
        self.used += 1;
        let ([x0, x1], [k0, k1]) = (x.to_limbs(), key.to_limbs());
        F::from_limbs([x0 ^ k0, x1 ^ k1])
    }
}

impl<F: Scalar, S: Search> ProverState<F, S> {
    /// `iv` and `public_input` seed the Fiat-Shamir state (see [`FiatShamirState::new`]).
    pub fn new(iv: [u64; 4], public_input: [u64; 4]) -> Self {
        Self::from_fs(FiatShamirState::new(iv, public_input))
    }

    /// A protocol with no public input of its own, seeded from `label` alone.
    pub fn from_label(label: &[u8]) -> Self {
        Self::from_fs(FiatShamirState::from_label(label))
    }

    fn from_fs(fs: FiatShamirState<F>) -> Self {
        Self {
            fs,
            proof: Vec::new(),
            openings: Vec::new(),
            pad: None,
            search: PhantomData,
        }
    }

    /// Take the one-time-pad keys of a zero-knowledge proof: the `i`-th scalar sent hidden is padded by `keys[i]`.
    ///
    /// # Panics
    ///
    /// Panics if keys were already given, which would reuse them.
    pub fn set_keys(&mut self, keys: Vec<F>) {
        assert!(self.pad.is_none(), "a prover takes its keys once");
        self.pad = Some(OneTimePad {
            keys,
            used: 0,
            hiding: false,
        });
    }

    /// Turn hiding on or off for the scalars sent next.
    ///
    /// # Panics
    ///
    /// Panics on turning hiding on without keys: no scalar may go out in the clear by mistake.
    pub fn set_hidden(&mut self, hidden: bool) {
        match &mut self.pad {
            Some(pad) => pad.hiding = hidden,
            None => assert!(!hidden, "hiding needs keys"),
        }
    }

    /// Whether the scalars sent next are hidden.
    pub fn is_hidden(&self) -> bool {
        self.pad.as_ref().is_some_and(|pad| pad.hiding)
    }

    /// Keys used so far.
    pub fn keys_used(&self) -> usize {
        self.pad.as_ref().map_or(0, |pad| pad.used)
    }

    /// The scalars written so far, which a verifier may replay. The openings come at the end, in [`Self::into_proof`].
    pub fn proof(&self) -> &[u8] {
        &self.proof
    }

    /// The proof as it would end here, openings included: what a zero-knowledge prover replays to record its own
    /// hidden section before the outer proof follows.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut proof = self.proof.clone();
        proof.extend(self.openings.iter().rev().flatten());
        proof
    }

    /// The proof as it stands: what [`Self::into_proof`] would return now. For a protocol that goes on past a proof
    /// it must first read back (a program opening, whose claim the verifier's own walk of the proof names).
    pub fn proof_so_far(&self) -> Vec<u8> {
        self.snapshot()
    }

    pub fn into_proof(mut self) -> Vec<u8> {
        self.proof.extend(self.openings.iter().rev().flatten());
        self.proof
    }

    fn send(&mut self, [c0, c1]: [u64; 2]) {
        self.proof.extend(verifier::E::new(c0, c1).to_bytes());
    }

    pub fn sample(&mut self) -> F {
        self.fs.sample()
    }

    pub fn sample_vec(&mut self, n: usize) -> Vec<F> {
        self.fs.sample_vec(n)
    }

    /// Send a Merkle opening ([`crate::merkle::open`]). Not absorbed: its binding is the tree itself.
    pub fn add_merkle_opening(&mut self, opening: Vec<u8>) {
        self.openings.push(opening);
    }

    /// Transmit a scalar into the proof AND bind it into the state (the two are
    /// inseparable: you cannot send without binding).
    #[inline]
    ///
    /// While hiding is on, `x` travels, and is bound, as `x + key`.
    pub fn add_scalar(&mut self, x: F) {
        let x = match self.pad.as_mut().filter(|pad| pad.hiding) {
            Some(pad) => pad.apply(x),
            None => x,
        };
        self.fs.observe(x);
        self.send(x.to_limbs());
    }

    pub fn add_scalars(&mut self, xs: &[F]) {
        for &x in xs {
            self.add_scalar(x);
        }
    }

    /// Transmit a root as its two scalars, not as a byte string, so the recursion guest replays
    /// one shape for every digest. Sending it is what binds it: no verifier absorbs a root
    /// separately.
    ///
    /// # Panics
    ///
    /// Panics while hiding is on: a padded root would bind nothing the verifier can check.
    pub fn add_root(&mut self, root: &Hash) {
        assert!(!self.is_hidden(), "a root travels in the clear");
        self.add_scalars(&hash_to_scalars(root));
    }

    /// Send one sumcheck round polynomial, as its COEFFICIENTS, constant first.
    ///
    /// The message is every coefficient but one: the running claim fixes the
    /// remaining one, which the verifier derives, so it is neither sent nor
    /// bound. Binding it would add nothing, being a function of the claim and the
    /// coefficients already bound. `eq` says whether the round's eq weight was
    /// factored out, which is what decides WHICH coefficient the claim fixes: a
    /// plain round has `h(0) + h(1) = Σ_{i≥1} c_i = claim`, which fixes `c_1`,
    /// and a round whose `eq` weight `r` was factored out has
    /// `(1 + r)·h(0) + r·h(1) = c_0 + r·Σ_{i≥1} c_i = claim`, which fixes `c_0`.
    ///
    /// Then the round's grind: the round's error is its degree over `|E|`, the degree of the whole round
    /// polynomial, eq factor included.
    pub fn add_round_poly(&mut self, coeffs: &[F], eq: bool) {
        assert!(coeffs.len() >= 2, "a round polynomial has at least two coefficients");
        let fixed = usize::from(!eq);
        for (i, &c) in coeffs.iter().enumerate() {
            if i != fixed {
                self.add_scalar(c);
            }
        }
        self.grind(grinding_bits((coeffs.len() - 1 + usize::from(eq)) as u128));
    }

    /// Proof-of-work grind of `bits` before the next challenge, which divides that verifier message's
    /// round-by-round error by `2^bits` (the prover must redo the work to re-roll it). Binds the nonce and
    /// transmits it as raw transport (already bound, so NOT re-absorbed). A grind of zero bits
    /// is nothing: no nonce, no permutation.
    pub fn grind(&mut self, bits: u32) {
        if let Some(nonce) = self.fs.grind::<S>(bits) {
            self.send([nonce, 0]);
        }
    }

    /// [`Self::grind`] of `bits > 0`, then [`Self::sample`], stepping past passing nonces whose challenge is not
    /// `usable`: a verifier accepts any passing nonce.
    pub fn grind_sample(&mut self, bits: u32, usable: impl Fn(F) -> bool) -> F {
        let mut from = 0;
        loop {
            let mut fs = self.fs.clone();
            let nonce = fs.grind_from::<S>(bits, from).expect("a grind of nonzero bits");
            let challenge = fs.sample();
            if usable(challenge) {
                self.fs = fs;
                self.send([nonce, 0]);
                return challenge;
            }
            from = nonce + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use verifier::{Digest, E, Transcript};

    type Prover = ProverState<E, crate::Sequential>;

    #[test]
    fn a_hidden_scalar_travels_padded_and_is_bound_as_sent() {
        // Two keys; one scalar clear, two hidden around a grind and its challenge, one clear again.
        //
        //     sent:   a        b + k0    nonce    c + k1    d
        //     hidden: no       yes       clear    yes       no
        let keys = [E::new(10, 20), E::new(40, 50)];
        let [a, b, c, d] = [1, 2, 3, 4].map(|i| E::new(i, 0));
        let mut ps = Prover::new([0; 4], [0; 4]);
        ps.set_keys(keys.to_vec());
        ps.add_scalar(a);
        ps.set_hidden(true);
        ps.add_scalar(b);
        ps.grind(4);
        let between = ps.sample();
        ps.add_scalar(c);
        ps.set_hidden(false);
        ps.add_scalar(d);
        let challenge = ps.sample();
        assert_eq!(ps.keys_used(), 2);
        let proof = ps.into_proof();

        // The verifier reads the padded values as they are, and draws the prover's challenge from them.
        let mut t = Transcript::new(&proof, Digest([0; 32]), Digest([0; 32]), true);
        t.set_hidden(true);
        assert_eq!(t.next_scalars(2).unwrap(), [a, b + keys[0]]);
        t.grind_check(4).unwrap();
        assert_eq!(t.sample(), between);
        assert_eq!(t.next_scalar().unwrap(), c + keys[1]);
        t.set_hidden(false);
        assert_eq!(t.next_scalar().unwrap(), d);
        assert_eq!(t.sample(), challenge);
        t.finish().unwrap();
    }

    #[test]
    fn hiding_refuses_what_it_cannot_pad() {
        let refused = |run: fn(&mut Prover)| {
            let mut ps = Prover::new([0; 4], [0; 4]);
            catch_unwind(AssertUnwindSafe(|| run(&mut ps))).is_err()
        };
        // A root sent while hiding is on would bind a value the verifier cannot check.
        assert!(refused(|ps| {
            ps.set_keys(vec![E::ONE; 2]);
            ps.set_hidden(true);
            ps.add_root(&[0u8; 32]);
        }));
        // One key, two hidden scalars: the second has no key and must not go out in the clear.
        assert!(refused(|ps| {
            ps.set_keys(vec![E::ONE]);
            ps.set_hidden(true);
            ps.add_scalar(E::ONE);
            ps.add_scalar(E::ONE);
        }));
        // No keys at all: hiding cannot be turned on.
        assert!(refused(|ps| ps.set_hidden(true)));
        // Keys are given once, so no key is ever reused.
        assert!(refused(|ps| {
            ps.set_keys(vec![E::ONE]);
            ps.set_keys(vec![E::ONE]);
        }));
    }
}
