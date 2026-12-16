//! The verifier's arithmetic as a trait, so that one walk runs plain (every value public, every check made) or
//! recorded (hidden values a graph, the checks on them rows).

use verifier::{Digest, E, K, Transcript, VerifierError};

/// Arithmetic over the inner verifier's values, and its transcript.
pub trait Ops {
    /// A value: public, or one the recorder only names.
    type V: Copy + core::fmt::Debug;

    fn constant(&mut self, e: E) -> Self::V;
    fn add(&mut self, a: Self::V, b: Self::V) -> Self::V;
    /// `a * e`, `e` public.
    fn scale(&mut self, a: Self::V, e: E) -> Self::V;
    fn mul(&mut self, a: Self::V, b: Self::V) -> Self::V;
    /// Check `a == b` where both are public; otherwise record it.
    fn require_eq(&mut self, a: Self::V, b: Self::V, error: VerifierError) -> Result<(), VerifierError>;
    /// Check `a != 0` where it is public; otherwise record it.
    fn require_nonzero(&mut self, a: Self::V, error: VerifierError) -> Result<(), VerifierError>;
    /// The value, if it is public.
    fn public(&self, a: Self::V) -> Option<E>;

    /// The next scalar: hidden if the transcript is in its hidden section.
    fn next_scalar(&mut self) -> Result<Self::V, VerifierError>;
    /// The next digest: a commitment's root, always in the clear.
    fn next_digest(&mut self) -> Result<Digest, VerifierError>;
    fn sample(&mut self) -> E;
    fn grind_check(&mut self, bits: u32) -> Result<(), VerifierError>;
    fn checked(&self) -> bool;
    fn set_hidden(&mut self, hidden: bool);
    fn is_hidden(&self) -> bool;
    fn scalars_read(&self) -> usize;
    /// Read the opened rows at `queries` of a tree of `2^height` leaves against `root`.
    fn merkle(
        &mut self,
        root: Digest,
        height: usize,
        queries: &[u64],
        row_words: usize,
        leaf_words: usize,
    ) -> Result<Vec<Vec<K>>, VerifierError>;

    fn next_scalars(&mut self, count: usize) -> Result<Vec<Self::V>, VerifierError> {
        (0..count).map(|_| self.next_scalar()).collect()
    }

    fn samples(&mut self, count: usize) -> Vec<E> {
        (0..count).map(|_| self.sample()).collect()
    }

    fn zero(&mut self) -> Self::V {
        self.constant(E::ZERO)
    }

    fn sum(&mut self, values: &[Self::V]) -> Self::V {
        let mut acc = self.zero();
        for &v in values {
            acc = self.add(acc, v);
        }
        acc
    }

    /// `sum_i weights[i] values[i]`, the weights public.
    fn dot(&mut self, weights: &[E], values: &[Self::V]) -> Self::V {
        assert_eq!(weights.len(), values.len());
        let mut acc = self.zero();
        for (&w, &v) in weights.iter().zip(values) {
            let wv = self.scale(v, w);
            acc = self.add(acc, wv);
        }
        acc
    }

    /// `sum_i coefficients[i] x^i`, by Horner.
    fn poly_eval(&mut self, coefficients: &[Self::V], x: E) -> Self::V {
        let mut acc = self.zero();
        for &c in coefficients.iter().rev() {
            let ax = self.scale(acc, x);
            acc = self.add(ax, c);
        }
        acc
    }

    fn square(&mut self, a: Self::V) -> Self::V {
        self.mul(a, a)
    }
}

/// The transcript methods of an [`Ops`] whose transcript is the field `transcript`.
macro_rules! forward_transcript {
    () => {
        fn next_digest(&mut self) -> Result<verifier::Digest, VerifierError> {
            self.transcript.next_digest()
        }
        fn sample(&mut self) -> E {
            self.transcript.sample()
        }
        fn grind_check(&mut self, bits: u32) -> Result<(), VerifierError> {
            self.transcript.grind_check(bits)
        }
        fn checked(&self) -> bool {
            self.transcript.checked()
        }
        fn set_hidden(&mut self, hidden: bool) {
            self.transcript.set_hidden(hidden)
        }
        fn is_hidden(&self) -> bool {
            self.transcript.is_hidden()
        }
        fn scalars_read(&self) -> usize {
            self.transcript.scalars_read()
        }
        fn merkle(
            &mut self,
            root: verifier::Digest,
            height: usize,
            queries: &[u64],
            row_words: usize,
            leaf_words: usize,
        ) -> Result<Vec<Vec<verifier::K>>, VerifierError> {
            self.transcript.merkle(root, height, queries, row_words, leaf_words)
        }
    };
}
pub(crate) use forward_transcript;

/// The plain verifier: every value public, every check made (where the transcript is checked).
pub struct Plain<'a> {
    pub transcript: Transcript<'a>,
}

impl Ops for Plain<'_> {
    type V = E;

    fn constant(&mut self, e: E) -> E {
        e
    }
    fn add(&mut self, a: E, b: E) -> E {
        a + b
    }
    fn scale(&mut self, a: E, e: E) -> E {
        a * e
    }
    fn mul(&mut self, a: E, b: E) -> E {
        a * b
    }
    fn require_eq(&mut self, a: E, b: E, error: VerifierError) -> Result<(), VerifierError> {
        if self.transcript.checked() && a != b {
            Err(error)
        } else {
            Ok(())
        }
    }
    fn require_nonzero(&mut self, a: E, error: VerifierError) -> Result<(), VerifierError> {
        if self.transcript.checked() && a == E::ZERO {
            Err(error)
        } else {
            Ok(())
        }
    }
    fn public(&self, a: E) -> Option<E> {
        Some(a)
    }
    fn next_scalar(&mut self) -> Result<E, VerifierError> {
        self.transcript.next_scalar()
    }

    forward_transcript!();
}
