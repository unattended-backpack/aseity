//! The verifier over a padded transcript: its own arithmetic, its hidden values a linear graph over the keys.
//!
//! A zero-knowledge prover sends some scalars as `x + key`, each key used once. The recorder runs the verifier's
//! arithmetic over such a transcript without knowing the keys:
//!
//! - a scalar read while hidden is the node `c + key_i`, `c` the value sent;
//! - a challenge and every public computation stay values of the inner verifier;
//! - a linear step on hidden values is one new node;
//! - a product or an inverse of hidden values is an auxiliary value, constrained by one row;
//! - an equality with a hidden side is one row, and so is a nonzero test.
//!
//! The rows form a rank-one system over the keys, which the outer proof proves the keys satisfy.
//!
//! What it records depends on the transcript's shape alone, never on a value: nothing is merged, sorted or dropped
//! by value, and a public factor of zero still makes its node.

use verifier::{E, Transcript, VerifierError};

use crate::ops::Ops;

/// An element as the recorder holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// A public value of the inner verifier.
    Public(E),
    /// A hidden value: a node of the record's graph.
    Hidden(Node),
}

/// A node of a record's graph: a hidden value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node(u32);

/// What a node's term refers to.
#[derive(Clone, Copy, Debug)]
enum Ref {
    /// An earlier node.
    Node(u32),
    /// The key of the `i`-th hidden scalar.
    Key(u32),
    /// The `j`-th auxiliary value.
    Aux(u32),
}

/// A hidden value: a constant plus at most two weighted terms.
#[derive(Clone, Copy, Debug)]
struct NodeDef {
    constant: E,
    terms: [Option<(Ref, E)>; 2],
}

/// One side of a constraint row.
#[derive(Clone, Copy, Debug)]
enum Operand {
    Const(E),
    Node(u32),
    Aux(u32),
}

/// An auxiliary value: what it is of its node operands, and how many nodes there were when it was made, which its
/// operands are among.
#[derive(Clone, Copy, Debug)]
struct AuxDef {
    kind: AuxKind,
    after: u32,
}

/// What an auxiliary value is of its node operands.
#[derive(Clone, Copy, Debug)]
enum AuxKind {
    /// `a * b`.
    Product(u32, u32),
    /// `1 / a`.
    Inverse(u32),
}

/// What the recorder recorded: a linear graph over the keys and auxiliary values, and the rows constraining them.
#[derive(Clone, Debug, Default)]
pub struct Record {
    nodes: Vec<NodeDef>,
    aux: Vec<AuxDef>,
    /// Every constraint row `A * B = C`, in the order made.
    rows: Vec<[Operand; 3]>,
    /// Hidden scalars read.
    n_keys: u32,
}

/// A record's rows pulled back onto the keys:
///
/// ```text
///     sum_x (w_A[x] A_x + w_B[x] B_x + w_C[x] C_x)  =  constant + sum_i keys[i] key_i
/// ```
///
/// Key `i` is the hidden scalars' then the auxiliary values': auxiliary value `j` is key `n_keys + j`.
#[derive(Clone, Debug)]
pub struct KeyWeights {
    pub constant: E,
    pub keys: Vec<E>,
}

/// Every node's and auxiliary value's value, as the prover computes them from its keys.
#[derive(Clone, Debug)]
pub struct Evaluation {
    nodes: Vec<E>,
    aux: Vec<E>,
}

impl Evaluation {
    /// Each auxiliary value, in the order made.
    pub fn aux(&self) -> &[E] {
        &self.aux
    }

    /// A hidden value's value.
    pub fn node(&self, node: Node) -> E {
        self.nodes[node.0 as usize]
    }
}

/// A hidden value's constant part and its key image.
#[doc(hidden)]
pub type Pair = (E, E);

impl Record {
    /// Hidden scalars read.
    pub fn n_keys(&self) -> usize {
        self.n_keys as usize
    }

    /// Auxiliary values made.
    pub fn n_aux(&self) -> usize {
        self.aux.len()
    }

    /// Nodes of the graph: the pull-back's length.
    pub fn n_nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Constraint rows recorded.
    pub fn n_rows(&self) -> usize {
        self.rows.len()
    }

    fn push_node(&mut self, constant: E, terms: [Option<(Ref, E)>; 2]) -> Node {
        let node = Node(u32::try_from(self.nodes.len()).expect("fewer than 2^32 nodes"));
        self.nodes.push(NodeDef { constant, terms });
        node
    }

    fn push_aux(&mut self, kind: AuxKind) -> u32 {
        let j = u32::try_from(self.aux.len()).expect("fewer than 2^32 auxiliary values");
        let after = u32::try_from(self.nodes.len()).expect("fewer than 2^32 nodes");
        self.aux.push(AuxDef { kind, after });
        j
    }

    /// The node `c + key_i` of the next hidden scalar, sent as `c`.
    fn hidden_scalar(&mut self, c: E) -> Node {
        let i = self.n_keys;
        self.n_keys += 1;
        self.push_node(c, [Some((Ref::Key(i), E::ONE)), None])
    }

    fn operand(value: Value) -> Operand {
        match value {
            Value::Public(e) => Operand::Const(e),
            Value::Hidden(Node(n)) => Operand::Node(n),
        }
    }

    /// The rows' three sides, `[A_x, B_x, C_x]` for every row, at the prover's evaluation.
    pub fn sides(&self, evaluation: &Evaluation) -> [Vec<E>; 3] {
        let value = |op: Operand| match op {
            Operand::Const(c) => c,
            Operand::Node(n) => evaluation.nodes[n as usize],
            Operand::Aux(j) => evaluation.aux[j as usize],
        };
        core::array::from_fn(|side| self.rows.iter().map(|row| value(row[side])).collect())
    }

    /// Every value from the hidden scalars' keys: what the prover knows.
    ///
    /// # Panics
    ///
    /// Panics unless there is a key per hidden scalar, or on the inverse of zero, which an honest proof never asks.
    pub fn evaluate(&self, keys: &[E]) -> Evaluation {
        assert_eq!(keys.len(), self.n_keys(), "a key per hidden scalar");
        let mut nodes: Vec<E> = Vec::with_capacity(self.nodes.len());
        let mut aux: Vec<E> = Vec::with_capacity(self.aux.len());
        let next_aux = |nodes: &[E], aux: &mut Vec<E>| {
            while let Some(def) = self.aux.get(aux.len()).filter(|def| def.after as usize == nodes.len()) {
                aux.push(match def.kind {
                    AuxKind::Product(a, b) => nodes[a as usize] * nodes[b as usize],
                    AuxKind::Inverse(a) => {
                        let a = nodes[a as usize];
                        assert_ne!(a, E::ZERO, "the inverse of zero");
                        a.inv()
                    }
                });
            }
        };
        for node in &self.nodes {
            next_aux(&nodes, &mut aux);
            let mut v = node.constant;
            for &(r, coefficient) in node.terms.iter().flatten() {
                v += coefficient
                    * match r {
                        Ref::Node(n) => nodes[n as usize],
                        Ref::Key(i) => keys[i as usize],
                        Ref::Aux(j) => aux[j as usize],
                    };
            }
            nodes.push(v);
        }
        next_aux(&nodes, &mut aux);
        Evaluation { nodes, aux }
    }

    /// Pull the rows' weights back onto the keys, auxiliary value `j` being `sent[j]` plus its key.
    ///
    /// Each node and each edge of the graph costs one product: the pass is linear in the record.
    ///
    /// # Panics
    ///
    /// Panics unless there is a weight per row on each side, and a sent value per auxiliary value.
    ///
    /// `linear` adds `sum coefficient * value` of hidden or public values beside the rows: the claims a single opening
    /// batches with the rows' claim.
    pub fn weigh(&self, sides: [&[E]; 3], sent: &[E], linear: &[(Value, E)]) -> KeyWeights {
        assert!(sides.iter().all(|w| w.len() == self.rows.len()), "a weight per row");
        assert_eq!(sent.len(), self.aux.len(), "a sent value per auxiliary value");
        let n_keys = self.n_keys();
        let mut constant = E::ZERO;
        let mut nodes = vec![E::ZERO; self.nodes.len()];
        let mut keys = vec![E::ZERO; n_keys + self.aux.len()];
        let on_aux = |keys: &mut [E], constant: &mut E, j: u32, w: E| {
            *constant += w * sent[j as usize];
            keys[n_keys + j as usize] += w;
        };

        for (x, row) in self.rows.iter().enumerate() {
            for (side, weights) in row.iter().zip(sides) {
                let w = weights[x];
                match *side {
                    Operand::Const(c) => constant += w * c,
                    Operand::Node(n) => nodes[n as usize] += w,
                    Operand::Aux(j) => on_aux(&mut keys, &mut constant, j, w),
                }
            }
        }
        for &(value, w) in linear {
            match value {
                Value::Public(c) => constant += w * c,
                Value::Hidden(Node(n)) => nodes[n as usize] += w,
            }
        }
        // A node's terms refer to earlier nodes, so every weight on a node is final when it is reached, latest first.
        for (n, node) in self.nodes.iter().enumerate().rev() {
            let w = nodes[n];
            constant += w * node.constant;
            for &(r, coefficient) in node.terms.iter().flatten() {
                let wc = w * coefficient;
                match r {
                    Ref::Node(m) => nodes[m as usize] += wc,
                    Ref::Key(i) => keys[i as usize] += wc,
                    Ref::Aux(j) => on_aux(&mut keys, &mut constant, j, wc),
                }
            }
        }
        KeyWeights { constant, keys }
    }
}

impl Record {
    /// [`Record::weigh`] read forward, as a guest with write-once memory reads it: the same pull-back, with key `i`
    /// mapped through `psi` at once, `(constant, sum_i keys[i] psi(i))`.
    ///
    /// Every node's value is the pair (its part with every key zero, its image under `key_i -> psi(i)`), computed from
    /// its terms', which come earlier; auxiliary value `j` is `(sent[j], psi(n_keys + j))`. With `psi` the slots'
    /// weights at a point, the image is the dense weight's evaluation there, all a key opening's verifier asks.
    ///
    /// `linear` adds `sum coefficient * value`, as in [`Record::weigh`].
    pub fn forward(&self, sides: [&[E]; 3], sent: &[E], psi: impl Fn(usize) -> E, linear: &[(Value, E)]) -> (E, E) {
        assert!(sides.iter().all(|w| w.len() == self.rows.len()), "a weight per row");
        assert_eq!(sent.len(), self.aux.len(), "a sent value per auxiliary value");
        let n_keys = self.n_keys();
        let aux = |j: u32| (sent[j as usize], psi(n_keys + j as usize));
        let mut values: Vec<(E, E)> = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            let mut value = (node.constant, E::ZERO);
            for &(r, coefficient) in node.terms.iter().flatten() {
                let (c, phi) = match r {
                    Ref::Node(m) => values[m as usize],
                    Ref::Key(i) => (E::ZERO, psi(i as usize)),
                    Ref::Aux(j) => aux(j),
                };
                value.0 += coefficient * c;
                value.1 += coefficient * phi;
            }
            values.push(value);
        }
        let (mut constant, mut image) = (E::ZERO, E::ZERO);
        for (x, row) in self.rows.iter().enumerate() {
            for (side, weights) in row.iter().zip(sides) {
                let (c, phi) = match *side {
                    Operand::Const(c) => (c, E::ZERO),
                    Operand::Node(n) => values[n as usize],
                    Operand::Aux(j) => aux(j),
                };
                constant += weights[x] * c;
                image += weights[x] * phi;
            }
        }
        for &(value, w) in linear {
            let (c, phi) = match value {
                Value::Public(c) => (c, E::ZERO),
                Value::Hidden(Node(n)) => values[n as usize],
            };
            constant += w * c;
            image += w * phi;
        }
        (constant, image)
    }
}

impl Record {
    /// Every node's pair (its part with every key zero, its image under `key_i -> psi(i)`) and every row's three
    /// sides' pairs, as [`Record::forward`] computes them: the oracle a guest's tape is tested against row by row.
    #[doc(hidden)]
    pub fn pairs(&self, sent: &[E], psi: impl Fn(usize) -> E) -> (Vec<Pair>, Vec<[Pair; 3]>) {
        let n_keys = self.n_keys();
        let aux = |j: u32| (sent[j as usize], psi(n_keys + j as usize));
        let mut values: Vec<(E, E)> = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            let mut value = (node.constant, E::ZERO);
            for &(r, coefficient) in node.terms.iter().flatten() {
                let (c, phi) = match r {
                    Ref::Node(m) => values[m as usize],
                    Ref::Key(i) => (E::ZERO, psi(i as usize)),
                    Ref::Aux(j) => aux(j),
                };
                value.0 += coefficient * c;
                value.1 += coefficient * phi;
            }
            values.push(value);
        }
        let rows = self
            .rows
            .iter()
            .map(|row| {
                row.map(|side| match side {
                    Operand::Const(c) => (c, E::ZERO),
                    Operand::Node(n) => values[n as usize],
                    Operand::Aux(j) => aux(j),
                })
            })
            .collect();
        (values, rows)
    }

    /// A value's pair among [`Record::pairs`]' nodes.
    #[doc(hidden)]
    pub fn pair(nodes: &[(E, E)], value: Value) -> (E, E) {
        match value {
            Value::Public(c) => (c, E::ZERO),
            Value::Hidden(Node(n)) => nodes[n as usize],
        }
    }
}

/// The verifier's arithmetic over a padded transcript, recording what it cannot check.
pub struct Recorder<'a> {
    transcript: Transcript<'a>,
    record: Record,
}

impl<'a> Recorder<'a> {
    pub fn new(transcript: Transcript<'a>) -> Self {
        Self {
            transcript,
            record: Record::default(),
        }
    }

    /// The record and the transcript, the latter to read on.
    pub fn finish(self) -> (Record, Transcript<'a>) {
        (self.record, self.transcript)
    }

    pub fn record(&self) -> &Record {
        &self.record
    }

    /// A hidden value as one node: a public one becomes a constant node.
    fn node(&mut self, v: Value) -> u32 {
        match v {
            Value::Hidden(Node(n)) => n,
            Value::Public(e) => self.record.push_node(e, [None, None]).0,
        }
    }
}

impl Ops for Recorder<'_> {
    type V = Value;

    fn constant(&mut self, e: E) -> Value {
        Value::Public(e)
    }

    fn add(&mut self, a: Value, b: Value) -> Value {
        let term = |n: Node| Some((Ref::Node(n.0), E::ONE));
        Value::Hidden(match (a, b) {
            (Value::Public(x), Value::Public(y)) => return Value::Public(x + y),
            (Value::Public(c), Value::Hidden(n)) | (Value::Hidden(n), Value::Public(c)) => {
                self.record.push_node(c, [term(n), None])
            }
            (Value::Hidden(m), Value::Hidden(n)) => self.record.push_node(E::ZERO, [term(m), term(n)]),
        })
    }

    fn scale(&mut self, a: Value, e: E) -> Value {
        match a {
            Value::Public(x) => Value::Public(x * e),
            Value::Hidden(n) => Value::Hidden(self.record.push_node(E::ZERO, [Some((Ref::Node(n.0), e)), None])),
        }
    }

    fn mul(&mut self, a: Value, b: Value) -> Value {
        match (a, b) {
            (Value::Public(x), Value::Public(y)) => Value::Public(x * y),
            (Value::Public(c), h @ Value::Hidden(_)) | (h @ Value::Hidden(_), Value::Public(c)) => self.scale(h, c),
            (Value::Hidden(Node(m)), Value::Hidden(Node(n))) => {
                let j = self.record.push_aux(AuxKind::Product(m, n));
                self.record
                    .rows
                    .push([Operand::Node(m), Operand::Node(n), Operand::Aux(j)]);
                Value::Hidden(self.record.push_node(E::ZERO, [Some((Ref::Aux(j), E::ONE)), None]))
            }
        }
    }

    fn require_eq(&mut self, a: Value, b: Value, error: VerifierError) -> Result<(), VerifierError> {
        if let (Value::Public(x), Value::Public(y)) = (a, b) {
            return if self.transcript.checked() && x != y {
                Err(error)
            } else {
                Ok(())
            };
        }
        let d = self.add(a, b);
        self.record
            .rows
            .push([Record::operand(d), Operand::Const(E::ONE), Operand::Const(E::ZERO)]);
        Ok(())
    }

    fn require_nonzero(&mut self, a: Value, error: VerifierError) -> Result<(), VerifierError> {
        if let Value::Public(x) = a {
            return if self.transcript.checked() && x == E::ZERO {
                Err(error)
            } else {
                Ok(())
            };
        }
        let n = self.node(a);
        let j = self.record.push_aux(AuxKind::Inverse(n));
        self.record
            .rows
            .push([Operand::Node(n), Operand::Aux(j), Operand::Const(E::ONE)]);
        Ok(())
    }

    fn public(&self, a: Value) -> Option<E> {
        match a {
            Value::Public(e) => Some(e),
            Value::Hidden(_) => None,
        }
    }

    fn next_scalar(&mut self) -> Result<Value, VerifierError> {
        let c = self.transcript.next_scalar()?;
        Ok(if self.transcript.is_hidden() {
            Value::Hidden(self.record.hidden_scalar(c))
        } else {
            Value::Public(c)
        })
    }

    crate::ops::forward_transcript!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use verifier::Digest;

    /// The forward pass equals the pull-back with linear terms beside the rows: hidden reads, products, an inverse,
    /// linear steps and public values, each weighed.
    #[test]
    fn the_forward_pass_is_the_pull_back_with_linear_terms() {
        let mut rng = StdRng::seed_from_u64(21);
        let mut r = || E::new(rng.random(), rng.random());
        let bytes: Vec<u8> = (0..8).flat_map(|_| r().to_bytes()).collect();
        let mut o = Recorder::new(Transcript::new(&bytes, Digest([0; 32]), Digest([0; 32]), false));
        o.set_hidden(true);
        let x: Vec<Value> = (0..6).map(|_| o.next_scalar().unwrap()).collect();
        let c = o.sample();
        let p = o.mul(x[0], x[1]);
        let q = o.add(p, x[2]);
        let q = o.scale(q, c);
        let k = o.constant(r());
        let s = o.add(q, k);
        o.require_nonzero(x[3], VerifierError::KeccakLayer).unwrap();
        let t = o.square(s);
        o.require_eq(t, x[4], VerifierError::KeccakLayer).unwrap();
        let u = o.add(x[5], t);
        let (record, _) = o.finish();
        let n = record.n_rows();
        let sides: [Vec<E>; 3] = core::array::from_fn(|_| (0..n).map(|_| r()).collect());
        let sides = [&sides[0][..], &sides[1][..], &sides[2][..]];
        let sent: Vec<E> = (0..record.n_aux()).map(|_| r()).collect();
        let linear = [(u, r()), (s, r()), (x[2], r()), (Value::Public(r()), r())];
        let psi: Vec<E> = (0..record.n_keys() + record.n_aux()).map(|_| r()).collect();
        let weights = record.weigh(sides, &sent, &linear);
        let image: E = weights.keys.iter().zip(&psi).map(|(&w, &p)| w * p).sum();
        assert_eq!(
            record.forward(sides, &sent, |i| psi[i], &linear),
            (weights.constant, image)
        );

        // And the pull-back is the linear form itself: at random keys, with each auxiliary value sent as its value
        // plus its own key, the weighed rows and terms are the constant plus the keys weighed.
        let keys: Vec<E> = (0..record.n_keys()).map(|_| r()).collect();
        let evaluation = record.evaluate(&keys);
        let aux_keys: Vec<E> = (0..record.n_aux()).map(|_| r()).collect();
        let sent: Vec<E> = evaluation.aux().iter().zip(&aux_keys).map(|(&a, &k)| a + k).collect();
        let weights = record.weigh(sides, &sent, &linear);
        let values = record.sides(&evaluation);
        let mut lhs = E::ZERO;
        for side in 0..3 {
            for x in 0..n {
                lhs += sides[side][x] * values[side][x];
            }
        }
        for &(value, w) in &linear {
            lhs += w * match value {
                Value::Public(c) => c,
                Value::Hidden(node) => evaluation.node(node),
            };
        }
        let rhs = weights.constant
            + keys
                .iter()
                .chain(&aux_keys)
                .zip(&weights.keys)
                .map(|(&k, &w)| k * w)
                .sum::<E>();
        assert_eq!(lhs, rhs);
    }
}
