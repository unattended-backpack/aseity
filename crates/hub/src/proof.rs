//! A node's proof, what it claims, and its native verification.

use super::deferred::DeferredBytecodeClaim;
use super::guest::unified_guest;
use super::statement::{Ends, Word, statement, statement_digest, word_fact, word_list, word_one};
use lean_vm_core::cpu::{from_scalar, public_input_bytes, to_scalar};

/// What a node proves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The machine of `domain`, which runs the app `program`, goes from `ends.before` to `ends.after`, having
    /// consumed its inbox up to `ends.inbox`: a lift's claim, and a chain's.
    One { program: Word, domain: Word, ends: Ends },
    /// Each of these words is some node's, in order: a bundle's claim.
    List(Vec<Word>),
    /// The fact program `program` states `fact`: a fact node's claim. It is about no machine.
    Fact { program: Word, fact: Word },
    /// A credential program `program` made the outputs of hash `outputs`, zero-knowledge, as a message of `kind` for
    /// `machine`: a message node's claim (`docs/posted-standard.md`, "Message word").
    Message { machine: u64, kind: u64, program: Word, outputs: Word },
    /// An aggregate of word `word`, under the deferred claim of hash `header`, verified over exactly the bytes of
    /// fingerprint `upload`, for the batch `batch`: a batch node's claim (`docs/posted-standard.md`, "Batch fact").
    Batch { batch: Word, upload: Word, header: Word, word: Word },
}

impl Claim {
    /// The word a node publishes for this claim.
    pub fn word(&self) -> Word {
        match self {
            Claim::One { program, domain, ends } => word_one(program, &statement(domain, ends)),
            Claim::List(words) => word_list(words),
            Claim::Fact { program, fact } => word_fact(program, fact),
            Claim::Message { machine, kind, program, outputs } => {
                super::posted::message_word_of(*machine, *kind, program, outputs)
            }
            Claim::Batch { batch, upload, header, word } => super::posted::batch_fact(batch, upload, header, word),
        }
    }
}

/// A proof of the hub's bytecode: a lift, a fact, a chain or a bundle.
#[derive(Clone, Debug)]
pub struct NodeProof {
    pub claim: Claim,
    /// The claim on the hub's stacked bytecode this node defers, which whoever verifies the proof discharges.
    pub(super) defer: DeferredBytecodeClaim,
    /// The VM proof.
    pub proof: Vec<u8>,
}

impl NodeProof {
    /// A node from its claim, the three limbs (`c0`, `c1`, `c2`) of each scalar [`Self::defer_point`] and
    /// [`Self::defer_value`] gave of it, and its VM proof: for a node kept as bytes. `None` if the point is not as
    /// long as a point is. Nothing else is checked here: [`Self::verify`] says whether it proves its claim.
    pub fn from_parts(claim: Claim, defer_point: &[[u64; 3]], defer_value: [u64; 3], proof: Vec<u8>) -> Option<Self> {
        if defer_point.len() != super::deferred::bytecode_vars() {
            return None;
        }
        let scalar = |limbs: &[u64; 3]| from_scalar(verifier::E::new(limbs[0], limbs[1], limbs[2]));
        let defer = DeferredBytecodeClaim {
            bytecode_point: defer_point.iter().map(scalar).collect(),
            bytecode_value: scalar(&defer_value),
        };
        Some(Self { claim, defer, proof })
    }

    /// A node that carries a claim and no proof: a leaf of a subtree whose proof is held above it, as each fact of a
    /// posted aggregate is in a settlement's tree. It proves nothing, and [`Self::verify`] says so.
    pub fn claim_only(claim: Claim) -> Self {
        Self { claim, defer: DeferredBytecodeClaim::leaf(), proof: Vec::new() }
    }

    /// The deferred claim's point, `log2` of the stacked bytecode's length long.
    pub fn defer_point(&self) -> Vec<verifier::E> {
        self.defer.bytecode_point.iter().map(to_scalar).collect()
    }

    /// The value the deferred claim gives the stacked bytecode at [`Self::defer_point`].
    pub fn defer_value(&self) -> verifier::E {
        to_scalar(&self.defer.bytecode_value)
    }

    /// The 32 bytes the VM proof is verified against.
    pub fn public_input(&self) -> [u8; 32] {
        public_input_bytes(&statement_digest(&self.claim.word(), &self.defer))
    }

    /// Whether this proves its claim, the way upstream verifies an aggregate: the VM proof, a pass over the hub's
    /// bytecode inside it, then a second pass for the deferred claim. The settlement contract makes neither pass: it
    /// opens the program commitment at both points instead (`program`).
    pub fn verify(&self) -> bool {
        if super::fake::passes(&self.proof) {
            return true;
        }
        let public_input = self.public_input();
        if let Err(error) = verifier::verify_execution(unified_guest().bytecode(), &public_input, &self.proof) {
            tracing::debug!(%error, "the proof does not verify");
            return false;
        }
        DeferredBytecodeClaim::recompute(self.defer.bytecode_point.clone()) == self.defer
    }
}

/// A node's bytes: what a page keeps of a message's proof, and could hand back to any operator.
/// `hubnode2` (`hubnode1` was the 128-bit field's), the kind of claim (1: one machine's span; 2: a list of words; 3: a fact; 4: a message, its machine and
/// kind as two big-endian words, then the program and the outputs' hash), the claim's words, the claim it
/// defers on the hub's bytecode (a count of coordinates, each three 64-bit words, then the value), the length of
/// the VM proof and the proof. Numbers are little-endian.
pub fn node_bytes(node: &NodeProof) -> Vec<u8> {
    let mut out = b"hubnode2".to_vec();
    match &node.claim {
        Claim::One { program, domain, ends } => {
            out.push(1);
            for word in [program, domain, &ends.before, &ends.after, &ends.inbox] {
                out.extend(word);
            }
        }
        Claim::List(words) => {
            out.push(2);
            out.push(words.len() as u8);
            for word in words {
                out.extend(word);
            }
        }
        Claim::Fact { program, fact } => {
            out.push(3);
            out.extend(program);
            out.extend(fact);
        }
        Claim::Message { machine, kind, program, outputs } => {
            out.push(4);
            for word in [&super::posted::number(*machine), &super::posted::number(*kind), program, outputs] {
                out.extend(word);
            }
        }
        Claim::Batch { batch, upload, header, word } => {
            out.push(5);
            for word in [batch, upload, header, word] {
                out.extend(word);
            }
        }
    }
    let point = node.defer_point();
    out.extend((point.len() as u16).to_le_bytes());
    for scalar in point.iter().chain([&node.defer_value()]) {
        out.extend(scalar.c0.to_le_bytes());
        out.extend(scalar.c1.to_le_bytes());
        out.extend(scalar.c2.to_le_bytes());
    }
    out.extend((node.proof.len() as u32).to_le_bytes());
    out.extend(&node.proof);
    out
}

/// A node from [`node_bytes`]' bytes, or `None` if they are not that. Whether it proves anything is
/// [`NodeProof::verify`]'s to say.
pub fn node_of(bytes: &[u8]) -> Option<NodeProof> {
    let mut rest = bytes.strip_prefix(b"hubnode2")?;
    let mut take = |n: usize| -> Option<&[u8]> {
        let (head, tail) = rest.split_at_checked(n)?;
        rest = tail;
        Some(head)
    };
    let word = |bytes: &[u8]| -> Word { bytes.try_into().expect("32 bytes were taken") };
    let claim = match take(1)?[0] {
        1 => {
            let words: Vec<Word> = (0..5).map(|_| take(32).map(word)).collect::<Option<_>>()?;
            let ends = Ends { before: words[2], after: words[3], inbox: words[4] };
            Claim::One { program: words[0], domain: words[1], ends }
        }
        2 => {
            let count = take(1)?[0] as usize;
            Claim::List((0..count).map(|_| take(32).map(word)).collect::<Option<_>>()?)
        }
        3 => {
            let program = take(32).map(word)?;
            Claim::Fact { program, fact: take(32).map(word)? }
        }
        4 => {
            let words: Vec<Word> = (0..4).map(|_| take(32).map(word)).collect::<Option<_>>()?;
            let small = |w: &Word| w[..24].iter().all(|&b| b == 0).then(|| u64::from_be_bytes(w[24..].try_into().unwrap()));
            Claim::Message { machine: small(&words[0])?, kind: small(&words[1])?, program: words[2], outputs: words[3] }
        }
        5 => {
            let words: Vec<Word> = (0..4).map(|_| take(32).map(word)).collect::<Option<_>>()?;
            Claim::Batch { batch: words[0], upload: words[1], header: words[2], word: words[3] }
        }
        _ => return None,
    };
    let coordinates = u16::from_le_bytes(take(2)?.try_into().ok()?) as usize;
    let mut scalars = Vec::with_capacity(coordinates + 1);
    for _ in 0..=coordinates {
        let c0 = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let c1 = u64::from_le_bytes(take(8)?.try_into().ok()?);
        let c2 = u64::from_le_bytes(take(8)?.try_into().ok()?);
        scalars.push([c0, c1, c2]);
    }
    let value = scalars.pop()?;
    let length = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
    let proof = take(length)?.to_vec();
    if !rest.is_empty() {
        return None;
    }
    NodeProof::from_parts(claim, &scalars, value, proof)
}
