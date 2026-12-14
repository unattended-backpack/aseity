//! The posted-batch standard's formats a machine itself reads (`docs/posted-standard.md`): an entry and its
//! credential's outputs, the running entries hash, the marker and the verdict chain. `hub::posted` re-exports them
//! beside the formats only the hub and its nodes use.

use super::Word;

/// A 16-byte tag cell: up to eight ASCII bytes, then zeros.
pub fn tag(text: &[u8]) -> [u8; 16] {
    assert!(text.len() <= 8, "a tag is at most eight bytes");
    let mut cell = [0u8; 16];
    cell[..text.len()].copy_from_slice(text);
    cell
}

/// A number as a word, big-endian.
pub fn number(n: u64) -> Word {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    word
}

/// An address as a word, right-aligned.
pub fn address(a: &[u8; 20]) -> Word {
    let mut word = [0; 32];
    word[12..].copy_from_slice(a);
    word
}

fn hash(parts: &[&[u8]]) -> Word {
    keccak256::hash(&parts.concat())
}

/// A tag: `H("hub/tag" | chain | hub | machine | secret | x)`.
pub fn credential_tag(chain: u64, hub: &[u8; 20], machine: u64, secret: &Word, x: &Word) -> Word {
    hash(&[&tag(b"hub/tag"), &number(chain), &address(hub), &number(machine), secret, x])
}

/// A disclosed key: `H("hub/dkey" | chain | hub | machine | secret)`.
pub fn disclosed_key(chain: u64, hub: &[u8; 20], machine: u64, secret: &Word) -> Word {
    hash(&[&tag(b"hub/dkey"), &number(chain), &address(hub), &number(machine), secret])
}

/// Where a machine is: the chain, the hub and the machine's index, which every tag, every disclosed key and the
/// machine's domain name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub chain: u64,
    pub hub: [u8; 20],
    pub machine: u64,
}

impl Place {
    /// The machine's domain, as the hub derives it: `H(H(chain, hub), machine)`.
    pub fn domain(&self) -> Word {
        hash(&[&hash(&[&number(self.chain), &address(&self.hub)]), &number(self.machine)])
    }

    /// The tag of `secret` and `x`: the standard's, of this machine.
    pub fn tag(&self, secret: &Word, x: &Word) -> Word {
        credential_tag(self.chain, &self.hub, self.machine, secret, x)
    }

    /// The key `secret` discloses on this machine.
    pub fn key(&self, secret: &Word) -> Word {
        disclosed_key(self.chain, &self.hub, self.machine, secret)
    }
}

/// The fields at the head of every credential's outputs.
pub const OUTPUT_HEAD: usize = 192;

/// A credential's outputs (`docs/posted-standard.md`, "Credential outputs").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outputs {
    pub msg_hash: Word,
    pub chain: u64,
    pub hub: [u8; 20],
    pub machine: u64,
    pub expiry: u64,
    pub tags: Vec<Word>,
    pub key: Option<Word>,
}

impl Outputs {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OUTPUT_HEAD + 32 * (self.tags.len() + 1));
        for word in [
            self.msg_hash,
            number(self.chain),
            address(&self.hub),
            number(self.machine),
            number(self.expiry),
            number(self.tags.len() as u64),
        ] {
            out.extend(word);
        }
        for tag in &self.tags {
            out.extend(tag);
        }
        if let Some(key) = &self.key {
            out.extend(key);
        }
        out
    }

    /// Outputs from their bytes, or `None` if they do not read: a head, `n` tags, then nothing or one key.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let word = |k: usize| -> Option<Word> { bytes.get(32 * k..32 * k + 32)?.try_into().ok() };
        let small = |k: usize| -> Option<u64> {
            let w = word(k)?;
            w[..24].iter().all(|&b| b == 0).then(|| u64::from_be_bytes(w[24..].try_into().unwrap()))
        };
        let hub: [u8; 20] = word(2)?[12..].try_into().ok()?;
        if word(2)?[..12].iter().any(|&b| b != 0) {
            return None;
        }
        let n = usize::try_from(small(5)?).ok()?;
        let rest = bytes.len().checked_sub(OUTPUT_HEAD)?;
        let key = match rest.checked_sub(32 * n)? {
            0 => None,
            32 => Some(word(6 + n)?),
            _ => return None,
        };
        Some(Self {
            msg_hash: word(0)?,
            chain: small(1)?,
            hub,
            machine: small(3)?,
            expiry: small(4)?,
            tags: (0..n).map(|k| word(6 + k)).collect::<Option<_>>()?,
            key,
        })
    }
}

/// The message word: `H(machine | kind | pid | H(outputs) | "hub/msg")`, 144 bytes.
pub fn message_word(machine: u64, kind: u64, pid: &Word, outputs: &[u8]) -> Word {
    message_word_of(machine, kind, pid, &keccak256::hash(outputs))
}

/// [`message_word`] from the outputs' hash.
pub fn message_word_of(machine: u64, kind: u64, pid: &Word, outputs: &Word) -> Word {
    hash(&[&number(machine), &number(kind), pid, outputs, &tag(b"hub/msg")])
}

/// A batch's entry, as the entry stream carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub machine: u64,
    pub kind: u64,
    pub pid: Word,
    pub outputs: Vec<u8>,
    pub payload: Vec<u8>,
}

/// The longest outputs or payload an entry carries: the longest stream the standard hashes (`Codec.MAX_BYTES`).
pub const MAX_STREAM: usize = 32_767;

/// The standard's stream hash (`Codec.flat`, `aseity::flat`): the bytes zero-padded to whole chunks of 272, then a
/// word whose first two bytes are the length, the low one first.
pub fn flat(stream: &[u8]) -> Word {
    let padded = stream.len().div_ceil(272) * 272;
    let mut data = vec![0u8; padded + 32];
    data[..stream.len()].copy_from_slice(stream);
    data[padded..padded + 8].copy_from_slice(&(stream.len() as u64).to_le_bytes());
    keccak256::hash(&data)
}

impl Entry {
    /// `H(entry) = H(machine | kind | pid | flat(outputs) | flat(payload))`, 160 bytes: a leaf reads the outputs and
    /// the payload as it reads any stream.
    pub fn hash(&self) -> Word {
        hash(&[&number(self.machine), &number(self.kind), &self.pid, &flat(&self.outputs), &flat(&self.payload)])
    }

    pub fn word(&self) -> Word {
        message_word(self.machine, self.kind, &self.pid, &self.outputs)
    }
}

/// A machine's running entries hash, one entry further: `H(e | H(entry))`, `entry` the entry's hash.
pub fn entries_step(e: &Word, entry: &Word) -> Word {
    hash(&[e, entry])
}

/// A machine's marker: `H(batchId | e_m | timestamp | "hub/bat")`, 112 bytes, `timestamp` the posting block's, by
/// which the machine counts its epochs.
pub fn marker(batch: &Word, e: &Word, time: u64) -> Word {
    hash(&[batch, e, &number(time), &tag(b"hub/bat")])
}

/// A verdict: accepted or rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accepted = 1,
    Rejected = 2,
}

/// The verdict chain, one batch further: `H(vacc | batchId | verdict)`.
pub fn verdict_step(vacc: &Word, batch: &Word, verdict: Verdict) -> Word {
    hash(&[vacc, batch, &number(verdict as u64)])
}

