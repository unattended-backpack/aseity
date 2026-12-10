//! What the coins leaf (`guests/coins.py`) is told: the machine's run over some messages as the leaf's hint
//! streams.
//!
//! This follows the leaf, not the reference: the leaf computes every check of a transfer whatever the others
//! say, and spends and makes coins on roots it keeps only if all pass, so it wants an id's leaf and path even
//! for a transfer that will do nothing. What the two make of a message is compared at the end ([`leaf`] panics if
//! they differ): the leaf's way and the reference's are two programs for one function.
//!
//! The leaf pops, in this order: the number of messages (`cs_messages`), the configuration before
//! (`cs_config`), then for each message its two streams, each as its chunk count (`cs_chunks`), its length
//! (`cs_length`) and its chunks (`cs_block`), and whether it is witnessed (`cs_witnessed`). Then for a mint, its id's leaf (`cs_leaf`) and siblings
//! (`cs_path`). For a transfer: each coin spent, its leaf (`cs_leaf`), siblings (`cs_path`) and, if it holds a
//! coin, the coin (`cs_coin`); the bytes of the signature's message digest that nothing reads (`sp_unused`);
//! every layer's codeword digits (`digits`); then for each coin it would make whose value is not zero, its id's
//! leaf (`cs_leaf`) and siblings (`cs_path`).

use coins::{BODY_BYTES, CHUNK, Coin, Id, Key, Ledger, MINT, MINT_BYTES, Posting, SIGNATURE_BYTES, SPENT, Word, ZERO, cell};
use lean_sphincs::internals as sp;
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use machine::gpow;
use verifier::E;

/// Named hint streams, as a prover takes them.
pub type Streams = Vec<(String, Vec<Vec<E>>)>;

/// The most messages a leaf consumes: one less than the leaf's `CS_MESSAGES`.
pub const MAX_MESSAGES: usize = 1024;

/// A run of messages, as the leaf proves it.
#[derive(Clone, Debug)]
pub struct Leaf {
    /// The hash of the configuration before the first message.
    pub before: Word,
    /// The hash of the configuration after the last.
    pub after: Word,
    /// The inbox's accumulator after the last.
    pub inbox: Word,
    pub streams: Streams,
}

#[derive(Default)]
struct Hints(Streams);

impl Hints {
    fn push(&mut self, name: &str, entry: Vec<E>) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, entries)) => entries.push(entry),
            None => self.0.push((name.to_string(), vec![entry])),
        }
    }
}

/// Sixteen bytes as a cell.
fn cell_of(bytes: &[u8]) -> E {
    E::new(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
    )
}

fn cells(bytes: &[u8]) -> Vec<E> {
    bytes.chunks(16).map(cell_of).collect()
}

fn power(n: u64) -> E {
    E::from(gpow(n))
}

fn configuration(ledger: &Ledger) -> Vec<E> {
    let mut out = cells(&ledger.tree.root());
    out.extend(cells(&ledger.inbox));
    out
}

fn stream(hints: &mut Hints, stream: &[u8]) {
    let count = stream.len().div_ceil(CHUNK);
    hints.push("cs_chunks", vec![power(count as u64)]);
    hints.push("cs_length", vec![cell_of(&cell(stream.len() as u64))]);
    let mut padded = stream.to_vec();
    padded.resize(count * CHUNK, 0);
    for chunk in padded.chunks(CHUNK) {
        hints.push("cs_block", cells(chunk));
    }
}

/// A cell's low 32 bits as a number, and whether it has no others: the leaf's `cs_bits`.
fn number(cell: &[u8]) -> (u32, bool) {
    (u32::from_le_bytes(cell[..4].try_into().unwrap()), cell[4..16].iter().all(|&b| b == 0))
}

fn path(hints: &mut Hints, ledger: &Ledger, id: &Id) {
    hints.push("cs_leaf", cells(&ledger.tree.leaf(id)));
    hints.push("cs_path", ledger.tree.path(id).iter().flat_map(|word| cells(word)).collect());
}

/// The leaf's `cs_spend`: the coin's value and whether it was unspent and the key's, marked spent if it was.
fn spend(hints: &mut Hints, ledger: &mut Ledger, id: &Id, owner: &Key) -> (u32, bool) {
    path(hints, ledger, id);
    let Some(coin) = ledger.coins.get(id).copied() else {
        let leaf = ledger.tree.leaf(id);
        assert!(leaf == ZERO || leaf == SPENT, "a leaf that is neither is a coin's");
        return (0, false);
    };
    let mut entry = cells(&coin.owner);
    entry.push(cell_of(&cell(coin.value.into())));
    hints.push("cs_coin", entry);
    if coin.owner != *owner {
        return (0, false);
    }
    ledger.tree.set(id, SPENT);
    ledger.coins.remove(id);
    (coin.value, true)
}

/// The leaf's `cs_make`: whether the id was free, the coin made if it was.
fn make(hints: &mut Hints, ledger: &mut Ledger, id: &Id, owner: &Key, value: u32) -> bool {
    if value == 0 {
        return true;
    }
    path(hints, ledger, id);
    if ledger.tree.leaf(id) != ZERO {
        return false;
    }
    let coin = Coin { owner: *owner, value };
    ledger.tree.set(id, coin.leaf());
    ledger.coins.insert(*id, coin);
    true
}

/// The leaf's `cs_verify`: what it is told, and what it returns. It goes through every layer whatever the ones
/// below say, as the leaf does, where upstream's `verify` stops at the first that fails.
fn verify(hints: &mut Hints, owner: &Key, digest: &[u8; 32], stream: &[u8]) -> bool {
    let (bytes, clean) = coins::unpad(stream);
    let signature = LeanSphincsSignature::from_bytes(&bytes);
    let key = LeanSphincsPublicKey::from_bytes(owner);
    let seed = sp::pk_seed(&key);
    let hashed = sp::h_msg(sp::sig_randomizer(&signature), seed, sp::pk_root(&key), digest);
    // The bytes of the second call's low lane past the digest (upstream's `SP_LANE_END` is 40).
    hints.push("sp_unused", hashed[sp::DIGEST_BYTES..40].iter().map(|&b| power(b.into())).collect());
    let (index, leaves) = sp::digest_fields(&hashed);
    let mut signed = sp::fors_recover(seed, index, &leaves, sp::sig_fors(&signature), |_| ());
    let mut admissible = true;
    for (layer, layer_signature) in sp::sig_layers(&signature).iter().enumerate() {
        let one_time = sp::OtsKey::of_index(layer, index);
        // Enc(K, M, c), as upstream's `encode` before it asks whether the digits are a codeword.
        let mut encoder = sp::hasher(seed, &one_time.adrs(sp::WOTS_ENC));
        encoder.update(&signed);
        encoder.update(&layer_signature.counter().to_be_bytes());
        let encoding = u128::from_be_bytes(keccak256::truncate(encoder.finalize()));
        let digits: [usize; sp::V] =
            std::array::from_fn(|i| ((encoding >> (sp::W * (sp::V - 1 - i))) & (sp::CHAIN_LEN as u128 - 1)) as usize);
        for digit in digits {
            hints.push("digits", vec![power(digit as u64)]);
        }
        admissible &= digits.iter().sum::<usize>() == sp::TARGET_SUM;
        // The chains walked from where the digits say, whether or not the digits are a codeword.
        let chain = one_time.adrs(sp::WOTS_HASH);
        let ends: [sp::Digest; sp::V] = std::array::from_fn(|i| {
            let at = chain.with_chain(i as u32);
            (digits[i]..sp::CHAIN_LEN - 1)
                .fold(layer_signature.wots()[i], |value, from| sp::th(seed, &at.with_hash(from as u32), &value))
        });
        let leaf = sp::th_digests(seed, &one_time.adrs(sp::WOTS_PK), &ends);
        signed = sp::tree_fold(seed, &one_time, leaf, sp::sig_path(&signature, layer), |_| ());
    }
    let good = clean && admissible && signed == *sp::pk_root(&key);
    assert_eq!(good, coins::signed(owner, digest, stream), "the leaf's verifier and upstream's agree");
    good
}

/// The leaf's `cs_message`, on the machine itself.
fn message(hints: &mut Hints, ledger: &mut Ledger, domain: &Word, posting: &Posting) {
    let (first, second) = (posting.first.as_slice(), posting.second.as_slice());
    stream(hints, first);
    stream(hints, second);
    hints.push("cs_witnessed", vec![E::new(u64::from(posting.witnessed), 0)]);
    let inbox = coins::hash(&ledger.inbox, &posting.commitment());
    if first.len() == MINT_BYTES {
        let mut made = ledger.clone();
        let owner: Key = first[16..48].try_into().unwrap();
        let free = make(hints, &mut made, &coins::mint_id(&owner, first[48..64].try_into().unwrap()), &owner, MINT);
        if first[..16] == cell(0) && free {
            *ledger = made;
        }
    } else if first.len() == BODY_BYTES && second.len() == SIGNATURE_BYTES {
        // Everything is computed on a copy: it is the machine's only if every check passes.
        let mut spent = ledger.clone();
        let (a, b): (Id, Id) = (first[16..48].try_into().unwrap(), first[48..80].try_into().unwrap());
        let owner: Key = first[80..112].try_into().unwrap();
        let to: Key = first[112..144].try_into().unwrap();
        let (amount, amount_small) = number(&first[144..160]);
        let kind = first[..16] == cell(1);
        let (value_a, had_a) = spend(hints, &mut spent, &a, &owner);
        let (value_b, had_b) = if a == b { (0, true) } else { spend(hints, &mut spent, &b, &owner) };
        let held = u64::from(value_a) + u64::from(value_b);
        let fair = held >> 32 == 0 && u64::from(amount) <= held;
        // The leaf's `cs_rest`: the difference modulo 2^32, whatever `fair` says.
        let rest = held.wrapping_sub(u64::from(amount)) as u32;
        let digest = coins::digest(domain, first);
        let signed = verify(hints, &owner, &digest, second);
        let free_paid = make(hints, &mut spent, &coins::out_id(&digest, 0), &to, amount);
        let free_change = make(hints, &mut spent, &coins::out_id(&digest, 1), &owner, rest);
        if kind && amount_small && had_a && had_b && fair && signed && free_paid && free_change {
            *ledger = spent;
        }
    }
    ledger.inbox = inbox;
}

/// The machine's run over `messages` (each its two streams, posted whole), as the leaf proves it. The machine is
/// left after the last of them.
pub fn leaf(ledger: &mut Ledger, domain: &Word, messages: &[(Vec<u8>, Vec<u8>)]) -> Leaf {
    let postings: Vec<Posting> = messages.iter().map(|(first, second)| Posting::whole(first, second)).collect();
    leaf_of(ledger, domain, &postings)
}

/// The machine's run over `postings`, as the leaf proves it. A witnessed posting must be one the machine may
/// consume ([`Ledger::witnessable`]): no proof includes another, and this panics on one.
pub fn leaf_of(ledger: &mut Ledger, domain: &Word, postings: &[Posting]) -> Leaf {
    let messages = postings;
    assert!(messages.len() <= MAX_MESSAGES);
    let mut hints = Hints::default();
    hints.push("cs_messages", vec![power(messages.len() as u64)]);
    hints.push("cs_config", configuration(ledger));
    let before = ledger.configuration();
    let mut reference = ledger.clone();
    for posting in messages {
        message(&mut hints, ledger, domain, posting);
        reference.take(domain, posting).expect("a witnessed posting is one the machine may consume");
        assert_eq!(ledger.configuration(), reference.configuration(), "the leaf's way and the reference's agree");
    }
    Leaf {
        before,
        after: ledger.configuration(),
        inbox: ledger.inbox,
        streams: hints.0,
    }
}
