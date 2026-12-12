//! What the coins leaf (`guests/coins.py`) is told: the machine's run over some messages as the leaf's hint
//! streams.
//!
//! This follows the leaf, not the reference: the leaf computes every check of a transfer whatever the others
//! say, and spends and makes coins on roots it keeps only if all pass, so it wants an id's leaf and path even
//! for a transfer that will do nothing. What the two make of a message is compared at the end ([`leaf`] panics if
//! they differ): the leaf's way and the reference's are two programs for one function.
//!
//! The wrapper pops the ledger the run starts from (`as_ledger`). The leaf pops the number of messages
//! (`cs_messages`) and the root before (`cs_config`), then for each message its two streams, each as its chunk
//! count (`cs_chunks`), its length (`cs_length`) and its chunks (`cs_block`), and its entry as the standard takes
//! it (`as_entry`, and `as_from` for a queued one). For a deposit-shaped message that holds wei, its id's leaf
//! (`cs_leaf`) and siblings (`cs_path`). For a transfer or a withdrawal: each coin spent, its leaf (`cs_leaf`),
//! siblings (`cs_path`) and, if it holds a coin, the coin (`cs_coin`); what the signature's check is told of what
//! follows from the stream ([`verify`]); then for each coin it would make whose value is not zero, its id's leaf
//! (`cs_leaf`) and siblings (`cs_path`). Every exit made, a refund's
//! or a withdrawal's, pops its siblings in the outbox (`as_path`).

use aseity::{Entry, Hints};
use coins::{BODY_BYTES, CHUNK, Coin, Id, KIND_TRANSFER, KIND_WITHDRAW, Key, Ledger, MINT_BYTES, Posting, SIGNATURE_BYTES, SPENT, Word, ZERO, cell, flat};
use lean_sphincs::MESSAGE_LEN;
use lean_sphincs::internals as sp;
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

fn path(hints: &mut Hints, ledger: &Ledger, id: &Id) {
    hints.push("cs_leaf", cells(&ledger.tree.leaf(id)));
    hints.push("cs_path", ledger.tree.path(id).iter().flat_map(|word| cells(word)).collect());
}

/// The leaf's `cs_spend`: the coin's value and whether it was unspent and the key's, marked spent if it was.
fn spend(hints: &mut Hints, ledger: &mut Ledger, id: &Id, owner: &Key) -> (Word, bool) {
    path(hints, ledger, id);
    let Some(coin) = ledger.coins.get(id).copied() else {
        let leaf = ledger.tree.leaf(id);
        assert!(leaf == ZERO || leaf == SPENT, "a leaf that is neither is a coin's");
        return (ZERO, false);
    };
    hints.push("cs_coin", [cells(&coin.owner), cells(&coin.value)].concat());
    if coin.owner != *owner {
        return (ZERO, false);
    }
    ledger.tree.set(id, SPENT);
    ledger.coins.remove(id);
    (coin.value, true)
}

/// The leaf's `cs_make`: whether the id was free, the coin made if it was.
fn make(hints: &mut Hints, ledger: &mut Ledger, id: &Id, owner: &Key, value: &Word) -> bool {
    if *value == ZERO {
        return true;
    }
    path(hints, ledger, id);
    if ledger.tree.leaf(id) != ZERO {
        return false;
    }
    let coin = Coin { owner: *owner, value: *value };
    ledger.tree.set(id, coin.leaf());
    ledger.coins.insert(*id, coin);
    true
}

/// `BE32(v)` at lane bit 32, where an address's `w3` sits in its lane 4 (upstream's `index_word`).
fn index_word(v: u64) -> E {
    E::new(u64::from((v as u32).swap_bytes()) << 32, 0)
}

/// `BE24(v)` in the low lane, where lane 3 holds a tree number (upstream's `tree_word`).
fn tree_word(v: u64) -> E {
    E::new((v & 255) << 16 | (v >> 8 & 255) << 8 | (v >> 16 & 255), 0)
}

/// A key's grid as upstream hints it (`key_grid`): the grid cells from 1 on that hold only values, then the edges, a
/// lane each: grid cell 0's high limb and, where the values end halfway through a cell, that cell's low limb.
fn key_grid(values: &[u8]) -> (Vec<E>, Vec<E>) {
    let padded: Vec<u8> = keccak256::pad(&[&[0; sp::PREFIX_LEN][..], values].concat()).chain([0; 8]).collect();
    let lanes: Vec<u64> = padded.as_chunks::<8>().0.iter().map(|lane| u64::from_le_bytes(*lane)).collect();
    let cell = |k: usize| E::new(lanes[2 * k + 4], lanes[2 * k + 5]);
    let end = 8 + values.len();
    let mut edges = vec![E::new(cell(0).c1, 0)];
    if end % 16 == 8 {
        edges.push(E::new(cell(end / 16).c0, 0));
    }
    ((1..end / 16).map(cell).collect(), edges)
}

/// The top layer's leaf windows, bits 0 to 2, 3 to 10 and 11 to 17 (upstream's `SP_TOP_WINDOWS`).
const TOP_WINDOWS: [u64; 3] = [7, 255 << 3, 127 << 11];

/// The leaf's `cs_verify`: what it is told, and what it returns. The stream gives the key and the signature; the leaf
/// is told what follows from them, as upstream's `lean_sphincs_hints_at` tells its verifier, less what the stream
/// holds: the index's pieces and windows (`sp_index`, `sp_index_windows`), each FORS leaf index's halves
/// (`sp_fors_windows`), the message digest's unused lane (`sp_junk`), the top leaf's windows as a tree number and as
/// address words (`sp_g`, `sp_top_q`), each FORS tree's high half's address words (`sp_fors_q`), the FORS key's grid
/// (`sp_roots`, `sp_roots_edges`), and each layer's digits (`sp_digits`). It goes through every layer whatever the
/// ones below say, as the leaf does.
fn verify(hints: &mut Hints, owner: &Key, digest: &[u8; 32], stream: &[u8]) -> bool {
    let good = verify_message(hints, owner, &coins::message(digest), stream);
    assert_eq!(good, coins::signed(owner, digest, stream), "the leaf's verifier and upstream's agree");
    good
}

/// What `cs_verify` is told of a signature of any 36-byte message, as [`verify`] tells it of a coins message, and
/// whether the signature is good: for the test that runs Ark's vectors through the guest (`tests/vectors.rs`).
#[doc(hidden)]
pub fn signature_hints(owner: &Key, message: &[u8; MESSAGE_LEN], stream: &[u8]) -> (Streams, bool) {
    let mut hints = Hints::default();
    let good = verify_message(&mut hints, owner, message, stream);
    (hints.0, good)
}

fn verify_message(hints: &mut Hints, owner: &Key, message: &[u8; MESSAGE_LEN], stream: &[u8]) -> bool {
    use sp::{CHAIN_LEN, FORS_HEIGHT, MD_BYTES};
    let (key, signature, clean) = coins::unpad(stream);
    let (seed, r) = (sp::pk_seed(&key), sp::sig_randomizer(&signature));
    let hashed = sp::message_digest(r, seed, sp::pk_root(&key), message);
    let (idx, leaves) = sp::digest_fields(&hashed);
    let (l0, l1, l2) = (idx % 32, (idx >> 5) % 32, idx >> 10);
    let windows = [
        u64::from(hashed[MD_BYTES + 3] & !31) | l0,
        l1,
        l2 % 8,
        (l2 >> 3) % 256,
        u64::from(hashed[MD_BYTES] & 0x80) | l2 >> 11,
    ];
    let half = 1 << (FORS_HEIGHT / 2);
    let [_, mid, high] = TOP_WINDOWS;
    let top_q = (1..=mid.trailing_zeros()).map(|z| index_word((l2 & mid) >> z));
    let top_q = top_q.chain((1..=high.trailing_zeros()).map(|z| index_word((l2 & high) >> z)));
    hints.push("sp_index", [l0, l1, l2, l2 >> 3, l2 >> 11].map(|v| E::new(v, 0)).to_vec());
    hints.push("sp_index_windows", windows.map(power).to_vec());
    hints.push(
        "sp_fors_windows",
        leaves.iter().flat_map(|&s| [power((s % half) as u64), power((s / half) as u64)]).collect(),
    );
    hints.push("sp_junk", vec![E::new(u64::from_le_bytes(hashed[24..].try_into().unwrap()), 0)]);
    hints.push("sp_g", TOP_WINDOWS.map(|m| tree_word(l2 & m)).to_vec());
    hints.push("sp_top_q", top_q.collect());
    for &s in &leaves {
        let high = (s / half * half) as u64;
        hints.push("sp_fors_q", (0..=FORS_HEIGHT / 2).map(|z| index_word(high >> z)).collect());
    }
    let one_time = sp::OtsKey::of_index(0, idx);
    let roots = sp::fors_roots(seed, &one_time, &leaves, sp::sig_fors(&signature));
    let (grid, edges) = key_grid(roots.as_flattened());
    hints.push("sp_roots", grid);
    hints.push("sp_roots_edges", edges);
    let (mut signed, mut codewords) = (sp::fors_pk(seed, &one_time, &roots), true);
    for (layer, layer_signature) in sp::sig_layers(&signature).iter().enumerate() {
        let one_time = sp::OtsKey::of_index(layer, idx);
        let x = sp::digits(&sp::encoding(seed, &one_time, &signed, layer_signature.counter()));
        hints.push("sp_digits", x.iter().map(|&d| power(d.into())).collect());
        codewords &= x.iter().map(|&d| usize::from(d)).sum::<usize>() == sp::TARGET_SUM;
        let ends = sp::chain_ends(seed, &one_time, &x, layer_signature.wots());
        let path = sp::sig_path(&signature, layer);
        signed = sp::tree_fold(seed, &one_time, sp::wots_pk(seed, &one_time, &ends), path);
    }
    debug_assert!(CHAIN_LEN == 16);
    clean && coins::key_id(&key) == *owner && codewords && signed == *sp::pk_root(&key)
}

/// The leaf's `cs_message`, on the machine itself.
/// The reveal of a private commitment posted through the vault: it claims the escrow's entry, whose wei it holds.
fn revealed(hints: &mut Hints, ledger: &mut Ledger, reveal: &Posting) {
    let Entry::Reveal { c, index } = reveal.entry else { panic!("a reveal") };
    let first = reveal.first.as_slice();
    stream(hints, first);
    stream(hints, &[]);
    hints.push("cs_opens", vec![E::new(1, 0)]);
    hints.push("cs_open_c", cells(&c));
    let (origin, value) = ledger.standard.reveal(&flat(first), &c, index, hints).expect("the escrow holds the entry");
    if value != ZERO {
        let taken = aseity::Taken { entry: 0, origin, value, paid: true };
        deposit_or_refund(hints, ledger, first, &taken);
    }
}

/// Wei a message holds: a deposit-shaped message's coin, made if its id is free, or paid back.
fn deposit_or_refund(hints: &mut Hints, ledger: &mut Ledger, first: &[u8], taken: &aseity::Taken) {
    let mut made = false;
    if first.len() == MINT_BYTES {
        let mut deposited = ledger.clone();
        let owner: Key = first[16..48].try_into().unwrap();
        let id = coins::mint_id(&owner, first[48..64].try_into().unwrap());
        let free = make(hints, &mut deposited, &id, &owner, &taken.value);
        if first[..16] == cell(0) && free {
            ledger.tree = deposited.tree;
            ledger.coins = deposited.coins;
            made = true;
        }
    }
    if !made {
        ledger.standard.exit(true, &taken.origin, &taken.value, hints);
    }
}

fn message(hints: &mut Hints, ledger: &mut Ledger, domain: &Word, posting: &Posting) {
    let (first, second) = (posting.first.as_slice(), posting.second.as_slice());
    stream(hints, first);
    stream(hints, second);
    hints.push("cs_opens", vec![E::new(0, 0)]);
    let taken = ledger.standard.take(&posting.entry, &flat(first), &flat(second), hints);
    let full = first.len() == BODY_BYTES && second.len() == SIGNATURE_BYTES;
    if taken.entry == 0 && (first.is_empty() || first == aseity::CANCEL) {
        // A commitment, or a cancel: the standard's escrow rules on its wei.
        ledger.standard.wei(&flat(first), &flat(second), second, &taken, false, hints);
    } else if taken.paid {
        deposit_or_refund(hints, ledger, first, &taken);
    } else if full {
        // Everything is computed on a copy: it is the machine's only if every check passes.
        let mut spent = ledger.clone();
        let (a, b): (Id, Id) = (first[16..48].try_into().unwrap(), first[48..80].try_into().unwrap());
        let owner: Key = first[80..112].try_into().unwrap();
        let to: Word = first[112..144].try_into().unwrap();
        let amount: Word = first[144..176].try_into().unwrap();
        let (send, draw) = (first[..16] == cell(KIND_TRANSFER), first[..16] == cell(KIND_WITHDRAW));
        let (value_a, had_a) = spend(hints, &mut spent, &a, &owner);
        let (value_b, had_b) = if a == b { (ZERO, true) } else { spend(hints, &mut spent, &b, &owner) };
        let held = aseity::add(&value_a, &value_b);
        let fair = aseity::sub(&held, &amount).is_some();
        // The leaf's subtraction: the difference modulo 2^256, whatever `fair` says.
        let rest = aseity::sub_mod(&held, &amount);
        let digest = coins::digest(domain, first);
        let signed = verify(hints, &owner, &digest, second);
        let sent = if send { amount } else { ZERO };
        let free_paid = make(hints, &mut spent, &coins::out_id(&digest, 0), &to, &sent);
        let free_change = make(hints, &mut spent, &coins::out_id(&digest, 1), &owner, &rest);
        let good = (send || draw) && had_a && had_b && fair && signed && free_paid && free_change;
        let made = ledger.standard.exit(draw && good, &to, &amount, hints);
        if good && (!draw || made) {
            ledger.tree = spent.tree;
            ledger.coins = spent.coins;
        }
    }
}

/// The machine's run over `messages` (each its two streams, staged whole), as the leaf proves it. The machine is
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
    hints.push("as_ledger", ledger.standard.cells());
    hints.push("cs_messages", vec![power(messages.len() as u64)]);
    hints.push("cs_config", cells(&ledger.tree.root()));
    let before = ledger.configuration();
    let mut reference = ledger.clone();
    for posting in messages {
        if let Entry::Reveal { c, index } = posting.entry {
            revealed(&mut hints, ledger, posting);
            reference.reveal(&c, index, &posting.first).expect("a reveal the machine may consume");
            assert_eq!(ledger.configuration(), reference.configuration(), "the leaf's way and the reference's agree");
            continue;
        }
        if posting.entry == Entry::Witnessed {
            Ledger::witnessable(domain, &posting.first, &posting.second)
                .expect("a witnessed posting is one the machine may consume");
        }
        message(&mut hints, ledger, domain, posting);
        reference.take(domain, posting).expect("a witnessed posting is one the machine may consume");
        assert_eq!(ledger.configuration(), reference.configuration(), "the leaf's way and the reference's agree");
    }
    Leaf {
        before,
        after: ledger.configuration(),
        inbox: ledger.inbox(),
        streams: hints.0,
    }
}
