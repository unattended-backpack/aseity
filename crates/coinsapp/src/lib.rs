//! The coins app as a program the hub lifts.
//!
//! [`app`] is the leaf (`guests/coins.py`) compiled against upstream's guest library. [`witness`] turns the
//! reference machine's run over some messages into what that leaf is told.
//!
//! # The signature verifier
//!
//! The leaf verifies leanSPHINCS with upstream's own in-guest verifier, taken from the vendored file when this
//! crate is built and changed in the places [`library`] lists, each an exact piece of text that must occur
//! once. The changes are of two kinds and no other:
//!
//! - **The signature is read, not hinted.** Upstream's verifier proves that some signature exists, so it takes
//!   the signature's values as advice. Here the signature is posted, and what the machine does must follow
//!   from what was posted: every value is read from the stream's cells.
//! - **Failure is a value.** Where upstream stops (a codeword whose digits do not sum to the target, a root that
//!   is not the key's), this returns 0, and the transfer does nothing. A posted signature that no proof could
//!   pass would stop the machine for good.
//!
//! One constant of how it computes is set otherwise: the codeword's digits are dispatched one at a time where
//! upstream takes three, which makes the program a quarter of the size for some hundreds of cycles a
//! signature. A lift reads every row of the program, so the size is what a leaf pays.

pub mod witness;

use coins::{Ledger, Word};
use hub::{App, upstream_function};
use std::sync::OnceLock;

const LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/coins.py"));

/// One of upstream's functions with pieces of its text replaced: each piece must be there exactly once.
fn adapted(name: &str, edits: &[(&str, &str)]) -> String {
    let mut text = upstream_function(name).to_string();
    for (old, new) in edits {
        assert_eq!(text.matches(old).count(), 1, "upstream's {name} no longer holds, once: {old}");
        text = text.replacen(old, new, 1);
    }
    text
}

/// What the leaf calls of upstream's guest: the functions it uses as they are, then the three it uses changed.
pub fn library() -> String {
    let verbatim = [
        "split_limbs",
        "is_zero",
        "byte_value",
        "be_word",
        "be24",
        "th_node",
        "key_blocks",
        "sp_md_bits",
        "sp_fors_low",
        "sp_fors_low2",
        "sp_fors_high",
        "sp_low_path",
    ];
    let mut out: String = verbatim.iter().map(|name| format!("{}\n\n", upstream_function(name))).collect();
    let changed = [
        // A FORS tree: its secret and its path's siblings are the stream's.
        adapted(
            "sp_fors_tree",
            &[
                (
                    "def sp_fors_tree(c0, tf, kn, fw, roots, acc, acc_next, ch: Const):",
                    "def cs_fors_tree(c0, tf, kn, fw, roots, acc, acc_next, sig, tb, ch: Const):",
                ),
                (
                    "    hint_witness(sec, \"sp_fors\")\n",
                    "    cs_slot(sig, tb, sec, CS_H_FORS + CS_FORS_VALUES * ch, 0)\n",
                ),
                (
                    "    hint_witness(sib, \"sp_fors_sibs\")\n",
                    "    cs_sibs(sig, tb, sib, CS_H_FORS + CS_FORS_VALUES * ch + 1, SP_FORS_HEIGHT)\n",
                ),
            ],
        ),
        // The top layer's windows: the top node is written to a fresh slot, c[3:5], where upstream writes it into
        // the claim's cells over the key's root.
        adapted(
            "sp_top_window",
            &[
                (
                    "def sp_top_window(c, t, kn, cur, sib, pa, qt, g, h, acc, wi: Const, lo: Const, n: Const, at: Const, b: Const):",
                    "def cs_top_window(c, t, kn, cur, sib, pa, qt, g, h, acc, wi: Const, lo: Const, n: Const, at: Const, b: Const):",
                ),
                (
                    "th_node(c[0], t, kn, k, cur, sib, c, z, b // 2 ** r % 2, 3, 4)",
                    "th_node(c[0], t, kn, k, cur, sib, c, z, b // 2 ** r % 2, 3, 0)",
                ),
            ],
        ),
        // The verifier, on a transfer's second stream (`coins::pad`): the key, the randomizer, the FORS openings, the
        // counters, the chain values and the paths are the stream's, read into slots; what follows from them (the
        // index's pieces and windows, the FORS roots' grid, the digits) is still hinted and pinned as upstream pins
        // it. Every check upstream asserts of a signature is a factor of the answer, with the key's id and the zero
        // bytes after the tail bytes.
        adapted(
            "verify_lean_sphincs",
            &[
                ("def verify_lean_sphincs(signer, tabs):", "def cs_verify(k0, k1, m0, m1, m2, sig, tabs):"),
                (CLAIM_BLOCK, KEY_BLOCK),
                (DIGEST_BLOCK, CS_DIGEST_BLOCK),
                (
                    "            acc0, acc1 = sp_fors_tree(c[0], tf, kn, fw, roots, acc0, acc1, ch)",
                    "            acc0, acc1 = cs_fors_tree(c[0], tf, kn, fw, roots, acc0, acc1, sig, tb, ch)",
                ),
                (
                    "            acc1, none = sp_fors_tree(c[0], tf, kn, fw, roots, acc1, 0, ch)",
                    "            acc1, none = cs_fors_tree(c[0], tf, kn, fw, roots, acc1, 0, sig, tb, ch)",
                ),
                ("    hint_witness(sib0, \"sp_sibs\")", "    cs_sibs(sig, tb, sib0, CS_H_LAYER + SP_V, 5)"),
                (
                    "    hint_witness(sib1, \"sp_sibs\")",
                    "    cs_sibs(sig, tb, sib1, CS_H_LAYER + CS_LAYER_VALUES + SP_V, 5)",
                ),
                (
                    "    hint_witness(sib2, \"sp_sibs\")",
                    "    cs_sibs(sig, tb, sib2, CS_H_LAYER + 2 * CS_LAYER_VALUES + SP_V, 18)",
                ),
                (
                    "    leaf0 = sp_layer(c[0], c[1], key0, signed0[0], signed0[1], tabs)",
                    "    leaf0 = cs_layer(c[0], c[1], key0, signed0[0], signed0[1], tabs, sig * GEN ** (CS_H_LAYER), tb * GEN ** (CS_T_VALUES + 2 * (CS_H_LAYER)), tb * GEN ** (CS_T_COUNTERS + 4 * 0))",
                ),
                (
                    "    leaf1 = sp_layer(c[0], ep1, key1, signed1[0], signed1[1], tabs)",
                    "    leaf1 = cs_layer(c[0], ep1, key1, signed1[0], signed1[1], tabs, sig * GEN ** (CS_H_LAYER + CS_LAYER_VALUES), tb * GEN ** (CS_T_VALUES + 2 * (CS_H_LAYER + CS_LAYER_VALUES)), tb * GEN ** (CS_T_COUNTERS + 4 * 1))",
                ),
                (
                    "    leaf2 = sp_layer(c[0], ep2, key2, signed2[0], signed2[1], tabs)",
                    "    leaf2 = cs_layer(c[0], ep2, key2, signed2[0], signed2[1], tabs, sig * GEN ** (CS_H_LAYER + 2 * CS_LAYER_VALUES), tb * GEN ** (CS_T_VALUES + 2 * (CS_H_LAYER + 2 * CS_LAYER_VALUES)), tb * GEN ** (CS_T_COUNTERS + 4 * 2))",
                ),
                (
                    "lambda b: sp_top_window(c, t2, kn, cur2, sib2, pa, qt, g, hx[SP_H3], acc1, 0, 0, 3, 53, b))",
                    "lambda b: cs_top_window(c, t2, kn, cur2, sib2, pa, qt, g, hx[SP_H3], acc1, 0, 0, 3, 53, b))",
                ),
                (
                    "lambda b: sp_top_window(c, t2, kn, cur2, sib2, pa, qt, g, hx[SP_H11], acc1, 1, 3, 8, 40, b))",
                    "lambda b: cs_top_window(c, t2, kn, cur2, sib2, pa, qt, g, hx[SP_H11], acc1, 1, 3, 8, 40, b))",
                ),
                (
                    "lambda b: sp_top_window(c, t2, kn, cur2, sib2, pa, qt, g, 0, acc1, 2, 11, 7, 32, b))",
                    "lambda b: cs_top_window(c, t2, kn, cur2, sib2, pa, qt, g, 0, acc1, 2, 11, 7, 32, b))",
                ),
                (
                    "    d[0] = acc0\n    d[1] = acc1 + junk * Y_TOWER\n    return\n",
                    "    d[0] = acc0\n    d[1] = acc1 + junk * Y_TOWER\n    # The top node, a slot a row wrote, against the key's root.\n    top = HeapBuf(2)\n    cs_bytes2(c[4], top, tabs, 0)\n    reached = is_zero(c[3] + seed_root[0]) * is_zero(c[4] + seed_root[1])\n    return clean * owned * leaf0[2] * leaf1[2] * leaf2[2] * reached\n",
                ),
            ],
        ),
    ];
    for function in changed {
        out.push_str(&function);
        out.push_str("\n\n");
    }
    out
}

/// Upstream's claim prelude, which the coins verifier replaces with the stream's key ([`KEY_BLOCK`]).
const CLAIM_BLOCK: &str = "    c = StackBuf(SP_CLAIM_HINT)
    hint_witness(c, \"sp_claim\")
    c2 = canonical_claim(c, SP_D3_FRAME)
    spare = StackBuf(1)
    keccak_row([0, 0, 0, c[13], c[12], c[13], c[14], c[15], 0], spare, x0=c[15:17], x1=c[16:18], val=1)
    c[7] = c[16] + c[17] * GEN ** 16 + SP_PAD7
    # The claim's cells (`lean_sphincs_raw_cells`): D1 with root[12..14] for R's bytes, D2, M[0..16], M[16..32], then
    # M[32..36] and root[14..18] in the low limb.
    signer[GEN ** 0] = c[2]
    signer[GEN] = c[3]
    signer[GEN ** 2] = c[5]
    signer[GEN ** 3] = c[6]
    signer[GEN ** 4] = c[7] + SP_PAD7 + c[12] * Y_INV
";

/// The stream's tail bytes, their zero end, and the key: its id, its seed as the claim's cells EP0 and EP1 (c[0], c[1]),
/// and its values' bytes for the message digest's block. c[3:5] is the slot the top node is written to.
const KEY_BLOCK: &str = "    # The tail bytes, each its value, and whether the ones past the values' are zero.
    tb = HeapBuf(16 * CS_T_CELLS)
    for k in unroll(0, CS_T_CELLS):
        cs_bytes(sig[GEN ** (CS_VALUES + k)], tb, tabs, 16 * k)
    pad = 0
    for t in unroll(CS_T_END, 16 * CS_T_CELLS):
        pad = pad + cs_at(tb[GEN ** t], t % 16)
    clean = is_zero(pad)
    # The key, the stream's first two values: its id is the hash of their slots.
    seed_root = StackBuf(2)
    seed_root[0] = sig[GEN ** CS_H_ROOT]
    seed_root[1] = cs_tail(tb, CS_H_ROOT)
    kid = StackBuf(2)
    keccak_cells([sig[GEN ** CS_H_SEED], cs_tail(tb, CS_H_SEED), seed_root[0], seed_root[1]], kid)
    owned = is_zero(kid[0] + k0) * is_zero(kid[1] + k1)
    c = StackBuf(5)
    c[0] = sig[GEN ** CS_H_SEED]
    c[1] = cs_tail(tb, CS_H_SEED)
    c[2] = 0
    sb = HeapBuf(16)
    cs_bytes(c[0], sb, tabs, 0)
    rb = HeapBuf(16)
    cs_bytes(seed_root[0], rb, tabs, 0)
";

/// Upstream's message digest over hinted claim cells, which the coins verifier builds from the stream
/// ([`CS_DIGEST_BLOCK`]).
const DIGEST_BLOCK: &str = "    rand = StackBuf(3)
    hint_witness(rand, \"sp_rand\")
    d1 = c2 + byte_value(tabs, rand[1]) + byte_value(tabs, rand[2]) * GEN ** 8
    d = StackBuf(2)
    keccak_row([rand[0], d1, c[3], c[4], SP_FRAME_0, SP_FRAME_1, c[5], c[6], c[7]], d, out_two=1)
";

/// The message digest's block `R | P | root | FRAME | M` from the stream's values, every value's bytes at an 18-byte
/// offset: R's last two then P's first 14 (D1), P's last four then the root's first 12 (D2), the root's last six then
/// FRAME's first ten (D3), FRAME's next 32, and the message's 36 bytes: M[0..16] (`m0`), M[16..32] (`m1`), then
/// `m2`, whose low four bytes are M[32..36] and whose others are zero, under the padding, as upstream's `c[7]`. Coins
/// passes `m2 = 0`: it signs a digest and four zero bytes.
const CS_DIGEST_BLOCK: &str = "    tr = CS_T_VALUES + 2 * CS_H_RAND
    ts = CS_T_VALUES + 2 * CS_H_SEED
    tt = CS_T_VALUES + 2 * CS_H_ROOT
    d1 = cs_at(tb[GEN ** tr], 0) + cs_at(tb[GEN ** (tr + 1)], 1)
    for j in unroll(0, 14):
        d1 = d1 + cs_at(sb[GEN ** j], j + 2)
    d2 = cs_at(sb[GEN ** 14], 0) + cs_at(sb[GEN ** 15], 1) + cs_at(tb[GEN ** ts], 2) + cs_at(tb[GEN ** (ts + 1)], 3)
    for j in unroll(0, 12):
        d2 = d2 + cs_at(rb[GEN ** j], j + 4)
    d3 = SP_D3_FRAME + cs_at(tb[GEN ** tt], 4) + cs_at(tb[GEN ** (tt + 1)], 5)
    for j in unroll(12, 16):
        d3 = d3 + cs_at(rb[GEN ** j], j - 12)
    d = StackBuf(2)
    keccak_row([sig[GEN ** CS_H_RAND], d1, d2, d3, SP_FRAME_0, SP_FRAME_1, m0, m1, m2 + SP_PAD7], d, out_two=1)
";

/// A fact program about a coins machine: a coin is held at a configuration (`guests/holding.py`).
const HOLDING: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/holding.py"));

/// The holding program, compiled as a fact program of the hub.
pub fn holding() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::fact(HOLDING).expect("the holding program compiles as a fact program"))
}

/// What the holding program states of the coin at `id`: `H(id, H(key, value))`.
pub fn holding_statement(id: &coins::Id, coin: &coins::Coin) -> Word {
    coins::hash(id, &coin.leaf())
}

/// The fact the holding program states of `ledger`'s configuration and its coin at `id`, and the program's own
/// witness for it; `None` if the ledger holds no coin there.
pub fn holding_fact(ledger: &Ledger, id: &coins::Id) -> Option<(Word, hub::Witness)> {
    let coin = ledger.coins.get(id)?;
    let fact = aseity::fact(&ledger.configuration(), &holding_statement(id, coin));
    let words = |words: &[Word]| -> Vec<verifier::E> { words.iter().flat_map(aseity::cells).collect() };
    let witness = vec![
        ("as_ledger".to_string(), vec![ledger.standard.cells()]),
        ("hd_coin".to_string(), vec![words(&[*id, coin.owner, coin.value])]),
        ("hd_path".to_string(), vec![words(&ledger.tree.path(id))]),
    ];
    Some((fact, witness))
}

/// The coins app: the program, and the id a machine of it is created with.
pub fn app() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::with_upstream(&library(), LEAF, &[("DIGIT_GROUP", "1")]).expect("the coins app compiles"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The leaf's constants are the reference's.
    #[test]
    fn the_guest_agrees_on_the_constants() {
        let constant = |name: &str| -> u64 {
            let line = LEAF
                .lines()
                .find(|line| line.starts_with(&format!("{name} = ")))
                .unwrap_or_else(|| panic!("the leaf defines {name}"));
            line.split(" = ").nth(1).unwrap().trim().parse().unwrap_or_else(|_| panic!("{name} is a literal"))
        };
        assert_eq!(constant("CS_DEPTH"), coins::DEPTH as u64);
        assert_eq!(constant("CS_CHUNK") * 16, coins::CHUNK as u64);
        assert_eq!(constant("CS_CHUNKS"), (coins::MAX_BYTES.div_ceil(coins::CHUNK) + 1) as u64);
        assert_eq!(constant("CS_MINT_BYTES"), coins::MINT_BYTES as u64);
        assert_eq!(constant("CS_BODY_BYTES"), coins::BODY_BYTES as u64);
        assert_eq!(constant("CS_SIG_BYTES"), coins::SIGNATURE_BYTES as u64);
        assert_eq!(constant("CS_SIG_CHUNKS"), coins::SIGNATURE_BYTES.div_ceil(coins::CHUNK) as u64);
        assert_eq!(constant("CS_TAG_SPEND"), coins::TAG_SPEND);
        assert_eq!(constant("CS_TAG_MINT"), coins::TAG_MINT);
        assert_eq!(constant("CS_TAG_OUT"), coins::TAG_OUT);
        assert_eq!(constant("CS_MESSAGES"), witness::MAX_MESSAGES as u64 + 1);
    }

    #[test]
    fn the_app_compiles_within_a_lift() {
        let app = app();
        println!("coins app: {} pages, id {:02x?}", app.pages(), &app.id()[..4]);
        assert!(app.pages() <= hub::MAX_PAGES);
    }
}
