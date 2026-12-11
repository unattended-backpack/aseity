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

/// What the leaf calls of upstream's guest: the functions it uses as they are, then the six it uses changed.
pub fn library() -> String {
    let verbatim = [
        "split_limbs",
        "is_zero",
        "sp_from_bytes",
        "sp_md_bit",
        "sp_fors_field",
        "sp_md_byte",
        "sp_leaf_bit",
        "sp_leaf_shifts",
        "sp_be16",
        "sp_fors_at",
        "sp_word",
    ];
    let mut out: String = verbatim.iter().map(|name| format!("{}\n\n", upstream_function(name))).collect();
    let changed = [
        // A chain's start is the signature's cell for it.
        adapted(
            "walk",
            &[
                (
                    "def walk(at, pp, walks, i: Const, k: Const, lx: Const):",
                    "def cs_walk(at, pp, walks, chains, i: Const, k: Const, lx: Const):",
                ),
                (
                    "        hint_witness(walks[(i + 1) * CHAIN_STEPS - 1:(i + 1) * CHAIN_STEPS], \"chain_starts\")",
                    "        walks[(i + 1) * CHAIN_STEPS - 1] = chains[GEN ** i]",
                ),
                ("        value = hint_witness(\"chain_starts\")", "        value = chains[GEN ** i]"),
            ],
        ),
        adapted(
            "walk_group",
            &[
                (
                    "def walk_group(at, pp, walks, first: Const, n: Const, k: Const, lx: Const, powers, product, encoded):",
                    "def cs_walk_group(at, pp, walks, chains, first: Const, n: Const, k: Const, lx: Const, powers, product, encoded):",
                ),
                (
                    "        walk(at, pp, walks, first + r, (k // CHAIN_LENGTH ** r) % CHAIN_LENGTH, lx)",
                    "        cs_walk(at, pp, walks, chains, first + r, (k // CHAIN_LENGTH ** r) % CHAIN_LENGTH, lx)",
                ),
            ],
        ),
        // The one-time signature: the chains' starts are the signature's, the digits are dispatched one at a time
        // (so no chain is left over), and the digits' sum is returned beside the leaf, not asserted.
        adapted(
            "sp_wots",
            &[
                ("def sp_wots(pp, a0, a1, encoding):", "def cs_wots(pp, a0, a1, encoding, chains):"),
                (
                    "lambda k: walk_group(at, pp, walks, DIGIT_GROUP * p, DIGIT_GROUP, k, 0, powers, digit_product, encoded))",
                    "lambda k: cs_walk_group(at, pp, walks, chains, DIGIT_GROUP * p, DIGIT_GROUP, k, 0, powers, digit_product, encoded))",
                ),
                (
                    "    # The chain the groups leave over.\n    group = hint_witness(\"digits\")\n    assert log(group) < CHAIN_LENGTH\n    digit_product, encoded = match(log(group), range(0, CHAIN_LENGTH), lambda k: walk_group(at, pp, walks, SP_V - 1, 1, k, 0, powers, digit_product, encoded))\n",
                    "",
                ),
                ("    assert digit_product == GEN ** SP_TARGET_SUM\n", ""),
                ("    return leaf[0]\n", "    return leaf[0], digit_product\n"),
            ],
        ),
        // A FORS tree: its secret and its path's siblings are the signature's.
        adapted(
            "sp_fors_tree",
            &[
                (
                    "def sp_fors_tree(pp, a0, a1, bits0, bits1, vals, roots, c: Const):",
                    "def cs_fors_tree(pp, a0, a1, bits0, bits1, vals, roots, fors, c: Const):",
                ),
                (
                    "    secret = hint_witness(\"sp_fors_secrets\")",
                    "    secret = fors[GEN ** ((SP_FORS_HEIGHT + 1) * c)]",
                ),
                (
                    "        hint_witness(kids[0:2], \"sp_fors_nodes\")\n        is_child(cur, kids, 0, sp_md_bit(bits0, bits1, SP_FORS_HEIGHT * c + SP_FORS_HEIGHT - 1 - z))",
                    "        cs_kids(cur, fors[GEN ** ((SP_FORS_HEIGHT + 1) * c + 1 + z)], kids, sp_md_bit(bits0, bits1, SP_FORS_HEIGHT * c + SP_FORS_HEIGHT - 1 - z))",
                ),
            ],
        ),
        // A layer's path: its siblings are the signature's.
        adapted(
            "sp_path",
            &[
                (
                    "def sp_path(node, pp, a0, bits1, bits2, lvals, out, off: Const, height: Const):",
                    "def cs_path(node, pp, a0, bits1, bits2, lvals, out, path, off: Const, height: Const):",
                ),
                (
                    "        hint_witness(kids[0:2], \"siblings\")\n        is_child(cur, kids, 0, sp_leaf_bit(bits1, bits2, off + z))",
                    "        cs_kids(cur, path[GEN ** z], kids, sp_leaf_bit(bits1, bits2, off + z))",
                ),
            ],
        ),
        // The verifier: the key and the message are arguments, the randomizer is the signature's first cell, and
        // what upstream asserts at the end is returned with the layers' own answers (`cs_layer` of the leaf).
        adapted(
            "verify_sig_lean_sphincs",
            &[
                (
                    "def verify_sig_lean_sphincs(signer, byte_bits):",
                    "def cs_verify(pp, pk_root, m0, m1, sig, byte_bits):",
                ),
                ("    pp = signer[1]\n    pk_root = signer[GEN]\n", ""),
                (
                    "    m0 = signer[GEN ** 2]\n    m1 = signer[GEN ** 3]\n    rho = hint_witness(\"sp_rand\")\n",
                    "    rho = sig[1]\n",
                ),
                (
                    "        sp_fors_tree(pp, a0_b, fors_at, bits0, bits1, vals, roots, c)",
                    "        cs_fors_tree(pp, a0_b, fors_at, bits0, bits1, vals, roots, sig * GEN ** CS_SIG_FORS, c)",
                ),
                (
                    "    sp_layer(pp, a0_b, key_b, fors_pk[0], byte_bits, bits1, bits2, lvals, root_b, 0, SP_HEIGHT_0)",
                    "    good_b = cs_layer(pp, a0_b, key_b, fors_pk[0], sig * GEN ** CS_SIG_LAYER_0, bits1, bits2, lvals, root_b, 0, SP_HEIGHT_0)",
                ),
                (
                    "    sp_layer(pp, a0_m, key_m, root_b[0], byte_bits, bits1, bits2, lvals, root_m, SP_HEIGHT_0, SP_HEIGHT_1)",
                    "    good_m = cs_layer(pp, a0_m, key_m, root_b[0], sig * GEN ** CS_SIG_LAYER_1, bits1, bits2, lvals, root_m, SP_HEIGHT_0, SP_HEIGHT_1)",
                ),
                (
                    "    sp_layer(pp, a0_t, key_t, root_m[0], byte_bits, bits1, bits2, lvals, root, SP_HEIGHT_0 + SP_HEIGHT_1, SP_HEIGHT_2)",
                    "    good_t = cs_layer(pp, a0_t, key_t, root_m[0], sig * GEN ** CS_SIG_LAYER_2, bits1, bits2, lvals, root, SP_HEIGHT_0 + SP_HEIGHT_1, SP_HEIGHT_2)",
                ),
                (
                    "    assert root[0] == pk_root\n    return\n",
                    "    return good_b * good_m * good_t * is_zero(root[0] + pk_root)\n",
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
