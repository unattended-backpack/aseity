//! How large upstream's leanSPHINCS verifier is as an app's leaf, unmodified: `cargo test --release -p hub --test
//! size -- --ignored --nocapture`. A measurement, not a check.
use hub::{App, upstream_function};

#[test]
#[ignore]
fn upstream_lean_sphincs_as_a_leaf() {
    let library: String = [
        "is_child",
        "chain_tip",
        "walk",
        "walk_group",
        "sp_from_bytes",
        "sp_md_bit",
        "sp_fors_field",
        "sp_md_byte",
        "sp_leaf_bit",
        "sp_leaf_shifts",
        "sp_be16",
        "sp_fors_at",
        "sp_fors_tree",
        "sp_word",
        "sp_wots",
        "sp_path",
        "sp_layer",
        "verify_sig_lean_sphincs",
    ]
    .iter()
    .map(|name| format!("{}\n\n", upstream_function(name)))
    .collect();
    let leaf = "\n\ndef app_leaf(out, dom_0, dom_1):\n    byte_bits = HeapBuf(SP_BYTE_VALUES)\n    for v in unroll(0, SP_BYTE_VALUES):\n        byte_bits[GEN ** v] = v\n    signer = HeapBuf(4)\n    hint_witness(signer[0:4], \"signer\")\n    verify_sig_lean_sphincs(signer, byte_bits)\n    hint_witness(out[0:6], \"ends\")\n    return\n";
    let app = App::with_upstream(&library, leaf, &[]).expect("upstream's verifier compiles as a leaf");
    println!("pages {} rows about {}", app.pages(), app.pages() * 512);
}
