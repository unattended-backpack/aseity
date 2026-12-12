//! Prints the join's instruction count beside its padded size: how near the join is to its next power of two.
fn main() {
    let program = hub::unified_guest();
    println!("join: {} instructions, padded to 2^{}", program.code_len(), program.prog.len().trailing_zeros());
}
