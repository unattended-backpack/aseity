//! Prints a digest of the hub's join bytecode and its commitment at rate 1/2, to compare two trees.
fn main() {
    let program = hub::unified_guest();
    let iv = program.bytecode().fiat_shamir_iv();
    println!("iv {}", iv.iter().map(|b| format!("{b:02x}")).collect::<String>());
    println!("commitment {:?}", hub::commitment(1));
}
