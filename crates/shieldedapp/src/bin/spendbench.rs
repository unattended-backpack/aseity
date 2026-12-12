//! The spend proof alone, for timing it where a wallet would make it: one shielded mint proven `N` times (the first
//! argument, default 3), each verified, with no filesystem, so it runs in a page under a small WASI shim
//! (`scripts/spend-prover`, `make spend-bench`). A mint is the full two-in, two-out statement, as a payment is.
//!
//! In WebAssembly the prover's thread count is `LEANVM_THREADS` (one by default): the page sets it.

use shielded::{Ledger, MINT, Spend, Transaction, Word};
use shieldedapp::{output_for, prove_transaction};
use std::time::Instant;

fn word(n: u8) -> Word {
    [n; 32]
}

fn mint(key: Word, seed: u8) -> Transaction {
    Transaction::new(
        Ledger::default().root(),
        [Spend::dummy(key, word(seed + 1)), Spend::dummy(key, word(seed + 2))],
        [output_for(&key, MINT, word(seed)), output_for(&key, 0, word(seed + 3))],
        true,
        shielded::Sealed { note: [seed; shielded::NOTE_CIPHERTEXT], change: [seed; shielded::CHANGE_CIPHERTEXT] },
    )
}

fn main() {
    let n: u8 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    let domain = [7u8; 32];
    let t = Instant::now();
    let _ = shieldedapp::app();
    println!("setup {:.2} s", t.elapsed().as_secs_f64());
    for i in 0..n {
        let tx = mint(word(1), 10 + i);
        let t = Instant::now();
        let proof = prove_transaction(&tx, &domain, &mut rand::rng()).expect("a valid mint proves");
        let proving = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let verified = proof.verify();
        let checking = t.elapsed().as_secs_f64() * 1e3;
        println!("proof {i}: {proving:.2} s, {} KB, verified {verified} in {checking:.0} ms", proof.proof.proof.len() / 1000);
    }
}
