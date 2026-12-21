//! Sizing a zero-knowledge lift: the plain walk's work against the recorded walk's, and the record's graph, at the
//! shared fixture's shape. Run with `--ignored --nocapture`.
//!
//! Without a zero-knowledge prover (its commitments are the opening's seam) the recorded walk reads the fixture's
//! plain proof as hidden, which is a zero-knowledge proof padded by zero: the same shape.

extern crate lean_vm_core;
#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;

use fixture::fixture;
use verifier::{Digest, Transcript};
use zk::count::Counting;
use zk::ops::Ops;
use zk::ops::Plain;
use zk::record::Recorder;
use zk::walk::{inner, ring_switch};

#[test]
#[ignore]
fn cost_of_a_zero_knowledge_lift() {
    let f = fixture();
    let bytecode = f.program.bytecode();
    let pi = &f.public_input_bytes;
    let seed = || Transcript::new(&f.proof, Digest(bytecode.fiat_shamir_iv()), Digest(*pi), true);

    // The plain walk through the ring switch (the opening is the verifier's own, not walked here).
    let mut o = Counting {
        inner: Plain { transcript: seed() },
        counts: Default::default(),
    };
    let walk = inner(&mut o, bytecode, pi, false).unwrap();
    ring_switch(&mut o, &walk.body.slices).unwrap();
    println!("plain body and ring switch: {:?}", o.counts);
    println!("plain proof: {} bytes, stack_log {}", f.proof.len(), walk.layout.stack_log);

    // The same walk recorded, its section from the bus through the ring switch hidden.
    let mut o = Counting {
        inner: Recorder::new(seed()),
        counts: Default::default(),
    };
    let walk = inner(&mut o, bytecode, pi, true).unwrap();
    o.set_hidden(true);
    ring_switch(&mut o, &walk.body.slices).unwrap();
    let (record, _) = o.inner.finish();
    println!("recorded body and ring switch: {:?}", o.counts);
    println!(
        "record: {} hidden scalars, {} auxiliary values, {} rows, {} nodes",
        record.n_keys(),
        record.n_aux(),
        record.n_rows(),
        record.n_nodes()
    );
}
