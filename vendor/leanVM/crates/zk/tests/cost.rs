//! Sizing a zero-knowledge lift: the plain walk's work against the zero-knowledge walk's, the record's graph, and the
//! single opening, at the shared fixture's shape. Run with `--ignored --nocapture`.

extern crate lean_vm_core;
#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;

use fixture::fixture;
use rand::{SeedableRng, rngs::StdRng};
use verifier::{Digest, Transcript};
use zk::count::Counting;
use zk::opening::read_commitment;
use zk::ops::{Ops, Plain};
use zk::record::Recorder;
use zk::walk::{announced, body, inner, ring_switch};

#[test]
#[ignore]
fn cost_of_a_zero_knowledge_lift() {
    let f = fixture();
    let bytecode = f.program.bytecode();
    let pi = &f.public_input_bytes;

    // The plain walk through the ring switch (the opening is the verifier's own, not walked here).
    let mut o = Counting {
        inner: Plain {
            transcript: Transcript::new(&f.proof, Digest(bytecode.fiat_shamir_iv()), Digest(*pi), true),
        },
        counts: Default::default(),
    };
    let walk = inner(&mut o, bytecode, pi, false).unwrap();
    ring_switch(&mut o, &walk.body.slices).unwrap();
    println!("plain body and ring switch: {:?}", o.counts);
    println!(
        "plain proof: {} bytes, stack_log {}",
        f.proof.len(),
        walk.layout.stack_log
    );

    // The zero-knowledge proof: its hidden section through the ring switch, and its record. The opening is in the
    // clear, after the outer proof.
    let mut rng = StdRng::seed_from_u64(1);
    for rate in [1usize, 2, 4] {
        let proof = lean_vm_core::cpu::prove_zk(&f.program, &[], f.public_input, rate, &mut rng)
            .unwrap()
            .0;
        let t = Transcript::new(
            &proof,
            zk::execution::transcript_iv(bytecode.fiat_shamir_iv()),
            Digest(*pi),
            true,
        );
        let mut plain = Plain { transcript: t };
        let (layout, log_inverse_rate) = announced(&mut plain, bytecode).unwrap();
        let (data_log, key_offset) = zk::execution::data_layout(layout.stack_lanes, layout.stack_log);
        let mut o = Counting {
            inner: Recorder::new(plain.transcript),
            counts: Default::default(),
        };
        read_commitment(&mut o, data_log).unwrap();
        o.set_hidden(true);
        let b = body(&mut o, &layout, pi).unwrap();
        ring_switch(&mut o, &b.slices).unwrap();
        let (record, _) = o.inner.finish();
        let (config, q0, _) = verifier::derive_zk_config(data_log + 2, log_inverse_rate).unwrap();
        println!("--- rate 1/{}: proof {} bytes", 1 << rate, proof.len());
        println!("zk body and ring switch: {:?}", o.counts);
        println!(
            "record: {} hidden scalars, {} auxiliary values, {} rows, {} nodes",
            record.n_keys(),
            record.n_aux(),
            record.n_rows(),
            record.n_nodes()
        );
        println!(
            "opening: data_log {data_log} (columns {}), keys at {key_offset}, q0 {q0}, levels {:?}, queries {:?}",
            layout.stack_log, config.folds, config.queries
        );
    }
}

#[test]
#[ignore]
fn time_plain_against_zero_knowledge() {
    use std::time::Instant;
    let f = fixture();
    let (code, pi) = (f.program.bytecode(), &f.public_input_bytes);
    let mut rng = StdRng::seed_from_u64(2);
    for rate in [1usize, 4] {
        let t = Instant::now();
        let plain = lean_vm_core::cpu::prove(&f.program, &[], f.public_input, rate)
            .unwrap()
            .0;
        let tp = t.elapsed();
        let t = Instant::now();
        let zkp = lean_vm_core::cpu::prove_zk(&f.program, &[], f.public_input, rate, &mut rng)
            .unwrap()
            .0;
        let tz = t.elapsed();
        let t = Instant::now();
        verifier::verify_execution(code, pi, &plain).unwrap();
        let vp = t.elapsed();
        let t = Instant::now();
        zk::execution::verify_execution(code, pi, &zkp).unwrap();
        let vz = t.elapsed();
        println!(
            "rate 1/{}: plain {} B, prove {tp:?}, verify {vp:?}; zk {} B, prove {tz:?}, verify {vz:?}",
            1 << rate,
            plain.len(),
            zkp.len()
        );
    }
}
