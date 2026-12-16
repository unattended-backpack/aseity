//! Session 2's native path (`docs/posted-batches.md`, "Verdicts"; spike S0) on the real aggregates: an opening of
//! the hub's program commitment at the bus's point and at the deferred claim's, made by anyone from the public
//! bytecode, verifies, and judges the aggregate's claims true; a header whose value lies is judged false, a
//! rejection anyone may record. Writes each opening beside its aggregate (`opening-<n>.proof` and
//! `opening-<n>.json`, the bus's point and value) for the Solidity side.

use hub::*;

const AGGREGATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../artifacts/posted/aggregates");
const PROGRAM_RATE: usize = 4;

fn hex(bytes: &[u8]) -> String {
    format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// One word, `c0 + c1 2^64 + c2 2^128`, as the contracts hold an element of E.
fn pack(x: &verifier::E) -> String {
    let low = u128::from(x.c0) | (u128::from(x.c1) << 64);
    match x.c2 {
        0 => format!("0x{low:x}"),
        c2 => format!("0x{c2:x}{low:032x}"),
    }
}

#[test]
fn an_opening_judges_an_aggregates_claims() {
    let program = commitment(PROGRAM_RATE);
    for n in [1usize, 16, 17] {
        let node = node_of(&std::fs::read(format!("{AGGREGATES}/aggregate-{n}.node")).expect("the aggregate fixtures"))
            .expect("a node");
        let seed = node.public_input();
        // Session 1, natively: the bus's point, where the proof's own bus leaves its claim on the bytecode.
        let summary = verifier::verify_execution(unified_guest().bytecode(), &seed, &node.proof).expect("the aggregate verifies");
        let bus = summary.bytecode_point.clone();
        let bus_value = program_value(&bus);
        let defer = (node.defer_point(), node.defer_value());
        let at = std::time::Instant::now();
        let opening = open_program(PROGRAM_RATE, &seed, &[bus.clone(), defer.0.clone()]);
        println!("aggregate of {n}: an opening of {} bytes in {:.2} s", opening.len(), at.elapsed().as_secs_f64());
        let claims = [(bus.clone(), bus_value), defer.clone()];
        assert_eq!(judge_claims(&program, &seed, &opening, &claims), Ok(true), "the aggregate's claims hold");
        let mut lie = defer.1;
        lie.c0 ^= 1;
        assert_eq!(judge_claims(&program, &seed, &opening, &[claims[0].clone(), (defer.0.clone(), lie)]), Ok(false));
        let mut flipped = opening.clone();
        flipped[100] ^= 1;
        assert!(judge_claims(&program, &seed, &flipped, &claims).is_err(), "a spoiled opening proves nothing");
        std::fs::write(format!("{AGGREGATES}/opening-{n}.proof"), &opening).unwrap();
        let json = serde_json::json!({
            "bus_point": bus.iter().map(pack).collect::<Vec<_>>(),
            "bus_value": pack(&bus_value),
            "seed": hex(&seed),
            "length": opening.len(),
        });
        std::fs::write(format!("{AGGREGATES}/opening-{n}.json"), serde_json::to_string_pretty(&json).unwrap()).unwrap();
    }
}
