//! A shielded machine's state, rebuilt from what the chain holds and nothing else: the messages posted to it (from
//! `Posted` logs), in the queue's order. A user the operators censor needs that state to prove a leaf of their own
//! and settle alone. Each settlement's configuration must be the
//! one the replay reaches. Reads the hub session (`cargo run --release -p hubsettle`).
use replica::unhex;
use serde_json::Value;

const MACHINE: u64 = 4;

#[test]
fn the_shielded_state_is_rebuilt_from_the_chain_alone() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/hub");
    let read =
        |name: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap() };
    let bytes = |value: &Value| unhex(value.as_str().unwrap()).unwrap();
    let session = read("session.json");
    let word = |value: &Value| -> [u8; 32] { bytes(value).try_into().unwrap() };
    let queued: Vec<(Vec<u8>, Vec<u8>, aseity::Entry)> = (0..session["post_machine"].as_array().unwrap().len())
        .filter(|&k| session["post_machine"][k].as_u64() == Some(MACHINE))
        .map(|k| {
            let origin = aseity::address(&bytes(&session["post_origin"][k]).try_into().unwrap());
            let entry = aseity::Entry::Queued { origin, value: word(&session["post_value"][k]) };
            (bytes(&session["post_first"][k]), bytes(&session["post_second"][k]), entry)
        })
        .collect();
    let domain = word(&session["domains"][MACHINE as usize]);
    let mut ledger = shielded::Ledger::default();
    assert_eq!(ledger.config().to_vec(), bytes(&session["geneses"][MACHINE as usize]));
    let (mut taken, mut settlements) = (0, 0);
    for name in ["first", "second", "third"] {
        let land = read(&format!("{name}.land.json"));
        let Some(at) = land["machines"].as_array().unwrap().iter().position(|m| m.as_u64() == Some(MACHINE)) else {
            continue;
        };
        assert_eq!(ledger.config().to_vec(), bytes(&land["before"][at]));
        // A step walks the queue, up to where the settlement left it.
        let reached = land["queue"][at].as_u64().unwrap() as usize;
        while taken < reached {
            let (first, second, posted) = &queued[taken];
            ledger.take(&domain, *posted, first, second);
            taken += 1;
        }
        assert_eq!(ledger.config().to_vec(), bytes(&land["after"][at]), "{name}: settled where the replay stands");
        assert_eq!(ledger.inbox().to_vec(), bytes(&land["inbox"][at]));
        settlements += 1;
    }
    assert_eq!((settlements, taken), (1, queued.len()));
    assert_eq!(ledger.config().to_vec(), bytes(&session["final_configurations"][MACHINE as usize]));
}
