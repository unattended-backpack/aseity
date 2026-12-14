//! A shielded machine's state, rebuilt from what the chain holds and nothing else: the messages posted to it (from
//! `Posted` logs) and the runs staged for it (from `Hub.stage` calldata). A user the operators censor needs that
//! state to prove a leaf of their own, stage its run and settle alone. Each settlement's configuration must be the
//! one the replay reaches. Reads the hub session (`cargo run --release -p hubsettle`).
use replica::run::{Kind, decode_stage_call};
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
    let (mut taken, mut settlements, mut applied) = (0, 0, 0);
    for name in ["first", "second", "third", "fourth"] {
        let land = read(&format!("{name}.land.json"));
        let Some(at) = land["machines"].as_array().unwrap().iter().position(|m| m.as_u64() == Some(MACHINE)) else {
            continue;
        };
        assert_eq!(ledger.config().to_vec(), bytes(&land["before"][at]));
        for data in land["stage_data"].as_array().unwrap() {
            let (machine, staged) = decode_stage_call(&bytes(data)).unwrap();
            if machine != MACHINE {
                continue;
            }
            for entry in &staged.entries {
                match entry.kind {
                    // A queued message is never a transaction's: the machine deposits the wei it brings, pays it
                    // back, or passes it.
                    Kind::Queued => {
                        let (first, second, posted) = &queued[taken];
                        ledger.take(&domain, *posted, first, second);
                        taken += 1;
                    }
                    Kind::Whole => {
                        ledger.take(&domain, aseity::Entry::Whole, &entry.first, &entry.second);
                    }
                    // A staged fact entry: the payment its fact states applies, or the leaf proved why not.
                    Kind::Fact => {
                        let word = entry.second.as_slice().try_into().expect("a fact's word");
                        let _ = ledger.apply_fact(&domain, &shieldedapp::fact_program().id(), &entry.first, &word);
                    }
                    // A witnessed message is what a transaction publishes; its proof stays off chain, and the
                    // settled root answers for it.
                    Kind::Witnessed => {
                        let published =
                            shielded::Published::from_message(&entry.first).expect("a transaction's message");
                        ledger.apply(&published).expect("a settled transaction applies");
                        applied += 1;
                    }
                    // The session posts no private message through the vault.
                    Kind::Reveal => panic!("the session stages no reveal"),
                }
            }
        }
        // A step that stages nothing consumes queued messages only, up to where the settlement left the queue.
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
    assert_eq!((settlements, taken, applied), (2, queued.len(), 1));
    assert_eq!(ledger.config().to_vec(), bytes(&session["final_configurations"][MACHINE as usize]));
}
