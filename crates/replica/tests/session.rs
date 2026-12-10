//! The replica over the hub session's logs (`cargo run --release -p hubsettle`): five machines of three apps,
//! fourteen messages interleaved, three settlements. The replica follows the four of the two apps it knows, and
//! rebuilds what the provers' own reference machines hold; the shielded machine is of an app it does not run.
//! The logs and the state it rebuilds are written beside the session, for the same check in WebAssembly.
use replica::{Replica, Settings, Word, hex, logs, unhex, unhex_word};
use serde_json::Value;

fn words(value: &Value) -> Vec<Word> {
    value.as_array().unwrap().iter().map(|w| unhex_word(w.as_str().unwrap()).unwrap()).collect()
}

fn streams(value: &Value) -> Vec<Vec<u8>> {
    value.as_array().unwrap().iter().map(|w| unhex(w.as_str().unwrap()).unwrap()).collect()
}

#[test]
fn the_session_is_rebuilt_from_its_logs() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/hub");
    let read =
        |name: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap() };
    let session = read("session.json");
    let hub: [u8; 20] = unhex(session["contract"].as_str().unwrap()).unwrap().try_into().unwrap();
    let (apps, geneses) = (words(&session["apps"]), words(&session["geneses"]));
    let settings =
        Settings { chain_id: session["chain_id"].as_u64().unwrap(), hub, brainfuck: apps[0], coins: apps[1] };

    // The logs, as the hub would emit them: the machines, the posts, then each settlement's steps.
    let mut all = Vec::new();
    for (k, (app, genesis)) in apps.iter().zip(&geneses).enumerate() {
        all.push(logs::created(&hub, k as u64, app, genesis, "machine", 10, k as u64));
    }
    // A machine of an app nobody here runs, and one of a known app that starts elsewhere: neither is followed.
    all.push(logs::created(&hub, 5, &[9; 32], &geneses[0], "unknown", 10, 5));
    all.push(logs::created(&hub, 6, &apps[1], &geneses[0], "elsewhere", 10, 6));
    let machines: Vec<u64> = session["post_machine"].as_array().unwrap().iter().map(|m| m.as_u64().unwrap()).collect();
    let (firsts, seconds) = (streams(&session["post_first"]), streams(&session["post_second"]));
    let accumulators = words(&session["accumulators"]);
    let mut counts = [0u64; 7];
    for (k, machine) in machines.iter().enumerate() {
        let index = counts[*machine as usize];
        counts[*machine as usize] += 1;
        all.push(logs::posted(&hub, *machine, index, &accumulators[k], &firsts[k], &seconds[k], 20 + k as u64, 0));
    }
    all.push(logs::posted(&hub, 5, 0, &[1; 32], b"to nobody", b"", 31, 0));
    for (block, name) in [(40, "first"), (50, "second"), (60, "third")] {
        let land = read(&format!("{name}.land.json"));
        let (before, after, inbox) = (words(&land["before"]), words(&land["after"]), words(&land["inbox"]));
        for (k, machine) in land["machines"].as_array().unwrap().iter().enumerate() {
            all.push(logs::settled(&hub, machine.as_u64().unwrap(), &before[k], &after[k], &inbox[k], block, k as u64));
        }
    }

    let mut replica = Replica::new(settings.clone());
    // Settled as far as the first settlement, then the rest: a page sees the chain in pieces.
    let cut = all.len() - 6;
    for log in &all[..cut] {
        replica.take_rpc_log(log).unwrap();
    }
    assert_eq!(replica.machines[0].unsettled(), 2, "machine 0 stopped inside its first message");
    assert_eq!(replica.machines[1].position, Some(2));
    assert_eq!(replica.machines[1].unsettled(), 1);
    assert_eq!(replica.machines[2].position, Some(0));
    for log in &all[cut..] {
        replica.take_rpc_log(log).unwrap();
    }

    let (configurations, inboxes, domains) =
        (words(&session["configurations"]), words(&session["inboxes"]), words(&session["domains"]));
    for k in 0..4 {
        let machine = &replica.machines[k];
        assert_eq!(machine.domain, domains[k]);
        assert_eq!(machine.tip_configuration(), Some(configurations[k]), "machine {k} stands where the prover's did");
        assert_eq!(machine.settled, configurations[k], "and is settled there");
        assert_eq!(machine.position, machine.tip());
        assert_eq!(machine.unsettled(), 0);
        assert_eq!(machine.alarm, None);
    }
    let state = replica.state();
    assert_eq!(state["machines"][0]["tip"]["inbox"], hex(&inboxes[0]));
    assert_eq!(state["machines"][3]["tip"]["inbox"], hex(&inboxes[3]));
    let outputs = streams(&session["outputs"]);
    for (k, machine) in [0usize, 2].into_iter().enumerate() {
        let replica::Body::Brainfuck(body) = &replica.machines[machine].body else { panic!("a Brainfuck machine") };
        assert_eq!(body.machine.output, outputs[k]);
    }
    assert_eq!(replica.machines[4].kind(), None, "the shielded machine is of an app the replica does not run");
    assert_eq!(replica.machines[5].name, "unknown");
    assert_eq!(replica.machines[5].kind(), None);
    assert_eq!(replica.machines[6].kind(), None);
    assert_eq!(replica.machines[5].posted, 1);
    assert_eq!(replica.timeline.len(), 11);
    assert_eq!(replica.settlements.len(), 9);
    assert_eq!(replica.strays, 0);
    assert!(state["timeline"].as_array().unwrap().iter().all(|entry| entry["settled"] == true));
    // The keys of the session hold what the session left them.
    let keys = words(&session["keys"]);
    assert_eq!(replica.owned(1, &keys[0]), vec![(3, 70)]);
    assert_eq!(replica.owned(1, &keys[1]), vec![(2, 130)]);
    assert_eq!(replica.owned(3, &keys[0]), vec![(1, 100)]);

    // A log of another contract, and one of no event of the hub's, are counted and change nothing.
    let mut stray = all[0].clone();
    stray["address"] = Value::String(hex(&[7; 20]));
    replica.take_rpc_log(&stray).unwrap();
    let mut odd = all[0].clone();
    odd["topics"][0] = Value::String(hex(&[5; 32]));
    replica.take_rpc_log(&odd).unwrap();
    assert_eq!(replica.strays, 2);
    assert_eq!(replica.state()["machines"], state["machines"]);

    std::fs::write(dir.join("logs.json"), serde_json::to_string(&all).unwrap()).unwrap();
    std::fs::write(dir.join("replica.json"), serde_json::to_string(&state).unwrap()).unwrap();
    std::fs::write(dir.join("selftest.txt"), replica::selftest().unwrap()).unwrap();
}
