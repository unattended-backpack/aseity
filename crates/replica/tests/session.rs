//! The replica over the hub session's logs (`cargo run --release -p hubsettle`): five machines of three apps, twelve
//! messages interleaved, three settlements of queued messages, then a fourth of messages carried by the runs it
//! staged, ahead of a message posted after the third. What it rebuilds is what the provers' own reference machines
//! hold, the shielded machine (4) among them: it passes what was posted to it and applies the two transactions a
//! run carried witnessed, their proofs never on the chain.
//! The logs and the state it rebuilds are written beside the session, for the same check in WebAssembly.
use replica::run::{Kind, Point, decode_stage_call};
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
    let read = |name: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap() };
    let session = read("session.json");
    let hub: [u8; 20] = unhex(session["contract"].as_str().unwrap()).unwrap().try_into().unwrap();
    let (apps, geneses) = (words(&session["apps"]), words(&session["geneses"]));
    let settings =
        Settings { chain_id: session["chain_id"].as_u64().unwrap(), hub, brainfuck: apps[0], coins: apps[1], shielded: Some(apps[4]) };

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
    let commitments = words(&session["commitments"]);
    let mut queues: Vec<Vec<Word>> = vec![Vec::new(); 7];
    for (k, machine) in machines.iter().enumerate() {
        let index = queues[*machine as usize].len() as u64;
        queues[*machine as usize].push(commitments[k]);
        all.push(logs::posted(&hub, *machine, index, &commitments[k], &firsts[k], &seconds[k], 20 + k as u64, 0));
    }
    all.push(logs::posted(&hub, 5, 0, &[1; 32], b"to nobody", b"", 31, 0));
    // Each root's runs staged, then its steps settled.
    let mut land_root = |all: &mut Vec<Value>, queues: &[Vec<Word>], block: u64, name: &str| {
        let land = read(&format!("{name}.land.json"));
        for (k, data) in land["stage_data"].as_array().unwrap().iter().enumerate() {
            let data = unhex(data.as_str().unwrap()).unwrap();
            let (machine, staged) = decode_stage_call(&data).unwrap();
            let mut reached = staged.at;
            for entry in &staged.entries {
                let commitment = match entry.kind {
                    Kind::Queued => queues[machine as usize][reached.queue as usize],
                    Kind::Whole => coins::commitment(&entry.first, &entry.second),
                    Kind::Witnessed => coins::witnessed_commitment(&entry.first),
                };
                reached = reached.after(entry.kind, &commitment);
            }
            all.push(logs::staged(&hub, &data, &reached, block, k as u64));
        }
        let (before, after, inbox) = (words(&land["before"]), words(&land["after"]), words(&land["inbox"]));
        for (k, machine) in land["machines"].as_array().unwrap().iter().enumerate() {
            let reached = Point {
                accumulator: inbox[k],
                queue: land["queue"][k].as_u64().unwrap(),
                batched: land["batched"][k].as_bool().unwrap(),
            };
            all.push(logs::settled(&hub, machine.as_u64().unwrap(), &before[k], &after[k], &reached, block + 1, k as u64));
        }
    };
    for (block, name) in [(40, "first"), (50, "second"), (60, "third")] {
        land_root(&mut all, &queues, block, name);
    }
    // A mint posted to machine 1 after the third settlement: the fourth's run goes ahead of it.
    let keys = words(&session["keys"]);
    let late = coins::mint(&keys[1], &[9; 16]);
    queues[1].push(coins::commitment(&late, b""));
    all.push(logs::posted(&hub, 1, 3, &queues[1][3], &late, b"", 65, 0));
    land_root(&mut all, &queues, 70, "fourth");

    let mut replica = Replica::new(settings.clone());
    // Settled as far as the first settlement, then the rest: a page sees the chain in pieces.
    let cut = all.iter().position(|log| log["blockNumber"] == "0x32").unwrap();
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

    let (configurations, fourths, inboxes, domains) = (
        words(&session["configurations"]),
        words(&session["fourth_configurations"]),
        words(&session["inboxes"]),
        words(&session["domains"]),
    );
    for k in 0..4 {
        let machine = &replica.machines[k];
        let settled = if k % 2 == 0 { configurations[k] } else { fourths[k / 2] };
        assert_eq!(machine.domain, domains[k]);
        assert_eq!(machine.settled, settled, "machine {k} is settled where the prover's machine stood");
        assert_eq!(machine.settled_inbox, inboxes[k]);
        assert_eq!(machine.alarm, None);
        if k == 1 {
            // The late mint: still queued, and projected after the run that went ahead of it.
            assert_eq!(machine.unsettled(), 1);
            assert_eq!(machine.position, Some(machine.settled_count as u64));
            assert_eq!(machine.run().last().unwrap().source, replica::Source::Queued(3));
            continue;
        }
        assert_eq!(machine.tip_configuration(), Some(settled), "machine {k} stands where the prover's did");
        assert_eq!(machine.position, machine.tip());
        assert_eq!(machine.unsettled(), 0);
    }
    let state = replica.state();
    assert_eq!(state["machines"][0]["tip"]["inbox"], hex(&inboxes[0]));
    assert_eq!(state["machines"][3]["tip"]["inbox"], hex(&inboxes[3]));
    let sources: Vec<&str> =
        replica.machines[1].run().iter().map(|taken| taken.source.kind().name()).collect();
    assert_eq!(sources, ["queued", "queued", "queued", "witnessed", "whole", "queued"]);
    let outputs = streams(&session["outputs"]);
    for (k, machine) in [0usize, 2].into_iter().enumerate() {
        let replica::Body::Brainfuck(body) = &replica.machines[machine].body else { panic!("a Brainfuck machine") };
        assert_eq!(body.machine.output, outputs[k]);
    }
    // The shielded machine: the junk posted to it passed, Carol's mint and her payment to Dave applied.
    let shielding = &replica.machines[4];
    let finals = words(&session["final_configurations"]);
    assert_eq!(shielding.kind(), Some("shielded"));
    assert_eq!(shielding.posted, 1);
    assert_eq!(shielding.settled, finals[4]);
    assert_eq!(shielding.tip_configuration(), Some(finals[4]));
    assert_eq!((shielding.alarm.clone(), shielding.unsettled()), (None, 0));
    let sources: Vec<&str> = shielding.run().iter().map(|taken| taken.source.kind().name()).collect();
    assert_eq!(sources, ["queued", "witnessed", "witnessed"]);
    let tip = &state["machines"][4]["tip"];
    assert_eq!((tip["notes"].as_u64(), tip["spent"].as_u64(), tip["supply"].as_u64()), (Some(4), Some(4), Some(100)));
    assert_eq!(replica.machines[5].name, "unknown");
    assert_eq!(replica.machines[5].kind(), None);
    assert_eq!(replica.machines[6].kind(), None);
    assert_eq!(replica.machines[5].posted, 1);
    assert_eq!(replica.timeline.len(), 13);
    assert_eq!(replica.settlements.len(), 11, "nine of the followed machines, two of the shielded one");
    assert_eq!(replica.strays, 0);
    let timeline = state["timeline"].as_array().unwrap();
    assert_eq!(timeline.len(), 18);
    assert_eq!(timeline.iter().filter(|entry| entry["settled"] != true).count(), 1, "the late mint alone");
    // The keys hold what the session left them, and the late mint is Bob's on the tip.
    let values = |machine: u64, key: &Word| -> Vec<u32> {
        let mut values: Vec<u32> = replica.owned(machine, key).into_iter().map(|(_, value)| value).collect();
        values.sort_unstable();
        values
    };
    assert_eq!(values(1, &keys[0]), vec![30, 70, 100]);
    assert_eq!(values(1, &keys[1]), vec![100, 100]);
    assert_eq!(values(3, &keys[0]), vec![60]);
    assert_eq!(values(3, &keys[1]), vec![40]);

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
