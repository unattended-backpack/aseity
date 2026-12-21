//! The replica over the hub session's logs (`cargo run --release -p hubsettle`): five machines of three apps,
//! thirteen messages interleaved, three settlements that walk the queues, then a message posted after the third,
//! which waits. What it rebuilds is what the provers' own reference machines hold, the shielded machine (4) among
//! them: it passes what was posted to it and makes Carol's deposited note.
//! The logs and the state it rebuilds are written beside the session, for the same check in WebAssembly.
use replica::run::Point;
use replica::{Replica, Settings, Word, hex, logs, unhex, unhex_word};
use serde_json::{Value, json};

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
        Settings::standard(session["chain_id"].as_u64().unwrap(), hub, apps[0], apps[1], Some(apps[4]));

    // The logs, as the hub would emit them: the machines, the posts, then each settlement's steps.
    let mut all = Vec::new();
    for (k, (app, genesis)) in apps.iter().zip(&geneses).enumerate() {
        all.push(logs::created(&hub, k as u64, app, &[0xc0 + k as u8; 20], genesis, "machine", 10, k as u64));
    }
    // A machine of an app nobody here runs, and one of a known app that starts elsewhere: neither is followed.
    all.push(logs::created(&hub, 5, &[9; 32], &[9; 20], &geneses[0], "unknown", 10, 5));
    all.push(logs::created(&hub, 6, &apps[1], &[6; 20], &geneses[0], "elsewhere", 10, 6));
    let machines: Vec<u64> = session["post_machine"].as_array().unwrap().iter().map(|m| m.as_u64().unwrap()).collect();
    let messages = streams(&session["post_message"]);
    let commitments = words(&session["commitments"]);
    let origins: Vec<Word> = session["post_origin"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| aseity::address(&unhex(a.as_str().unwrap()).unwrap().try_into().unwrap()))
        .collect();
    let values = words(&session["post_value"]);
    let mut queues: Vec<Vec<Word>> = vec![Vec::new(); 7];
    for (k, machine) in machines.iter().enumerate() {
        let index = queues[*machine as usize].len() as u64;
        let entry = aseity::Entry::Queued { origin: origins[k], value: values[k] };
        assert_eq!(entry.commitment(&aseity::flat(&messages[k])), commitments[k]);
        queues[*machine as usize].push(commitments[k]);
        all.push(logs::posted(&hub, *machine, index, &entry, &messages[k], 20 + k as u64, 0));
    }
    let nobody = aseity::Entry::Queued { origin: origins[0], value: [0; 32] };
    all.push(logs::posted(&hub, 5, 0, &nobody, b"to nobody", 31, 0));
    // Each root's steps settled: each walks its machine's queue, and publishes what it reaches and the exits it took
    // in (`Hub._open`), counted from where the hub holds the machine.
    let mut counts = [0u64; 7];
    let mut land_root = |all: &mut Vec<Value>, block: u64, name: &str| {
        let land = read(&format!("{name}.land.json"));
        let (before, after, inbox) = (words(&land["before"]), words(&land["after"]), words(&land["inbox"]));
        for (k, machine) in land["machines"].as_array().unwrap().iter().enumerate() {
            let machine = machine.as_u64().unwrap();
            let reached = Point { accumulator: inbox[k], queue: land["queue"][k].as_u64().unwrap() };
            all.push(logs::settled(&hub, machine, &before[k], &after[k], &reached, block + 1, 100 * k as u64));
            let opening = replica::Opening::from_json(&land["openings"][k], counts[machine as usize]).expect("an opening");
            assert_eq!(opening.envelope.hash(), after[k], "the opening is where the step ends");
            counts[machine as usize] = opening.envelope.exits;
            all.extend(logs::opening(&hub, machine, &opening, block + 1, 100 * k as u64 + 1));
        }
    };
    for (block, name) in [(40, "first"), (50, "second"), (60, "third")] {
        land_root(&mut all, block, name);
    }
    // A deposit of 100 wei posted to machine 1 after the third settlement: it waits in the queue.
    let keys = words(&session["keys"]);
    let late = coins::mint(&keys[1], &[9; 16]);
    let late_entry = aseity::Entry::Queued { origin: origins[4], value: aseity::number(100) };
    queues[1].push(late_entry.commitment(&aseity::flat(&late)));
    all.push(logs::posted(&hub, 1, 3, &late_entry, &late, 65, 0));

    let mut replica = Replica::new(settings.clone());
    // Settled as far as the first settlement, then the rest: a page sees the chain in pieces.
    let block = |log: &Value| u64::from_str_radix(log["blockNumber"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let cut = all.iter().position(|log| block(log) >= 0x32).unwrap();
    for log in &all[..cut] {
        replica.take_rpc_log(log).unwrap();
    }
    assert_eq!(replica.machines[0].unsettled(), 2, "machine 0 stopped inside its first message");
    assert_eq!(replica.machines[1].position, Some(2));
    assert_eq!(replica.machines[1].unsettled(), 1);
    assert_eq!(replica.machines[2].position, Some(0));
    // Machine 0, pinned where the first settlement left it, inside its first message: opened by running it again.
    let inside = replica.machines[0].settled;
    let pin = logs::pinned(&hub, 0, &inside, 50, 9);
    replica.take_rpc_log(&pin).unwrap();
    // The logs in the order this replica took them, for the page's module to take the same (`wasm_check.cjs`).
    let mut written: Vec<Value> = all[..cut].to_vec();
    written.push(pin);
    written.extend(all[cut..].iter().cloned());
    let opened = replica.machines[0].envelope_of(&inside).expect("a configuration inside a message opens");
    assert_eq!(opened.hash(), inside);
    for log in &all[cut..] {
        replica.take_rpc_log(log).unwrap();
    }
    // Before any pin, each exit the session owes is shown under the configuration its machine stands at.
    let finals = words(&session["final_configurations"]);
    for machine in session["exit_machine"].as_array().unwrap().iter().map(|m| m.as_u64().unwrap() as usize) {
        assert_eq!(replica.machines[machine].settled, finals[machine], "machine {machine} stands where the session left it");
        assert!(replica.machines[machine].pins.iter().all(|pin| pin.configuration != finals[machine]), "not pinned there");
        assert!(replica.machines[machine].exit_proof(&finals[machine], 0).is_some(), "an exit under where machine {machine} stands");
    }
    // Every machine pinned where the session leaves it: each opens to the words the reference gives, and every exit
    // the session owes is one a vault pays under its pin.
    for (k, configuration) in finals.iter().enumerate() {
        let pin = logs::pinned(&hub, k as u64, configuration, 80, k as u64);
        replica.take_rpc_log(&pin).unwrap();
        written.push(pin);
        let envelope = replica.machines[k].envelope_of(configuration).expect("a settled configuration opens");
        assert_eq!(envelope.app, words(&session["final_apps"])[k], "machine {k}'s word");
        assert_eq!(envelope.held, words(&session["final_held"])[k], "machine {k}'s purse");
        assert_eq!(envelope.outbox, words(&session["final_outboxes"])[k], "machine {k}'s outbox");
        assert_eq!(envelope.exits, session["final_exits"][k].as_u64().unwrap(), "machine {k}'s exits");
    }
    let owed: Vec<u64> = session["exit_machine"].as_array().unwrap().iter().map(|m| m.as_u64().unwrap()).collect();
    for (k, machine) in owed.iter().enumerate() {
        let followed = &replica.machines[*machine as usize];
        let (envelope, exit, path) = followed.exit_proof(&finals[*machine as usize], 0).expect("the exit is shown");
        assert_eq!(exit, aseity::Exit::payment(&words(&session["exit_to"])[k], &words(&session["exit_value"])[k]));
        assert_eq!(aseity::Outbox::climb(&exit.leaf(), 0, &path), envelope.outbox);
        let (calldata, _) = replica.execution(*machine, &finals[*machine as usize], 0).unwrap();
        assert_eq!(calldata.len(), 4 + 32 * (7 + 3 + 1 + 2 + 32 + 1), "the head, and the empty data's length");
        assert_eq!(calldata[..4], [0x7c, 0x71, 0x2d, 0xb2], "MachineVault.execute's selector (forge inspect)");
        let (calldata, _) = replica.abandonment(*machine, &finals[*machine as usize], 0, &[0xee; 20]).unwrap();
        assert_eq!(calldata.len(), 4 + 32 * (7 + 3 + 3 + 32 + 1));
    }
    assert!(replica.machines[2].exit_proof(&finals[2], 0).is_none(), "machine 2 owes no exit");

    // The session's fact about machine 1, stated in a set of two: read back to the machine, the configuration and
    // the path `Hub.isFact` climbs; pinned once the configuration is, never the machine's now, which moved on.
    let word = |name: &str| replica::unhex_word(session[name].as_str().unwrap()).unwrap();
    let (program, configuration, statement) = (word("holding_program"), word("holding_configuration"), word("holding_statement"));
    assert_eq!(aseity::h(&configuration, &statement), word("holding_fact"));
    let other = [0x5a; 32];
    let leaves = [replica::fact_word(&other, &other), replica::fact_word(&program, &word("holding_fact"))];
    let set = keccak256::hash_pair(&leaves[0], &leaves[1]);
    for (place, (p, f)) in [(other, other), (program, word("holding_fact"))].iter().enumerate() {
        let log = logs::stated(&hub, p, f, &set, place as u64, 81, 10 + place as u64);
        replica.take_rpc_log(&log).unwrap();
        written.push(log);
    }
    let read = replica.machine_fact(&program, &configuration, &statement).expect("the fact is read back");
    assert_eq!(read["root"], hex(&set));
    assert_eq!(read["index"], 1);
    assert_eq!(read["path"], json!([hex(&leaves[0])]));
    // The holding root is the session's last settlement of machine 1, so the configuration the fact was read at is
    // pinned and is where the machine stands now. (With the staged lane gone, no later settlement moves it on.)
    assert_eq!(read["machines"], json!([{ "machine": 1, "kind": hex(&replica.machines[1].app), "pinned": true, "now": true }]));
    assert!(replica.machine_fact(&program, &configuration, &other).is_none(), "a statement never stated");
    assert!(replica.machines[1].exit_proof(&replica.machines[1].genesis, 0).is_none(), "an exit under a configuration never pinned");

    let (configurations, inboxes, domains) =
        (words(&session["configurations"]), words(&session["inboxes"]), words(&session["domains"]));
    for k in 0..4 {
        let machine = &replica.machines[k];
        let settled = configurations[k];
        assert_eq!(machine.domain, domains[k]);
        assert_eq!(machine.settled, settled, "machine {k} is settled where the prover's machine stood");
        assert_eq!(machine.settled_inbox, inboxes[k]);
        assert_eq!(machine.alarm, None);
        if k == 1 {
            // The late deposit: still queued, past the settled run.
            assert_eq!(machine.unsettled(), 1);
            assert_eq!(machine.position, Some(machine.settled_count as u64));
            assert_eq!(machine.run().last().unwrap().index, 3);
            continue;
        }
        assert_eq!(machine.tip_configuration(), Some(settled), "machine {k} stands where the prover's did");
        assert_eq!(machine.position, machine.tip());
        assert_eq!(machine.unsettled(), 0);
    }
    let state = replica.state();
    // Each machine's creator, its vault, is where the page posts to it.
    assert_eq!(state["machines"][3]["creator"], hex(&[0xc3; 20]));
    assert_eq!(state["machines"][0]["tip"]["inbox"], hex(&inboxes[0]));
    assert_eq!(state["machines"][3]["tip"]["inbox"], hex(&inboxes[3]));
    let indices: Vec<u64> = replica.machines[1].run().iter().map(|taken| taken.index).collect();
    assert_eq!(indices, [0, 1, 2, 3]);
    let outputs = streams(&session["outputs"]);
    for (k, machine) in [0usize, 2].into_iter().enumerate() {
        assert_eq!(replica.query(machine as u64, "output", &Value::Null), hex(&outputs[k]));
    }
    // The shielded machine: the junk posted to it passed, and Carol's deposit made her note.
    let shielding = &replica.machines[4];
    let finals = words(&session["final_configurations"]);
    assert_eq!(shielding.kind(), Some("shielded"));
    assert_eq!(shielding.posted, 2);
    assert_eq!(shielding.settled, finals[4]);
    assert_eq!(shielding.tip_configuration(), Some(finals[4]));
    assert_eq!((shielding.alarm.clone(), shielding.unsettled()), (None, 0));
    assert_eq!(shielding.run().len(), 2);
    let tip = &state["machines"][4]["tip"];
    assert_eq!((tip["notes"].as_u64(), tip["spent"].as_u64(), tip["exits"].as_u64()), (Some(2), Some(0), Some(0)));
    assert_eq!(tip["held"], "100");
    assert_eq!(replica.machines[5].name, "unknown");
    assert_eq!(replica.machines[5].kind(), None);
    assert_eq!(replica.machines[6].kind(), None);
    assert_eq!(replica.machines[5].posted, 1);
    assert_eq!(replica.timeline.len(), 14);
    assert_eq!(replica.settlements.len(), 8, "seven of the followed machines, one of the shielded one");
    assert_eq!(replica.strays, 0);
    let timeline = state["timeline"].as_array().unwrap();
    assert_eq!(timeline.len(), 14);
    assert_eq!(timeline.iter().filter(|entry| entry["settled"] != true).count(), 1, "the late deposit alone");
    // The keys hold what the session left them, and the late deposit is Bob's on the tip.
    let values = |machine: u64, key: &Word| -> Vec<u128> {
        let mut values: Vec<u128> = replica.owned(machine, key).into_iter().map(|(_, value)| value.parse().unwrap()).collect();
        values.sort_unstable();
        values
    };
    // Transfers and withdrawals are posted entries since step 6c, and this session posts no batch: the payloads
    // posted through the vault are messages of no kind, which the machines pass. So every coin is a deposit's. Keys
    // are a machine's own: machine 3's are the same secrets' keys there.
    assert_eq!(values(1, &keys[0]), vec![100, 100]);
    assert_eq!(state["machines"][1]["tip"]["exits"], 0);
    assert_eq!(state["machines"][0]["tip"]["exits"], 1, "Brainfuck paid back the wei sent with its second message");
    assert_eq!(values(1, &keys[1]), vec![100]);
    let on3 = coins::Place { chain: session["chain_id"].as_u64().unwrap(), hub, machine: 3 };
    let (alice3, bob3) = (coins::public_key(&on3, &[0xa1; 32]), coins::public_key(&on3, &[0xb0; 32]));
    assert_eq!(values(3, &alice3), Vec::<u128>::new());
    assert_eq!(values(3, &bob3), vec![100]);

    // Entries an operator holds, not yet posted: the machine as it would be with them posted in one batch. Alice
    // pays Bob 30, then 20 out of that payment's change, before any batch carries the first; both apply. The chain's
    // own view does not move.
    let on1 = coins::Place { chain: session["chain_id"].as_u64().unwrap(), hub, machine: 1 };
    let (alice, bob) = (coins::public_key(&on1, &[0xa1; 32]), coins::public_key(&on1, &[0xb0; 32]));
    assert_eq!((alice, bob), (keys[0], keys[1]));
    let domain = replica.machines[1].domain;
    let first = replica.owned(1, &alice)[0].0.clone();
    let first: Word = unhex(&first).unwrap().try_into().unwrap();
    let amount = |n: u64| replica::unwei(&n.to_string()).unwrap();
    let pay = coins::Transfer::send([first, first], bob, amount(30));
    let change = pay.outputs(&domain, &alice)[1];
    let again = coins::Transfer::send([change, change], bob, amount(20));
    let pooled = vec![pay.entry(&on1, &[0xa1; 32], &[1; 32], &[0; 32]), again.entry(&on1, &[0xa1; 32], &[2; 32], &[0; 32])];
    replica.set_pending(1, pooled.clone());
    let pending = |replica: &replica::Replica, key: &Word| -> Vec<u128> {
        let mut values: Vec<u128> = replica.owned_pending(1, key).into_iter().map(|(_, value)| value.parse().unwrap()).collect();
        values.sort_unstable();
        values
    };
    assert_eq!(pending(&replica, &alice), vec![50, 100]);
    assert_eq!(pending(&replica, &bob), vec![20, 30, 100]);
    let chain: Vec<String> = replica.owned(1, &alice).into_iter().map(|(_, value)| value).collect();
    assert_eq!(chain, ["100", "100"], "the chain's view does not move");
    let shown = &replica.state()["machines"][1]["pending"];
    let did: Vec<&str> = shown["entries"].as_array().unwrap().iter().map(|e| e["outcome"]["did"].as_str().unwrap()).collect();
    assert_eq!(did, ["sent", "sent"]);
    assert_eq!(shown["entries"][0]["asks"]["what"], "transfer");
    assert_eq!(shown["entries"][0]["asks"]["owner"], hex(&alice));
    assert_eq!(shown["entries"][1]["asks"]["amount"], "20");
    // Another machine's entries are left out, and none left is no pending batch.
    replica.set_pending(0, pooled);
    assert!(replica.state()["machines"][0]["pending"].is_null());
    replica.set_pending(1, Vec::new());
    assert!(replica.state()["machines"][1]["pending"].is_null());
    assert_eq!(pending(&replica, &alice), vec![100, 100]);

    // A log of another contract, and one of no event of the hub's, are counted and change nothing.
    let mut stray = all[0].clone();
    stray["address"] = Value::String(hex(&[7; 20]));
    replica.take_rpc_log(&stray).unwrap();
    let mut odd = all[0].clone();
    odd["topics"][0] = Value::String(hex(&[5; 32]));
    replica.take_rpc_log(&odd).unwrap();
    assert_eq!(replica.strays, 2);
    assert_eq!(replica.state()["machines"], state["machines"]);

    // A replica that runs none of these programs still reads every settled exit from what the settlements published,
    // opens each machine where it settled, and makes the same execution: the outbox needs no machine's program.
    let mut blind = Replica::new(Settings::of_apps(session["chain_id"].as_u64().unwrap(), hub, &json!({})).unwrap());
    for log in &written {
        blind.take_rpc_log(log).unwrap();
    }
    for (k, machine) in owed.iter().enumerate() {
        let (m, at) = (*machine as usize, &finals[*machine as usize]);
        assert!(blind.machines[m].follow.is_none(), "machine {m} is not run");
        assert_eq!(blind.machines[m].envelope_of(at), replica.machines[m].envelope_of(at), "machine {m} opens alike");
        assert_eq!(blind.machines[m].known_exits()[0], aseity::Exit::payment(&words(&session["exit_to"])[k], &words(&session["exit_value"])[k]));
        assert_eq!(blind.execution(*machine, at, 0).unwrap(), replica.execution(*machine, at, 0).unwrap());
        assert_eq!(blind.state()["machines"][m]["exits"], replica.state()["machines"][m]["exits"]);
    }
    assert!(blind.machines.iter().all(|m| m.alarm.is_none()), "nothing published disagrees with the hub's rules");

    std::fs::write(dir.join("logs.json"), serde_json::to_string(&written).unwrap()).unwrap();
    std::fs::write(dir.join("replica.json"), serde_json::to_string(&state).unwrap()).unwrap();
    std::fs::write(dir.join("selftest.txt"), replica::selftest().unwrap()).unwrap();
}
