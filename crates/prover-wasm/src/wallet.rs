//! The shielded wallet's calls (see the crate's documentation): JSON in, JSON out, over `shieldedwallet`.

use serde_json::{Value, json};
use shieldedwallet::seal::Recipient;
use shieldedwallet::{Handover, Machine, Reveal, Wallet, hex, unhex, word};

fn wallet(input: &Value) -> Result<Wallet, String> {
    let key = word(&input["key"]).map_err(|_| "no spending key")?;
    let mut wallet = Wallet::from_state(key, &input["state"])?;
    // Optimistic anchoring is the caller's to ask for, each time (decision 17).
    wallet.optimistic = input["optimistic"] == true;
    Ok(wallet)
}

fn machine(input: &Value) -> Result<Machine, String> {
    Machine::rebuild(&input["chain"], input["machine"].as_u64())
}

fn amount(input: &Value) -> Result<u128, String> {
    input["amount"].as_str().and_then(|text| text.parse().ok()).ok_or_else(|| "an amount is wei below 2^128, as a decimal string".to_string())
}

fn payee(input: &Value) -> Result<(Recipient, String), String> {
    let to = input["to"].as_str().ok_or("no payee")?.trim();
    let payee = Recipient::parse(to)?;
    Ok((payee, format!("{}..", &to[..16.min(to.len())])))
}

fn handover(h: &Handover) -> Value {
    json!({ "body": h.body, "id": h.id, "what": h.what, "proof_bytes": h.proof_bytes })
}

pub fn call(name: &[u8], input: &Value) -> Result<Value, String> {
    let rng = &mut rand::rng();
    match name {
        b"key" => {
            let (seed, domain) = (word(&input["seed"]).map_err(|_| "no seed")?, word(&input["domain"]).map_err(|_| "no domain")?);
            Ok(json!({ "key": format!("0x{}", hex(&shieldedwallet::ark_key(&seed, &domain))) }))
        }
        b"address" => Ok(json!({ "address": wallet(input)?.address() })),
        b"balance" => {
            let (mut wallet, machine) = (wallet(input)?, machine(input)?);
            let mut answer = wallet.balance(&machine);
            answer["state"] = wallet.state();
            answer["status"] = machine.status();
            Ok(answer)
        }
        b"deposit" => {
            let mut wallet = wallet(input)?;
            let post = wallet.deposit(amount(input)?);
            Ok(json!({
                "state": wallet.state(), "calldata": format!("0x{}", hex(&post.calldata)), "value": post.value.to_string(),
                "names": format!("0x{}", hex(&post.names)),
            }))
        }
        b"send" => {
            let (mut wallet, machine, (payee, named)) = (wallet(input)?, machine(input)?, payee(input)?);
            wallet.reckon(&machine);
            let made = wallet.send(&machine, &payee, &named, amount(input)?, rng)?;
            Ok(json!({ "state": wallet.state(), "handover": handover(&made) }))
        }
        b"split" => {
            // `alone`: split the only note ready too, which ties it up until the split enters the run.
            let (mut wallet, machine) = (wallet(input)?, machine(input)?);
            wallet.reckon(&machine);
            let made = wallet.split(&machine, input["alone"] == true, rng)?;
            Ok(json!({ "state": wallet.state(), "handover": made.as_ref().map(handover) }))
        }
        b"withdraw" => {
            let (mut wallet, machine) = (wallet(input)?, machine(input)?);
            let to = input["to"].as_str().ok_or("no account to pay")?;
            let account: [u8; 20] =
                unhex(to).ok().and_then(|bytes| bytes.try_into().ok()).ok_or("an L1 account is 20 bytes")?;
            wallet.reckon(&machine);
            let made = wallet.withdraw(&machine, amount(input)?, &account, rng)?;
            Ok(json!({ "state": wallet.state(), "handover": handover(&made) }))
        }
        b"private" => {
            let (mut wallet, machine, (payee, named)) = (wallet(input)?, machine(input)?, payee(input)?);
            let post = wallet.private(&machine, &payee, &named, amount(input)?, rng)?;
            Ok(json!({
                "state": wallet.state(), "calldata": format!("0x{}", hex(&post.calldata)), "value": post.value.to_string(),
                "c": format!("0x{}", hex(&post.names)),
            }))
        }
        b"cancels" => {
            let (wallet, machine) = (wallet(input)?, machine(input)?);
            let mut cancels = wallet.cancels(&machine)?;
            // With `origin`, an L1 account, every entry it posted: a wallet that lost its private payments finds them.
            if let Some(origin) = input["origin"].as_str() {
                let origin: [u8; 20] =
                    unhex(origin).ok().and_then(|bytes| bytes.try_into().ok()).ok_or("an L1 account is 20 bytes")?;
                for found in Wallet::escrowed_from(&machine, &origin) {
                    if !cancels.iter().any(|c| c.index == found.index) {
                        cancels.push(found);
                    }
                }
            }
            let cancels: Vec<Value> = cancels
                .into_iter()
                .map(|c| {
                    json!({
                        "what": c.what, "index": c.index, "origin": format!("0x{}", hex(&c.origin)),
                        "value": shielded::note_value(&c.value).map_or_else(|| format!("0x{}", hex(&c.value)), |v| v.to_string()),
                        "calldata": format!("0x{}", hex(&c.calldata)),
                    })
                })
                .collect();
            Ok(json!({ "cancels": cancels }))
        }
        b"reveals" => {
            let (wallet, machine) = (wallet(input)?, machine(input)?);
            let reveals: Vec<Value> = wallet
                .reveals(&machine, rng)?
                .into_iter()
                .map(|r| match r {
                    Reveal::Ready { c, what, body, proof_bytes } => {
                        json!({ "c": format!("0x{}", hex(&c)), "what": what, "body": body, "proof_bytes": proof_bytes })
                    }
                    Reveal::Waiting { what, why } => json!({ "what": what, "why": why }),
                })
                .collect();
            Ok(json!({ "reveals": reveals }))
        }
        b"revealed" => {
            let mut wallet = wallet(input)?;
            wallet.revealed(&word(&input["c"])?);
            Ok(json!({ "state": wallet.state() }))
        }
        b"forget" => {
            let (mut wallet, machine) = (wallet(input)?, machine(input)?);
            let what = wallet.forget(&machine, input["id"].as_str().ok_or("no transaction named")?)?;
            Ok(json!({ "state": wallet.state(), "forgot": what }))
        }
        b"resubmit" => {
            let (mut wallet, machine) = (wallet(input)?, machine(input)?);
            let said = wallet.reckon(&machine);
            let (made, failed) = wallet.remake(&machine, rng);
            let again: Vec<Value> = wallet
                .resubmissions(&machine)
                .into_iter()
                .filter(|(_, body)| !made.iter().any(|m| m.body == *body))
                .map(|(what, body)| json!({ "what": what, "body": body }))
                .collect();
            let made: Vec<Value> = made.iter().map(handover).collect();
            Ok(json!({ "state": wallet.state(), "made": made, "again": again, "failed": failed, "said": said }))
        }
        other => Err(format!("no call named shielded.{}", String::from_utf8_lossy(other))),
    }
}
