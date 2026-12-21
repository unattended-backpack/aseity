//! What a page needs to be its own node of the hub: the replica, and a wallet for the coins app.
//!
//! The page reads the hub's logs from any Ethereum node, feeds them to a [`Replica`], and shows what it holds.
//! Keys never leave the page: a secret is 32 random bytes the page makes (`crypto.getRandomValues`), and
//! [`transfer_message`] signs with it here. A message is two byte strings; [`post_calldata`] wraps them for
//! `MachineVault.post`, to be sent to the machine's vault by a wallet, with the wei it carries.
//!
//! Everything structured crosses as JSON text, and bytes as `Uint8Array` or 0x-prefixed hex.

use wasm_bindgen::prelude::*;

fn fail(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

fn key(bytes: &[u8], what: &str) -> Result<[u8; 32], JsError> {
    bytes.try_into().map_err(|_| fail(format!("{what} is {} bytes, not 32", bytes.len())))
}

/// The hub's machines, rebuilt from its logs.
#[wasm_bindgen]
pub struct Replica(replica::Replica);

#[wasm_bindgen]
impl Replica {
    /// `hub` is the contract's address, 0x-prefixed hex; `apps` the kinds to follow, as JSON text of an object
    /// of name to app id, as an operator's `config.json` gives them. A machine of no kind named is not followed.
    #[wasm_bindgen(constructor)]
    pub fn new(chain_id: f64, hub: &str, apps: &str) -> Result<Replica, JsError> {
        let hub = replica::unhex(hub).map_err(fail)?.try_into().map_err(|_| fail("an address is 20 bytes"))?;
        let apps: serde_json::Value = serde_json::from_str(apps).map_err(|_| fail("the apps are not JSON"))?;
        Ok(Replica(replica::Replica::new(replica::Settings::of_apps(chain_id as u64, hub, &apps).map_err(fail)?)))
    }

    /// The hub's event topics, as a JSON array of nine: `Created`, `Posted`, `Settled`, `Skipped`, `Pinned`,
    /// `Stated`, `Marker`, `Messages`, `Verdict`.
    pub fn topics(&self) -> String {
        serde_json::to_string(&self.0.topics().map(|topic| replica::hex(&topic))).unwrap()
    }

    /// Take logs: the JSON text of the array `eth_getLogs` returns, each `Marker` log with its `batchEntries`. They
    /// must come in the chain's order, each once. Returns how many were taken.
    #[wasm_bindgen(js_name = takeLogs)]
    pub fn take_logs(&mut self, logs: &str) -> Result<u32, JsError> {
        let logs: Vec<serde_json::Value> = serde_json::from_str(logs).map_err(fail)?;
        for log in &logs {
            self.0.take_rpc_log(log).map_err(fail)?;
        }
        Ok(logs.len() as u32)
    }

    /// Every block below `block` has been asked for: the next request starts there.
    #[wasm_bindgen(js_name = scannedTo)]
    pub fn scanned_to(&mut self, block: f64) {
        self.0.scanned_to(block as u64);
    }

    /// The first block whose logs have not been taken.
    #[wasm_bindgen(js_name = nextBlock)]
    pub fn next_block(&self) -> f64 {
        self.0.next_block as f64
    }

    /// Everything held, as JSON text: `machines`, `timeline` (the messages in the chain's order), `settlements`.
    pub fn state(&self) -> String {
        self.0.state().to_string()
    }

    /// One message whole, as JSON text (`first`, `second`, and a program's `output`), or nothing. `id` is
    /// `q<index>` for a queued message, or a carried message's commitment.
    pub fn message(&self, machine: u32, id: &str) -> Option<String> {
        self.0.message(machine.into(), id).map(|value| value.to_string())
    }

    /// Where a machine settles, as hex: what a transfer on it is signed for.
    pub fn domain(&self, machine: u32) -> Option<String> {
        self.0.machines.get(machine as usize).map(|followed| replica::hex(&followed.domain))
    }

    /// What executes exit `index` of a machine under the configuration `configuration` (hex), the one it is settled
    /// at or one pinned, as JSON text: `{ to, data, exit }`, `to` the machine's vault (its creator), `data` the calldata
    /// of `MachineVault.execute`, which anyone sends, and `exit` the exit.
    pub fn execution(&self, machine: u32, configuration: &str, index: f64) -> Result<String, JsError> {
        let configuration = replica::unhex_word(configuration).map_err(fail)?;
        let (data, exit) = self.0.execution(machine.into(), &configuration, index as u64).map_err(fail)?;
        Ok(self.sent(machine, &data, exit))
    }

    /// What gives up exit `index` of a machine under `configuration`, its wei sent to `payee` (hex), as JSON text, as
    /// `execution` gives it: only the exit's owner may send it (`MachineVault.abandon`).
    pub fn abandonment(&self, machine: u32, configuration: &str, index: f64, payee: &str) -> Result<String, JsError> {
        let configuration = replica::unhex_word(configuration).map_err(fail)?;
        let payee: [u8; 20] = replica::unhex(payee).map_err(fail)?.try_into().map_err(|_| fail("an address is 20 bytes"))?;
        let (data, exit) = self.0.abandonment(machine.into(), &configuration, index as u64, &payee).map_err(fail)?;
        Ok(self.sent(machine, &data, exit))
    }

    fn sent(&self, machine: u32, data: &[u8], exit: serde_json::Value) -> String {
        let vault = self.0.machines.get(machine as usize).map(|followed| replica::hex(&followed.creator));
        serde_json::json!({ "to": vault, "data": replica::hex(data), "exit": exit }).to_string()
    }

    /// Where the hub stated that program `program` made `fact` (hex), as JSON text, or null: `{ root, index, path }`,
    /// as `Hub.isFact` takes them.
    #[wasm_bindgen(js_name = factPlace)]
    pub fn fact_place(&self, program: &str, fact: &str) -> Result<String, JsError> {
        let word = |text: &str| replica::unhex_word(text).map_err(fail);
        let place = self.0.fact_place(&word(program)?, &word(fact)?).map(|(root, index, path)| {
            serde_json::json!({ "root": replica::hex(&root), "index": index, "path": path.iter().map(|w| replica::hex(w)).collect::<Vec<_>>() })
        });
        Ok(place.unwrap_or(serde_json::Value::Null).to_string())
    }

    /// A fact about a machine read back, as JSON text, or null: that program `program` stated `statement` of
    /// `configuration` (all hex). Which machines stand or stood there, pinned or now, and the set's root, the fact's
    /// place and its path, as `MachineFact.heldAt` and `holdsNow` take them.
    #[wasm_bindgen(js_name = machineFact)]
    pub fn machine_fact(&self, program: &str, configuration: &str, statement: &str) -> Result<String, JsError> {
        let word = |text: &str| replica::unhex_word(text).map_err(fail);
        Ok(self.0.machine_fact(&word(program)?, &word(configuration)?, &word(statement)?).unwrap_or(serde_json::Value::Null).to_string())
    }

    /// The coins a key holds on a machine, as JSON text: an array of `[id, value]`, the id hex.
    pub fn owned(&self, machine: u32, owner: &[u8]) -> Result<String, JsError> {
        Ok(serde_json::to_string(&self.0.owned(machine.into(), &key(owner, "a key")?)).unwrap())
    }

    /// The same with the machine's pending batch posted, if it has one: what a page spends from before a batch
    /// carries what it handed over.
    #[wasm_bindgen(js_name = ownedPending)]
    pub fn owned_pending(&self, machine: u32, owner: &[u8]) -> Result<String, JsError> {
        Ok(serde_json::to_string(&self.0.owned_pending(machine.into(), &key(owner, "a key")?)).unwrap())
    }

    /// Take the entries an operator holds and has not posted, as JSON text (an array of `{machine, kind, pid,
    /// outputs, payload}`, the bytes hex), as a machine's pending batch: `state` then shows the machine's `pending`,
    /// its tip and each entry's view as if they were posted after its run. An empty array clears it.
    #[wasm_bindgen(js_name = setPending)]
    pub fn set_pending(&mut self, machine: u32, entries: &str) -> Result<(), JsError> {
        let list: Vec<serde_json::Value> = serde_json::from_str(entries).map_err(fail)?;
        let bytes = |value: &serde_json::Value| replica::unhex(value.as_str().unwrap_or("")).map_err(fail);
        let mut read = Vec::new();
        for item in &list {
            read.push(aseity::posted::Entry {
                machine: item["machine"].as_u64().ok_or_else(|| fail("an entry names its machine"))?,
                kind: item["kind"].as_u64().ok_or_else(|| fail("an entry names its kind"))?,
                pid: replica::unhex_word(item["pid"].as_str().unwrap_or("")).map_err(fail)?,
                outputs: bytes(&item["outputs"])?,
                payload: bytes(&item["payload"])?,
            });
        }
        self.0.set_pending(machine.into(), read);
        Ok(())
    }
}

/// A machine's place: its chain, its hub (20 bytes) and its index.
fn place(chain: u32, hub: &[u8], machine: u32) -> Result<coins::Place, JsError> {
    let hub: [u8; 20] = hub.try_into().map_err(|_| JsError::new("a hub is 20 bytes"))?;
    Ok(coins::Place { chain: chain.into(), hub, machine: machine.into() })
}

/// The key a secret discloses on the machine at its place (`chain`, `hub`, `machine`): 32 bytes each.
#[wasm_bindgen(js_name = publicKey)]
pub fn public_key(chain: u32, hub: &[u8], machine: u32, secret: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(coins::public_key(&place(chain, hub, machine)?, &key(secret, "a secret")?).to_vec())
}

/// A deposit's first stream: posted through the vault with wei, it makes a coin of that many wei to `owner`, under
/// the id `salt` (16 bytes the page picks, fresh each time: a deposit whose id has been used is paid back). Its
/// second stream is empty.
#[wasm_bindgen(js_name = mintMessage)]
pub fn mint_message(owner: &[u8], salt: &[u8]) -> Result<Vec<u8>, JsError> {
    let salt: [u8; 16] = salt.try_into().map_err(|_| JsError::new("a salt is 16 bytes"))?;
    Ok(coins::mint(&key(owner, "a key")?, &salt))
}

/// The id (hex) of the coin a mint of `owner` with `salt` makes.
#[wasm_bindgen(js_name = mintId)]
pub fn mint_id(owner: &[u8], salt: &[u8]) -> Result<String, JsError> {
    let salt: [u8; 16] = salt.try_into().map_err(|_| JsError::new("a salt is 16 bytes"))?;
    Ok(replica::hex(&coins::mint_id(&key(owner, "a key")?, &salt)))
}

/// A transfer's payload: `amount` wei (a decimal number) from the coins with ids `coin_a` and `coin_b` (hex; the same id
/// twice for one coin) to the key `to`. It travels as an entry of a posted batch beside its credential's proof, which
/// the coins wallet makes from the owner's secret (step 8). The ids of the coins it makes follow from it and the
/// owner's key alone (`transferOutputs`), so a page can spend change that is not yet settled.
#[wasm_bindgen(js_name = transferPayload)]
pub fn transfer_payload(coin_a: &str, coin_b: &str, to: &[u8], amount: &str) -> Result<Vec<u8>, JsError> {
    let coins = [replica::unhex_word(coin_a).map_err(fail)?, replica::unhex_word(coin_b).map_err(fail)?];
    let amount = replica::unwei(amount).map_err(fail)?;
    Ok(coins::Transfer::send(coins, key(to, "a key")?, amount).payload().to_vec())
}

/// The entry with the message word `word` (hex, an `Entry` log's) that a transaction's input (hex) appends, in an
/// `appendEntry` or `appendEntries` call, its own or one a smart account made: as the `appendEntry` calldata that
/// appends it alone (hex), which a `Marker` log's `batchEntries` carries; or nothing.
#[wasm_bindgen(js_name = appendedCall)]
pub fn appended_call(input: &str, word: &str) -> Result<Option<String>, JsError> {
    let input = replica::unhex(input).map_err(fail)?;
    let word = replica::unhex_word(word).map_err(fail)?;
    Ok(replica::appended_entry(&input, &word).map(|entry| replica::hex(&replica::logs::append_entry_calldata(0, &entry))))
}

/// A withdrawal's payload: `amount` wei (a decimal number) from the coins with ids `coin_a` and `coin_b` to the L1
/// account `to` (20 bytes), as [`transfer_payload`]: the machine pays it out of its vault, and keeps the change.
#[wasm_bindgen(js_name = withdrawPayload)]
pub fn withdraw_payload(coin_a: &str, coin_b: &str, to: &[u8], amount: &str) -> Result<Vec<u8>, JsError> {
    let coins = [replica::unhex_word(coin_a).map_err(fail)?, replica::unhex_word(coin_b).map_err(fail)?];
    let amount = replica::unwei(amount).map_err(fail)?;
    let to: [u8; 20] = to.try_into().map_err(|_| JsError::new("an account is 20 bytes"))?;
    Ok(coins::Transfer::withdraw(coins, &to, amount).payload().to_vec())
}

/// The ids (hex) of the coins a transfer's payload makes on the machine whose domain is `domain`, spending the coins
/// of the key `owner`, if it does: the recipient's, then the change, as a JSON array.
#[wasm_bindgen(js_name = transferOutputs)]
pub fn transfer_outputs(domain: &str, owner: &[u8], payload: &[u8]) -> Result<String, JsError> {
    let domain = replica::unhex_word(domain).map_err(fail)?;
    if payload.len() != coins::PAYLOAD_BYTES {
        return Err(JsError::new("a transfer's payload is 144 bytes"));
    }
    let digest = coins::digest(&domain, payload, &key(owner, "a key")?);
    let ids = [replica::hex(&coins::out_id(&digest, 0)), replica::hex(&coins::out_id(&digest, 1))];
    Ok(serde_json::to_string(&ids).unwrap())
}

/// The standard's private commitment (hex) of a payload under a blind, each 32 bytes of hex: `H(payload | blind |
/// "pcs/priv")`. A shielded transaction's payload is `flat` of its message.
#[wasm_bindgen(js_name = privateCommitment)]
pub fn private_commitment(payload: &str, blind: &str) -> Result<String, JsError> {
    let payload = replica::unhex_word(payload).map_err(fail)?;
    let blind = replica::unhex_word(blind).map_err(fail)?;
    Ok(replica::hex(&aseity::private_commitment(&payload, &blind)))
}

/// The calldata of `MachineVault.post(message)`, as hex: sent to the machine's vault.
#[wasm_bindgen(js_name = postCalldata)]
pub fn post_calldata(message: &[u8]) -> String {
    replica::hex(&replica::post_calldata(message))
}

/// The message that puts its wei in the escrow under the private commitment `c` (`aseity::commit_message`), as hex.
#[wasm_bindgen(js_name = commitMessage)]
pub fn commit_message(c: &str) -> Result<String, JsError> {
    Ok(replica::hex(&aseity::commit_message(&replica::unhex_word(c).map_err(fail)?)))
}

/// A Brainfuck message: a program and its input in the one string of bytes the machine reads (`machine::payload`).
#[wasm_bindgen(js_name = brainfuckMessage)]
pub fn brainfuck_message(program: &[u8], input: &[u8]) -> Vec<u8> {
    machine::payload(program, input)
}

/// The calldata of `Hub.pin(machine)`, as hex: sent to the hub, by anyone.
#[wasm_bindgen(js_name = pinCalldata)]
pub fn pin_calldata(machine: u32) -> String {
    replica::hex(&replica::Replica::pin_calldata(machine.into()))
}

#[wasm_bindgen(js_name = toHex)]
pub fn to_hex(bytes: &[u8]) -> String {
    replica::hex(bytes)
}

#[wasm_bindgen(js_name = fromHex)]
pub fn from_hex(text: &str) -> Result<Vec<u8>, JsError> {
    replica::unhex(text).map_err(fail)
}

/// Checks of the build itself (numbers at 2^32, a signature, a Brainfuck run), which say the same thing wherever
/// this is compiled: the text returned is compared with the native build's.
#[wasm_bindgen]
pub fn selftest() -> Result<String, JsError> {
    replica::selftest().map_err(fail)
}
