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

    /// The hub's event topics, as a JSON array of seven: `Created`, `Posted`, `Settled`, `Staged`, `Skipped`, `Pinned`, `Stated`.
    pub fn topics(&self) -> String {
        serde_json::to_string(&self.0.topics().map(|topic| replica::hex(&topic))).unwrap()
    }

    /// Whether a transaction (as `eth_getTransactionByHash` gives it, in JSON) is itself a call of `Hub.stage` to
    /// this hub: if not, the calls its `Staged` logs are of are inside it, and only a trace shows them.
    #[wasm_bindgen(js_name = stagesDirectly)]
    pub fn stages_directly(&self, transaction: &str) -> Result<bool, JsError> {
        let transaction: serde_json::Value = serde_json::from_str(transaction).map_err(fail)?;
        Ok(replica::run::stages_directly(&self.0.settings.hub, &transaction))
    }

    /// The `Hub.stage` calls to this hub in a transaction, as a JSON array of hex: its own input, or what a trace
    /// of it (`debug_traceTransaction` with the call tracer, in JSON) shows. A `Staged` log is taken with these
    /// beside it, as its `stageCalls`.
    #[wasm_bindgen(js_name = stageCalls)]
    pub fn stage_calls(&self, transaction: &str, trace: Option<String>) -> Result<String, JsError> {
        let transaction: serde_json::Value = serde_json::from_str(transaction).map_err(fail)?;
        let trace: Option<serde_json::Value> = trace.map(|t| serde_json::from_str(&t)).transpose().map_err(fail)?;
        let calls = replica::run::stage_calls(&self.0.settings.hub, &transaction, trace.as_ref());
        Ok(serde_json::to_string(&calls.iter().map(|c| replica::hex(c)).collect::<Vec<_>>()).unwrap())
    }

    /// Take logs: the JSON text of the array `eth_getLogs` returns, each `Staged` log with its `stageCalls`
    /// ([`Replica::stage_calls`]). They must come in the chain's order, each once. Returns how many were taken.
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

    /// What withdraws exit `index` of a machine under the configuration `configuration` (hex) pinned for it, as
    /// JSON text: `{ to, data, exit }`, `to` the machine's vault (its creator), `data` the calldata of
    /// `MachineVault.withdraw` paying `payee` (hex) if the exit's own account sends it, `exit` what it pays.
    pub fn withdrawal(&self, machine: u32, configuration: &str, index: f64, payee: &str) -> Result<String, JsError> {
        let configuration = replica::unhex_word(configuration).map_err(fail)?;
        let payee: [u8; 20] = replica::unhex(payee).map_err(fail)?.try_into().map_err(|_| fail("an address is 20 bytes"))?;
        let (data, exit) = self.0.withdrawal(machine.into(), &configuration, index as u64, &payee).map_err(fail)?;
        let vault = self.0.machines.get(machine as usize).map(|followed| replica::hex(&followed.creator));
        Ok(serde_json::json!({ "to": vault, "data": replica::hex(&data), "exit": exit }).to_string())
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
}

/// The public key of a secret: 32 bytes each.
#[wasm_bindgen(js_name = publicKey)]
pub fn public_key(secret: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(coins::public_key(&key(secret, "a secret")?).to_vec())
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

/// A transfer's two streams.
#[wasm_bindgen]
pub struct Signed {
    first: Vec<u8>,
    second: Vec<u8>,
}

#[wasm_bindgen]
impl Signed {
    #[wasm_bindgen(getter)]
    pub fn first(&self) -> Vec<u8> {
        self.first.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn second(&self) -> Vec<u8> {
        self.second.clone()
    }
}

/// A transfer of `amount` wei (a decimal number) from the coins with ids `coin_a` and `coin_b` (hex; the same id twice for one coin) to
/// the key `to`, signed by `secret` for the machine whose domain is `domain` (hex, from `Replica.domain`). The
/// ids of the coins it makes follow from it alone (`transferOutputs`), so a page can sign a transfer of change
/// that is not yet settled.
#[wasm_bindgen(js_name = transferMessage)]
pub fn transfer_message(domain: &str, secret: &[u8], coin_a: &str, coin_b: &str, to: &[u8], amount: &str) -> Result<Signed, JsError> {
    let secret = key(secret, "a secret")?;
    let coins = [replica::unhex_word(coin_a).map_err(fail)?, replica::unhex_word(coin_b).map_err(fail)?];
    let amount = replica::unwei(amount).map_err(fail)?;
    let transfer = coins::Transfer::send(coins, coins::public_key(&secret), key(to, "a key")?, amount);
    let domain = replica::unhex_word(domain).map_err(fail)?;
    Ok(Signed { first: transfer.body().to_vec(), second: transfer.sign(&domain, &secret) })
}

/// A withdrawal of `amount` wei (a decimal number) from the coins with ids `coin_a` and `coin_b` to the L1 account
/// `to` (20 bytes), signed as [`transfer_message`] signs: the machine pays it out of its vault, and keeps the change.
#[wasm_bindgen(js_name = withdrawMessage)]
pub fn withdraw_message(domain: &str, secret: &[u8], coin_a: &str, coin_b: &str, to: &[u8], amount: &str) -> Result<Signed, JsError> {
    let secret = key(secret, "a secret")?;
    let coins = [replica::unhex_word(coin_a).map_err(fail)?, replica::unhex_word(coin_b).map_err(fail)?];
    let amount = replica::unwei(amount).map_err(fail)?;
    let to: [u8; 20] = to.try_into().map_err(|_| JsError::new("an account is 20 bytes"))?;
    let withdrawal = coins::Transfer::withdraw(coins, coins::public_key(&secret), &to, amount);
    let domain = replica::unhex_word(domain).map_err(fail)?;
    Ok(Signed { first: withdrawal.body().to_vec(), second: withdrawal.sign(&domain, &secret) })
}

/// The ids (hex) of the coins a transfer's first stream makes on the machine whose domain is `domain`, if it does:
/// the recipient's, then the change, as a JSON array.
#[wasm_bindgen(js_name = transferOutputs)]
pub fn transfer_outputs(domain: &str, first: &[u8]) -> Result<String, JsError> {
    let domain = replica::unhex_word(domain).map_err(fail)?;
    let digest = coins::digest(&domain, first);
    let ids = [replica::hex(&coins::out_id(&digest, 0)), replica::hex(&coins::out_id(&digest, 1))];
    Ok(serde_json::to_string(&ids).unwrap())
}

/// The commitment (hex) a coins machine's private message is posted under, for the reveal `first` (a deposit's first
/// stream, [`mint_message`]): posted through the vault as a message's second stream, its first empty, with the wei
/// the deposit holds. Nothing is hidden by it: anyone holding the reveal computes the same.
#[wasm_bindgen(js_name = hollowCommitment)]
pub fn hollow_commitment(first: &[u8]) -> String {
    replica::hex(&coins::hollow_commitment(first))
}

/// The standard's private commitment (hex) of a payload under a blind, each 32 bytes of hex: `H(payload | blind |
/// "pcs/priv")`. A Brainfuck machine's payload is `h(program_root, input_root)`, which `hubsettle private-commit`
/// prints with the blind.
#[wasm_bindgen(js_name = privateCommitment)]
pub fn private_commitment(payload: &str, blind: &str) -> Result<String, JsError> {
    let payload = replica::unhex_word(payload).map_err(fail)?;
    let blind = replica::unhex_word(blind).map_err(fail)?;
    Ok(replica::hex(&aseity::private_commitment(&payload, &blind)))
}

/// The calldata of `MachineVault.post(first, second)`, as hex: sent to the machine's vault.
#[wasm_bindgen(js_name = postCalldata)]
pub fn post_calldata(first: &[u8], second: &[u8]) -> String {
    replica::hex(&replica::post_calldata(first, second))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hollow_commitment_is_the_private_commitment_of_its_reveal_under_the_zero_blind() {
        let first = mint_message(&[7; 32], &[9; 16]).unwrap();
        let payload = replica::hex(&coins::flat(&first));
        let zero = replica::hex(&[0; 32]);
        assert_eq!(hollow_commitment(&first), private_commitment(&payload, &zero).unwrap());
        assert_eq!(hollow_commitment(&first), replica::hex(&coins::hollow_commitment(&first)));
    }
}
