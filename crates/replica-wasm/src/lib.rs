//! What a page needs to be its own node of the hub: the replica, and a wallet for the coins app.
//!
//! The page reads the hub's logs from any Ethereum node, feeds them to a [`Replica`], and shows what it holds.
//! Keys never leave the page: a secret is 32 random bytes the page makes (`crypto.getRandomValues`), and
//! [`transfer_message`] signs with it here. A message is two byte strings; [`post_calldata`] wraps them for
//! `Hub.post`, to be sent by a wallet or handed to a relay.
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
    /// `hub` is the contract's address, `brainfuck` and `coins` the ids of the two apps, each 0x-prefixed hex.
    #[wasm_bindgen(constructor)]
    pub fn new(chain_id: f64, hub: &str, brainfuck: &str, coins: &str) -> Result<Replica, JsError> {
        let hub = replica::unhex(hub).map_err(fail)?.try_into().map_err(|_| fail("an address is 20 bytes"))?;
        Ok(Replica(replica::Replica::new(replica::Settings {
            chain_id: chain_id as u64,
            hub,
            brainfuck: replica::unhex_word(brainfuck).map_err(fail)?,
            coins: replica::unhex_word(coins).map_err(fail)?,
        })))
    }

    /// The topics to filter the hub's logs by, as a JSON array of three: `Created`, `Posted`, `Settled`.
    pub fn topics(&self) -> String {
        serde_json::to_string(&self.0.topics().map(|topic| replica::hex(&topic))).unwrap()
    }

    /// Take logs: the JSON text of the array `eth_getLogs` returns. They must come in the chain's order, each
    /// once. Returns how many were taken.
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

    /// One message whole, as JSON text (`first`, `second`, and a program's `output`), or nothing.
    pub fn message(&self, machine: u32, index: u32) -> Option<String> {
        self.0.message(machine.into(), index.into()).map(|value| value.to_string())
    }

    /// Where a machine settles, as hex: what a transfer on it is signed for.
    pub fn domain(&self, machine: u32) -> Option<String> {
        self.0.machines.get(machine as usize).map(|followed| replica::hex(&followed.domain))
    }

    /// The coins a key holds on a machine, as JSON text: an array of `[slot, value]`.
    pub fn owned(&self, machine: u32, owner: &[u8]) -> Result<String, JsError> {
        Ok(serde_json::to_string(&self.0.owned(machine.into(), &key(owner, "a key")?)).unwrap())
    }
}

/// The public key of a secret: 32 bytes each.
#[wasm_bindgen(js_name = publicKey)]
pub fn public_key(secret: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(coins::public_key(&key(secret, "a secret")?).to_vec())
}

/// A message's first stream that mints a coin to `owner`. Its second stream is empty.
#[wasm_bindgen(js_name = mintMessage)]
pub fn mint_message(owner: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(coins::mint(&key(owner, "a key")?))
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

/// A transfer of `amount` from the coins in `slot_a` and `slot_b` (the same slot twice for one coin) to the key
/// `to`, signed by `secret` for the machine whose domain is `domain` (hex, from `Replica.domain`).
#[wasm_bindgen(js_name = transferMessage)]
pub fn transfer_message(domain: &str, secret: &[u8], slot_a: u32, slot_b: u32, to: &[u8], amount: u32) -> Result<Signed, JsError> {
    let secret = key(secret, "a secret")?;
    let transfer =
        coins::Transfer { slots: [slot_a, slot_b], owner: coins::public_key(&secret), to: key(to, "a key")?, amount };
    let domain = replica::unhex_word(domain).map_err(fail)?;
    Ok(Signed { first: transfer.body().to_vec(), second: transfer.sign(&domain, &secret) })
}

/// The calldata of `Hub.post(machine, first, second)`, as hex.
#[wasm_bindgen(js_name = postCalldata)]
pub fn post_calldata(machine: u32, first: &[u8], second: &[u8]) -> String {
    replica::hex(&replica::post_calldata(machine.into(), first, second))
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
