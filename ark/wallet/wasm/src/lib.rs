//! Ark's core in WebAssembly: leanSPHINCS keys and signatures; the keystore (`keystore`); and the wallet of `ark-core`
//! over the background's `fetch` and storage (`bridge`), with every value crossing as JSON (`json`). Bytes cross as
//! `Uint8Array`; a length that is wrong is an error, never a truncation.
//!
//! Only the background calls the wallet, one call at a time under its lock: the core's store is not made for two
//! callers at once.

mod bridge;
mod json;
pub mod keystore;

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE, SECRET_KEY_LEN, SIG_SIZE};
use serde_json::{Value as Json, json};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use ark_core::account::{self, PublicKey, VERIFIER};
use ark_core::chain::Chain;
use ark_core::clear;
use ark_core::eth::{Address, checksum, hex, unhex_fixed};
use ark_core::relay::{Echo, Relay, Replace};
use ark_core::wallet::{Outcome, RELAY_FUND, Wallet, rotation_call};

use bridge::{JsHost, JsStore};
use json::{
    address, call_json, calls_of, integer, lines_json, parse, plan_json, plan_of, receipt_json, record_json,
    status_json, submitted_json, wei,
};

fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], JsError> {
    bytes.try_into().map_err(|_| JsError::new(&format!("{what} must be {N} bytes, not {}", bytes.len())))
}

fn fail(error: String) -> JsError {
    JsError::new(&error)
}

/// The public key of a 32-byte secret: 40 bytes.
#[wasm_bindgen(js_name = publicKey)]
pub fn public_key(secret: &[u8]) -> Result<Vec<u8>, JsError> {
    let secret = Zeroizing::new(fixed::<SECRET_KEY_LEN>(secret, "a secret")?);
    Ok(lean_sphincs::key_gen(&secret).to_bytes().to_vec())
}

/// The signature of a 40-byte message under a 32-byte secret: 6,772 bytes.
#[wasm_bindgen]
pub fn sign(secret: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    let secret = Zeroizing::new(fixed::<SECRET_KEY_LEN>(secret, "a secret")?);
    let message = fixed::<MESSAGE_LEN>(message, "a message")?;
    Ok(lean_sphincs::sign(&secret, &message).to_bytes().to_vec())
}

/// Whether a signature of a message verifies under a public key.
#[wasm_bindgen]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, JsError> {
    let public_key = fixed::<PUB_KEY_SIZE>(public_key, "a public key")?;
    let message = fixed::<MESSAGE_LEN>(message, "a message")?;
    let signature = fixed::<SIG_SIZE>(signature, "a signature")?;
    Ok(lean_sphincs::verify(
        &LeanSphincsPublicKey::from_bytes(&public_key),
        &message,
        &LeanSphincsSignature::from_bytes(&signature),
    ))
}

// ---------------------------------------------------------------------------------------------------------------------
// The account
// ---------------------------------------------------------------------------------------------------------------------

/// The vault a public key creates, on every chain: checksummed.
#[wasm_bindgen(js_name = accountAddress)]
pub fn account_address(public_key: &[u8]) -> Result<String, JsError> {
    let public_key: PublicKey = fixed(public_key, "a public key")?;
    Ok(checksum(&account::account_address(&VERIFIER, &public_key)))
}

/// A public key's two words as the vault stores them, as hex: to find which key a vault answers to.
#[wasm_bindgen(js_name = keyWords)]
pub fn key_words(public_key: &[u8]) -> Result<Vec<String>, JsError> {
    let (seed, root) = account::key_words(&fixed(public_key, "a public key")?);
    Ok(vec![hex(&seed), hex(&root)])
}

/// The call that rotates a vault to a new key, which signs its own adoption here.
#[wasm_bindgen(js_name = rotationCall)]
pub fn rotation(chain_id: u64, vault: &str, new_secret: &[u8]) -> Result<String, JsError> {
    let vault: Address = unhex_fixed(vault).map_err(fail)?;
    let new_secret = Zeroizing::new(fixed::<SECRET_KEY_LEN>(new_secret, "a secret")?);
    let new_key = lean_sphincs::key_gen(&new_secret).to_bytes();
    let digest = account::rotation_digest(chain_id, &vault, &VERIFIER, &new_key);
    let adoption = lean_sphincs::sign(&new_secret, &account::message(&digest)).to_bytes();
    Ok(call_json(&rotation_call(&vault, &new_key, &adoption)).to_string())
}

/// What the vault's key signs for an application's hash (ERC-1271), and the 40-byte message of it.
#[wasm_bindgen(js_name = messageDigest)]
pub fn message_digest(chain_id: u64, vault: &str, hash: &str) -> Result<Vec<u8>, JsError> {
    let vault: Address = unhex_fixed(vault).map_err(fail)?;
    let hash = unhex_fixed(hash).map_err(fail)?;
    Ok(account::message(&account::message_digest(chain_id, &vault, &hash)).to_vec())
}

/// EIP-191's hash of a message, as `personal_sign` signs it.
#[wasm_bindgen(js_name = personalHash)]
pub fn personal_hash(message: &[u8]) -> String {
    hex(&ark_core::typed::personal_hash(message))
}

/// EIP-712's hash of a document, as `eth_signTypedData_v4` signs it. The document is a page's: it is checked whole.
#[wasm_bindgen(js_name = typedHash)]
pub fn typed_hash(document: &str) -> Result<String, JsError> {
    let document = parse(document, "the typed data").map_err(fail)?;
    Ok(hex(&ark_core::typed::typed_hash(&document).map_err(fail)?))
}

/// The clear-signing view of a send: each call in words, then the relay chain's fund, if `next` is given.
#[wasm_bindgen(js_name = describeSend)]
pub fn describe_send(vault: &str, calls: &str, next: Option<String>) -> Result<String, JsError> {
    let vault: Address = unhex_fixed(vault).map_err(fail)?;
    let calls = calls_of(calls).map_err(fail)?;
    let next: Option<Address> = next.map(|n| unhex_fixed(&n)).transpose().map_err(fail)?;
    Ok(lines_json(&clear::describe_send(&vault, &calls, next.as_ref().map(|n| (n, RELAY_FUND)))).to_string())
}

/// What each relay pays the next address of the chain, in wei.
#[wasm_bindgen(js_name = relayFund)]
pub fn relay_fund() -> String {
    RELAY_FUND.to_string()
}

// ---------------------------------------------------------------------------------------------------------------------
// The keystore
// ---------------------------------------------------------------------------------------------------------------------

fn header_json(header: &keystore::Header) -> String {
    json!({
        "memory": header.cost.memory,
        "passes": header.cost.passes,
        "lanes": header.cost.lanes,
        "salt": hex(&header.salt),
    })
    .to_string()
}

fn header_of(text: &str) -> Result<keystore::Header, String> {
    let value = parse(text, "the keystore header")?;
    let number = |name| integer(&value, name).and_then(|n| u32::try_from(n).map_err(|_| format!("{name} too large")));
    keystore::Header::new(
        keystore::Cost { memory: number("memory")?, passes: number("passes")?, lanes: number("lanes")? },
        &json::bytes(&value, "salt")?,
    )
}

/// A new keystore's header, at Ark's cost, with a 16-byte salt from the caller.
#[wasm_bindgen(js_name = keystoreNewHeader)]
pub fn keystore_new_header(salt: &[u8]) -> Result<String, JsError> {
    Ok(header_json(&keystore::Header::new(keystore::DEFAULT, salt).map_err(fail)?))
}

/// A sealed file's header, checked.
#[wasm_bindgen(js_name = keystoreHeader)]
pub fn keystore_header(sealed: &str) -> Result<String, JsError> {
    Ok(header_json(&keystore::header(sealed).map_err(fail)?))
}

/// The key a password and a header give. Argon2id's memory grows this module's memory, which is never returned to the
/// browser: call it from a page that closes, never from the background.
#[wasm_bindgen(js_name = keystoreDerive)]
pub fn keystore_derive(password: &[u8], header: &str) -> Result<Vec<u8>, JsError> {
    Ok(keystore::derive(password, &header_of(header).map_err(fail)?).map_err(fail)?.to_vec())
}

/// Seals a plaintext under a derived key, with a fresh 24-byte nonce from the caller.
#[wasm_bindgen(js_name = keystoreSeal)]
pub fn keystore_seal(key: &[u8], header: &str, nonce: &[u8], plaintext: &[u8]) -> Result<String, JsError> {
    let key = Zeroizing::new(fixed::<32>(key, "a key")?);
    keystore::seal(&key, &header_of(header).map_err(fail)?, nonce, plaintext).map_err(fail)
}

/// Opens a sealed file under a derived key.
#[wasm_bindgen(js_name = keystoreOpen)]
pub fn keystore_open(key: &[u8], sealed: &str) -> Result<Vec<u8>, JsError> {
    let key = Zeroizing::new(fixed::<32>(key, "a key")?);
    Ok(keystore::open(&key, sealed).map_err(fail)?.to_vec())
}

// ---------------------------------------------------------------------------------------------------------------------
// The wallet
// ---------------------------------------------------------------------------------------------------------------------

/// What every wallet call is told: `{ chainId, account, tip, base?, ownBase?, limit? }`, the chain pinned in the
/// settings, the vault, what the chain's transactions pay over the base fee, the most they pay toward it, if the holder
/// chose that; and for the holder's own transaction, as its Sign and Send view showed it, the most it pays toward the
/// base fee and the gas it may use.
struct Config {
    chain_id: u64,
    account: Address,
    tip: u128,
    base: Option<u128>,
    own_base: Option<u128>,
    limit: Option<u64>,
}

fn config_of(text: &str) -> Result<Config, JsError> {
    let value = parse(text, "the wallet's settings").map_err(fail)?;
    Ok(Config {
        chain_id: integer(&value, "chainId").map_err(fail)?,
        account: address(&value, "account").map_err(fail)?,
        tip: wei(&value, "tip").map_err(fail)?,
        base: if value.get("base").is_some_and(|b| !b.is_null()) { Some(wei(&value, "base").map_err(fail)?) } else { None },
        own_base: if value.get("ownBase").is_some_and(|b| !b.is_null()) { Some(wei(&value, "ownBase").map_err(fail)?) } else { None },
        limit: if value.get("limit").is_some_and(|b| !b.is_null()) {
            Some(u64::try_from(wei(&value, "limit").map_err(fail)?).map_err(|_| fail("a gas limit out of range".into()))?)
        } else {
            None
        },
    })
}

/// The relay's lines, after an error, so that the holder sees why (a call that would revert says so there).
fn explained(error: String, said: &[String]) -> JsError {
    let notes: Vec<&str> = said.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    if notes.is_empty() { JsError::new(&error) } else { JsError::new(&format!("{error}\n{}", notes.join("\n"))) }
}

/// Runs `$body` with `wallet` bound: a node over `host`, the pending record in `store`, and the relay chain of
/// `seed`, checked against the pinned chain.
macro_rules! with_wallet {
    ($config:expr, $host:expr, $store:expr, $seed:expr, |$wallet:ident| $body:expr) => {{
        let config = config_of(&$config)?;
        let node = ark_core::node::Rpc::new(JsHost::new($host).map_err(fail)?);
        let store = JsStore::new($store).map_err(fail)?;
        let chain = Chain::new(*Zeroizing::new(fixed::<32>(&$seed, "a relay seed")?));
        let mut relay = Relay::new(&node, &chain, &store, config.tip, 0, Echo::Capture, Replace::Never).await.map_err(fail)?;
        relay.base = config.base;
        relay.gas = config.limit;
        relay.own_base = config.own_base;
        let $wallet = Wallet::new(relay, config.chain_id, config.account).map_err(fail)?;
        let result: Result<Json, String> = $body;
        result.map(|v| v.to_string()).map_err(|e| explained(e, &$wallet.relay.said.borrow()))
    }};
}

/// The vault, its relay chain and what is pending.
#[wasm_bindgen(js_name = walletStatus)]
pub async fn wallet_status(config: String, host: JsValue, store: JsValue, seed: Vec<u8>) -> Result<String, JsError> {
    with_wallet!(config, host, store, seed, |wallet| wallet.status().await.map(|s| status_json(&s)))
}

/// What landed and what still waits; and, if nothing waits, what the address before the head holds sent on.
#[wasm_bindgen(js_name = walletRefresh)]
pub async fn wallet_refresh(config: String, host: JsValue, store: JsValue, seed: Vec<u8>) -> Result<String, JsError> {
    with_wallet!(config, host, store, seed, |wallet| {
        async {
            let refreshed = wallet.refresh().await?;
            Ok(json!({
                "landed": refreshed.landed.iter()
                    .map(|(r, receipt)| json!({ "record": record_json(r), "receipt": receipt_json(receipt) }))
                    .collect::<Vec<_>>(),
                "waiting": refreshed.waiting.iter().map(record_json).collect::<Vec<_>>(),
                "sweep": refreshed.sweep.as_ref().map(submitted_json),
            }))
        }
        .await
    })
}

/// While locked: what landed and what still waits, with no seed and so nothing signed or sent. Settling reads only
/// the pending record, never the chain's keys.
#[wasm_bindgen(js_name = walletSettle)]
pub async fn wallet_settle(config: String, host: JsValue, store: JsValue) -> Result<String, JsError> {
    let no_seed = vec![0u8; 32];
    with_wallet!(config, host, store, no_seed, |wallet| {
        async {
            let settlement = wallet.relay.settle().await?;
            Ok(json!({
                "landed": settlement.landed.iter()
                    .map(|(r, receipt)| json!({ "record": record_json(r), "receipt": receipt_json(receipt) }))
                    .collect::<Vec<_>>(),
                "waiting": settlement.waiting.iter().map(record_json).collect::<Vec<_>>(),
                "sweep": Json::Null,
            }))
        }
        .await
    })
}

/// A key made for no vault, from a seed anyone may know: it signs only what `walletEstimate` asks the node to
/// estimate, never anything sent. Made once, on first use.
static STAND_IN: std::sync::OnceLock<([u8; SECRET_KEY_LEN], ark_core::account::PublicKey)> = std::sync::OnceLock::new();

/// The gas the holder's transaction for these calls would take, as a decimal string, read before the vault's key
/// signs anything: the same transaction, signed by a stand-in key the node is told is the vault's for the estimate.
#[wasm_bindgen(js_name = walletEstimate)]
pub async fn wallet_estimate(config: String, host: JsValue, store: JsValue, seed: Vec<u8>, calls: String) -> Result<String, JsError> {
    let (secret, public_key) = STAND_IN.get_or_init(|| {
        let secret = [0x5au8; SECRET_KEY_LEN];
        (secret, lean_sphincs::key_gen(&secret).to_bytes())
    });
    let calls = calls_of(&calls).map_err(fail)?;
    let sign = |message: &[u8; 40]| Ok(lean_sphincs::sign(&secret, message).to_bytes().to_vec());
    with_wallet!(config, host, store, seed, |wallet| {
        wallet.estimate_send(calls, &public_key, &sign).await.map(|gas| json!(gas.to_string()))
    })
}

/// Signs the calls with the vault's key, and sends them through the relay chain.
#[wasm_bindgen(js_name = walletSend)]
pub async fn wallet_send(
    config: String,
    host: JsValue,
    store: JsValue,
    seed: Vec<u8>,
    secret: Vec<u8>,
    calls: String,
) -> Result<String, JsError> {
    let secret = Zeroizing::new(fixed::<SECRET_KEY_LEN>(&secret, "a secret")?);
    let public_key = lean_sphincs::key_gen(&secret).to_bytes();
    let calls = calls_of(&calls).map_err(fail)?;
    let sign = |message: &[u8; 40]| Ok(lean_sphincs::sign(&secret, message).to_bytes().to_vec());
    with_wallet!(config, host, store, seed, |wallet| {
        wallet.send(&public_key, calls, &sign).await.map(|outcome| match outcome {
            Outcome::Sent { call, sweep } => json!({
                "outcome": "sent",
                "call": submitted_json(&call),
                "sweep": sweep.as_ref().map(submitted_json),
            }),
            Outcome::Moving { sweep } => json!({ "outcome": "moving", "sweep": submitted_json(&sweep) }),
            Outcome::Funding { transfer } => json!({ "outcome": "funding", "sweep": submitted_json(&transfer) }),
        })
    })
}

/// The least fee per gas that replaces a pending plan's transaction, and what it paid; decimal strings.
#[wasm_bindgen(js_name = walletLeastFee)]
pub async fn wallet_least_fee(
    config: String,
    host: JsValue,
    store: JsValue,
    seed: Vec<u8>,
    plan: String,
) -> Result<String, JsError> {
    let plan = plan_of(&parse(&plan, "the plan").map_err(fail)?).map_err(fail)?;
    with_wallet!(config, host, store, seed, |wallet| {
        wallet
            .least_fee(&plan)
            .await
            .map(|(least, paid)| json!({ "least": least.to_string(), "paid": paid.to_string() }))
    })
}

/// Signs a pending plan's transaction again at the fee per gas the holder chose (a decimal string of wei).
#[wasm_bindgen(js_name = walletResign)]
pub async fn wallet_resign(
    config: String,
    host: JsValue,
    store: JsValue,
    seed: Vec<u8>,
    plan: String,
    ceiling: String,
) -> Result<String, JsError> {
    let plan = plan_of(&parse(&plan, "the plan").map_err(fail)?).map_err(fail)?;
    let ceiling = wei(&json!({ "fee": ceiling }), "fee").map_err(fail)?;
    with_wallet!(config, host, store, seed, |wallet| {
        wallet.resign(plan, ceiling).await.map(|s| submitted_json(&s))
    })
}

/// The plan's JSON, unchanged: for the background to check a plan it kept parses before it offers a re-sign.
#[wasm_bindgen(js_name = checkPlan)]
pub fn check_plan(plan: &str) -> Result<String, JsError> {
    Ok(plan_json(&plan_of(&parse(plan, "the plan").map_err(fail)?).map_err(fail)?).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let secret = [5u8; SECRET_KEY_LEN];
        let message = [7u8; MESSAGE_LEN];
        let public_key = public_key(&secret).unwrap();
        let signature = sign(&secret, &message).unwrap();
        assert_eq!(public_key.len(), PUB_KEY_SIZE);
        assert_eq!(signature.len(), SIG_SIZE);
        assert!(verify(&public_key, &message, &signature).unwrap());
        assert!(!verify(&public_key, &[8u8; MESSAGE_LEN], &signature).unwrap());
    }

    #[test]
    fn a_rotation_call_carries_the_new_keys_adoption() {
        let vault = "0x1111111111111111111111111111111111111111";
        let call = json::call_of(&parse(&rotation(1337, vault, &[9; 32]).unwrap(), "call").unwrap()).unwrap();
        let new_key: PublicKey = public_key(&[9; 32]).unwrap().try_into().unwrap();
        let line = clear::describe(&unhex_fixed(vault).unwrap(), &call);
        assert!(line.warning && line.text.contains(&hex(&new_key)));
    }
}
