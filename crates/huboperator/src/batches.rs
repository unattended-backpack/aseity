//! Uploads (`Uploads.sol`): the bytes of a batch's aggregate, appended in whole blocks and read back from the
//! transactions that appended them, held to the fingerprint the hub logged. `entries` posts batches of messages over
//! them and reads them back.

use crate::chain::{Rpc, selector};
use crate::{hex, unhex};
use hubsettle::Word;
use serde_json::json;

/// The bytes the hub takes a block at a time (`Uploads.BLOCK`).
#[cfg(test)]
pub const BLOCK: usize = 4096;

/// `Uploads.Appended`.
const APPENDED: &str = "Appended(bytes32,address,uint256)";

/// `Uploads.fingerprint` of `bytes`: the chain of their blocks' hashes, and their length.
#[cfg(test)]
pub fn fingerprint(bytes: &[u8]) -> Word {
    let mut chain = [0u8; 32];
    for block in bytes.chunks(BLOCK) {
        chain = keccak256::hash(&[&chain[..], &keccak256::hash(block)[..]].concat());
    }
    hub::posted::fingerprint_of(&chain, bytes.len() as u64)
}

/// The uploads contract the hub deployed (`Hub.uploads`).
pub fn uploads_of(rpc: &Rpc, hub: &str) -> Result<String, String> {
    let word = rpc.call_word(hub, "uploads()")?;
    Ok(hex(&word[12..]))
}

/// An upload's bytes, read back from the `append` calls its `Appended` logs point at, in order: each the
/// transaction's own call, or one a contract made for it (a smart account's, as Ark's vault sends a batch), which the
/// transaction holds verbatim. A call is this upload's if its nonce and the log's sender make its id; the lengths the
/// logs give hold the bytes to what the contract took.
pub fn fetch(rpc: &Rpc, uploads: &str, id: &Word, from: u64, log_range: u64) -> Result<Vec<u8>, String> {
    let topic = hex(&keccak256::hash(APPENDED.as_bytes()));
    let head = rpc.block_number()?;
    let mut logs = Vec::new();
    let mut at = from;
    while at <= head {
        let to = (at + log_range - 1).min(head);
        logs.extend(rpc.logs_topics(uploads, at, to, json!([topic, hex(id)]))?);
        at = to + 1;
    }
    let append = selector("append(uint256,bytes)");
    let mut bytes = Vec::new();
    // How many of this upload's appends each transaction has given so far: a transaction may hold several.
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for log in &logs {
        let hash = log["transactionHash"].as_str().ok_or("an Appended log has no transaction")?;
        let sender = log["topics"][2].as_str().map(unhex).transpose()?.filter(|w| w.len() == 32).ok_or("an Appended log names no sender")?;
        let tx = rpc.request("eth_getTransactionByHash", json!([hash]))?;
        let input = unhex(tx["input"].as_str().ok_or("a transaction has no input")?)?;
        let ours = |call: &&[u8]| {
            call.get(4..36).is_some_and(|nonce| keccak256::hash(&[&sender[..], nonce].concat()) == *id)
        };
        let nth = seen.entry(hash.to_string()).or_insert(0);
        let call = (0..input.len().saturating_sub(3))
            .filter(|&k| input[k..k + 4] == append[..])
            .map(|k| &input[k..])
            .filter(ours)
            .nth(*nth)
            .ok_or_else(|| format!("{hash} holds no append to upload {}", hex(id)))?;
        *nth += 1;
        let length = call.get(4 + 64..4 + 96).map(|w| u64::from_be_bytes(w[24..].try_into().unwrap()) as usize);
        let chunk = length.and_then(|n| call.get(4 + 96..4 + 96 + n)).ok_or("an append's bytes do not read")?;
        bytes.extend_from_slice(chunk);
        let logged = unhex(log["data"].as_str().unwrap_or("0x"))?;
        if logged.get(24..32).map(|w| u64::from_be_bytes(w.try_into().unwrap())) != Some(bytes.len() as u64) {
            return Err(format!("upload {}: the appends do not add up to the lengths logged", hex(id)));
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fingerprint is `Uploads.fingerprint`'s, whatever the length's last block.
    #[test]
    fn a_fingerprint_chains_whole_blocks_and_one_short_one() {
        let bytes: Vec<u8> = (0..3 * BLOCK + 100).map(|k| k as u8).collect();
        let mut chain = [0u8; 32];
        for block in [&bytes[..BLOCK], &bytes[BLOCK..2 * BLOCK], &bytes[2 * BLOCK..3 * BLOCK], &bytes[3 * BLOCK..]] {
            chain = keccak256::hash(&[&chain[..], &keccak256::hash(block)[..]].concat());
        }
        let mut tail = [0u8; 32];
        tail[..8].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        let tag = *b"pcs/upld\0\0\0\0\0\0\0\0";
        assert_eq!(fingerprint(&bytes), keccak256::hash(&[&tag[..], &chain[..], &tail[..]].concat()));
    }
}
