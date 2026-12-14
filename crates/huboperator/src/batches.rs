//! Uploads (`Uploads.sol`): the bytes of a batch's aggregate, appended in whole blocks and read back from the
//! transactions that appended them, held to the fingerprint the hub logged. `entries` posts batches of messages over
//! them and reads them back.

use crate::chain::{Rpc, selector};
use crate::{hex, unhex};
use hubsettle::Word;
use serde_json::json;

/// The bytes the hub takes a block at a time (`Uploads.BLOCK`).
pub const BLOCK: usize = 4096;

/// The bytes one append carries: whole blocks, inside the 131,072 bytes a transaction the public pool takes.
pub const CHUNK: usize = 24 * BLOCK;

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

/// An upload's bytes, read back from the `append` calls its `Appended` logs point at, in order. Each must call the
/// uploads contract directly: an append made from inside another contract is not read here.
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
    for log in &logs {
        let hash = log["transactionHash"].as_str().ok_or("an Appended log has no transaction")?;
        let tx = rpc.request("eth_getTransactionByHash", json!([hash]))?;
        if !tx["to"].as_str().is_some_and(|to| to.eq_ignore_ascii_case(uploads)) {
            return Err(format!("upload {} was appended to from inside a contract ({hash})", hex(id)));
        }
        let input = unhex(tx["input"].as_str().ok_or("a transaction has no input")?)?;
        if input.get(..4) != Some(&append[..]) {
            return Err(format!("{hash} is no append"));
        }
        let length = input.get(4 + 64..4 + 96).map(|w| u64::from_be_bytes(w[24..].try_into().unwrap()) as usize);
        let chunk = length.and_then(|n| input.get(4 + 96..4 + 96 + n)).ok_or("an append's bytes do not read")?;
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
