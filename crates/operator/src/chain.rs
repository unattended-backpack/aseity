//! The chain, as the operator reads it: JSON-RPC over HTTP, and the two events of the machine's contract.

use serde_json::{Value, json};
use std::fmt::Write as _;

pub type Word = [u8; 32];

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if !digits.is_ascii() || digits.len() % 2 != 0 {
        return Err("not a whole number of hex bytes".to_string());
    }
    (0..digits.len() / 2)
        .map(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).map_err(|_| "not hex".to_string()))
        .collect()
}

pub fn unhex_word(text: &str) -> Result<Word, String> {
    unhex(text)?.try_into().map_err(|_| "not thirty-two bytes".to_string())
}

/// The four bytes a call to `signature` starts with.
pub fn selector(signature: &str) -> String {
    hex(&keccak256::hash(signature.as_bytes())[..4])
}

/// The first topic of an event.
pub fn topic(signature: &str) -> Word {
    keccak256::hash(signature.as_bytes())
}

pub struct Log {
    pub topics: Vec<Word>,
    pub data: Vec<u8>,
    pub block: u64,
    pub tx: String,
}

#[derive(Clone)]
pub struct Rpc {
    pub url: String,
    agent: ureq::Agent,
}

fn quantity(value: &Value) -> Result<u64, String> {
    let text = value.as_str().ok_or("a quantity is missing")?;
    u64::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|_| format!("{text} is no quantity"))
}

impl Rpc {
    pub fn new(url: &str) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(20)).build();
        Self { url: url.to_string(), agent }
    }

    pub fn request(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let response = self.agent.post(&self.url).send_json(body).map_err(|error| format!("{method}: {error}"))?;
        let mut value: Value = response.into_json().map_err(|error| format!("{method}: {error}"))?;
        if let Some(error) = value.get("error") {
            return Err(format!("{method}: {error}"));
        }
        Ok(value["result"].take())
    }

    pub fn block_number(&self) -> Result<u64, String> {
        quantity(&self.request("eth_blockNumber", json!([]))?)
    }

    pub fn chain_id(&self) -> Result<u64, String> {
        quantity(&self.request("eth_chainId", json!([]))?)
    }

    pub fn nonce(&self, address: &str) -> Result<u64, String> {
        quantity(&self.request("eth_getTransactionCount", json!([address, "latest"]))?)
    }

    /// A call of a function that takes nothing, at the latest block or at the one named.
    pub fn call(&self, to: &str, signature: &str, block: Option<u64>) -> Result<Vec<u8>, String> {
        let at = block.map_or("latest".to_string(), |number| format!("0x{number:x}"));
        let result = self.request("eth_call", json!([{"to": to, "data": selector(signature)}, at]))?;
        unhex(result.as_str().ok_or("a call returned nothing")?)
    }

    pub fn call_word(&self, to: &str, signature: &str) -> Result<Word, String> {
        self.call(to, signature, None)?.try_into().map_err(|_| format!("{signature} returned no word"))
    }

    /// The same at a block: what the contract held where the logs read so far end.
    pub fn call_word_at(&self, to: &str, signature: &str, block: u64) -> Result<Word, String> {
        self.call(to, signature, Some(block))?.try_into().map_err(|_| format!("{signature} returned no word"))
    }

    pub fn logs(&self, address: &str, from: u64, to: u64) -> Result<Vec<Log>, String> {
        let filter = json!([{"address": address, "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{to:x}")}]);
        let result = self.request("eth_getLogs", filter)?;
        let mut logs = Vec::new();
        for entry in result.as_array().ok_or("eth_getLogs returned no list")? {
            let topics = entry["topics"].as_array().ok_or("a log has no topics")?;
            logs.push(Log {
                topics: topics.iter().map(|t| unhex_word(t.as_str().unwrap_or(""))).collect::<Result<_, _>>()?,
                data: unhex(entry["data"].as_str().unwrap_or(""))?,
                block: quantity(&entry["blockNumber"])?,
                tx: entry["transactionHash"].as_str().unwrap_or("").to_string(),
            });
        }
        Ok(logs)
    }

    /// The transactions `sender` had mined in the blocks `from..=to`, and the gas they used.
    pub fn spent(&self, sender: &str, from: u64, to: u64) -> Result<(u64, u64), String> {
        let (mut count, mut gas) = (0, 0);
        for number in from..=to {
            let block = self.request("eth_getBlockByNumber", json!([format!("0x{number:x}"), true]))?;
            for tx in block["transactions"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
                if tx["from"].as_str().is_some_and(|from| from.eq_ignore_ascii_case(sender)) {
                    let receipt = self.request("eth_getTransactionReceipt", json!([tx["hash"]]))?;
                    gas += quantity(&receipt["gasUsed"])?;
                    count += 1;
                }
            }
        }
        Ok((count, gas))
    }
}

fn length_at(data: &[u8], at: usize) -> Option<usize> {
    let word = data.get(at..at.checked_add(32)?)?;
    if word[..24].iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(u64::from_be_bytes(word[24..].try_into().unwrap()) as usize)
}

/// A `bytes` of an ABI encoding whose head word is at `head`.
fn bytes_at(data: &[u8], head: usize) -> Option<Vec<u8>> {
    let offset = length_at(data, head)?;
    let length = length_at(data, offset)?;
    let start = offset.checked_add(32)?;
    data.get(start..start.checked_add(length)?).map(<[u8]>::to_vec)
}

/// `Posted(uint256 indexed index, bytes32 accumulator, bytes program, bytes input)`.
pub struct Posted {
    pub index: u64,
    pub accumulator: Word,
    pub program: Vec<u8>,
    pub input: Vec<u8>,
}

pub fn posted(log: &Log) -> Option<Posted> {
    let index = u64::from_be_bytes(log.topics.get(1)?[24..].try_into().unwrap());
    Some(Posted {
        index,
        accumulator: log.data.get(..32)?.try_into().ok()?,
        program: bytes_at(&log.data, 32)?,
        input: bytes_at(&log.data, 64)?,
    })
}

/// `Settled(bytes32 indexed before, bytes32 indexed afterwards, bytes32 inbox)`.
pub struct Settled {
    pub before: Word,
    pub after: Word,
    pub inbox: Word,
}

pub fn settled(log: &Log) -> Option<Settled> {
    Some(Settled { before: *log.topics.get(1)?, after: *log.topics.get(2)?, inbox: log.data.get(..32)?.try_into().ok()? })
}
