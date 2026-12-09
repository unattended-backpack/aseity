//! The chain, as far as the operator needs it: JSON-RPC over HTTP.

use replica::{hex, unhex};
use serde_json::{Value, json};

#[derive(Clone)]
pub struct Rpc {
    pub url: String,
    agent: ureq::Agent,
}

pub fn quantity(value: &Value) -> Result<u64, String> {
    let text = value.as_str().ok_or("a quantity is missing")?;
    u64::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|_| format!("{text} is no quantity"))
}

pub fn selector(signature: &str) -> Vec<u8> {
    keccak256::hash(signature.as_bytes())[..4].to_vec()
}

fn number(n: u64) -> [u8; 32] {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    word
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

    /// A call of `signature` with numbers for arguments: what it returned.
    pub fn call(&self, to: &str, signature: &str, arguments: &[u64]) -> Result<Vec<u8>, String> {
        let mut data = selector(signature);
        for argument in arguments {
            data.extend(number(*argument));
        }
        let result = self.request("eth_call", json!([{"to": to, "data": hex(&data)}, "latest"]))?;
        unhex(result.as_str().ok_or("a call returned nothing")?)
    }

    pub fn call_word(&self, to: &str, signature: &str) -> Result<[u8; 32], String> {
        self.call(to, signature, &[])?.try_into().map_err(|_| format!("{signature} returned no word"))
    }

    /// The logs of `address` in the blocks `from..=to`, as the node gives them.
    pub fn logs(&self, address: &str, from: u64, to: u64) -> Result<Vec<Value>, String> {
        let filter = json!([{"address": address, "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{to:x}")}]);
        match self.request("eth_getLogs", filter)? {
            Value::Array(logs) => Ok(logs),
            _ => Err("eth_getLogs returned no list".to_string()),
        }
    }
}
