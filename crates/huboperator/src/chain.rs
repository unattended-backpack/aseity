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

    /// A call of `signature` with 32-byte words for arguments: what it returned.
    pub fn call_words(&self, to: &str, signature: &str, arguments: &[[u8; 32]]) -> Result<Vec<u8>, String> {
        let mut data = selector(signature);
        for argument in arguments {
            data.extend(argument);
        }
        let result = self.request("eth_call", json!([{"to": to, "data": hex(&data)}, "latest"]))?;
        unhex(result.as_str().ok_or("a call returned nothing")?)
    }

    pub fn call_word(&self, to: &str, signature: &str) -> Result<[u8; 32], String> {
        self.call(to, signature, &[])?.try_into().map_err(|_| format!("{signature} returned no word"))
    }

    /// Each `Staged` log among `logs` with the `Hub.stage` calls of its transaction beside it (`stageCalls`): the
    /// transaction's input when it calls the hub itself, else what a trace of it shows. A node that cannot trace
    /// leaves a call made from inside another contract unread, and says so once.
    pub fn with_stage_calls(&self, hub: &str, mut logs: Vec<Value>) -> Result<Vec<Value>, String> {
        let address: [u8; 20] = replica::unhex(hub)?.try_into().map_err(|_| "the hub is no address")?;
        let staged = replica::hex(&replica::topic(replica::run::STAGED));
        let mut seen: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for log in logs.iter_mut().filter(|log| log["topics"][0].as_str().is_some_and(|t| t.eq_ignore_ascii_case(&staged))) {
            let Some(hash) = log["transactionHash"].as_str().map(str::to_string) else { continue };
            if !seen.contains_key(&hash) {
                let transaction = self.request("eth_getTransactionByHash", json!([hash]))?;
                let trace = if replica::run::stages_directly(&address, &transaction) {
                    None
                } else {
                    match self.request("debug_traceTransaction", json!([hash, { "tracer": "callTracer" }])) {
                        Ok(trace) => Some(trace),
                        Err(error) => {
                            eprintln!("transaction {hash} staged from inside a contract, and the node cannot trace it: {error}");
                            None
                        }
                    }
                };
                let calls = replica::run::stage_calls(&address, &transaction, trace.as_ref());
                seen.insert(hash.clone(), calls.iter().map(|c| replica::hex(c)).collect());
            }
            log["stageCalls"] = json!(seen[&hash]);
        }
        Ok(logs)
    }

    /// Each `Marker` log among `logs` with its batch's entries for the machine beside it (`batchEntries`): the
    /// `appendEntry` calls of the upload the batch was posted over (named by the `Messages` log of the same
    /// transaction), read from the `Entry` logs of `uploads` from block `from` on, in `log_range` blocks at a time.
    /// An entry appended from inside another contract is not read here, and the replica then raises the alarm.
    pub fn with_batch_entries(&self, uploads: &str, mut logs: Vec<Value>, from: u64, log_range: u64) -> Result<Vec<Value>, String> {
        let marker = replica::hex(&replica::topic(replica::MARKER));
        let messages = replica::hex(&replica::topic(replica::MESSAGES));
        let entry = replica::hex(&replica::topic("Entry(bytes32,uint256,uint256,uint256,bytes32)"));
        let is = |log: &Value, topic: &str| log["topics"][0].as_str().is_some_and(|t| t.eq_ignore_ascii_case(topic));
        // The upload of each transaction that posted messages.
        let uploads_of: std::collections::HashMap<String, String> = logs
            .iter()
            .filter(|log| is(log, &messages))
            .filter_map(|log| {
                let data = log["data"].as_str()?.trim_start_matches("0x");
                Some((log["transactionHash"].as_str()?.to_string(), format!("0x{}", data.get(..64)?)))
            })
            .collect();
        let mut head = None;
        for log in logs.iter_mut().filter(|log| is(log, &marker)) {
            let (Some(hash), Some(machine)) = (log["transactionHash"].as_str(), log["topics"][1].as_str()) else { continue };
            let Some(upload) = uploads_of.get(hash).cloned() else { continue };
            let machine = machine.to_string();
            let to = match head {
                Some(head) => head,
                None => *head.insert(self.block_number()?),
            };
            let mut found = Vec::new();
            let mut at = from;
            while at <= to {
                let end = (at + log_range - 1).min(to);
                found.extend(self.logs_topics(uploads, at, end, json!([entry, upload, machine]))?);
                at = end + 1;
            }
            let mut calls = Vec::new();
            for entry in &found {
                let hash = entry["transactionHash"].as_str().ok_or("an Entry log has no transaction")?;
                let tx = self.request("eth_getTransactionByHash", json!([hash]))?;
                if !tx["to"].as_str().is_some_and(|to| to.eq_ignore_ascii_case(uploads)) {
                    continue;
                }
                calls.push(tx["input"].as_str().unwrap_or("").to_string());
            }
            log["batchEntries"] = json!(calls);
        }
        Ok(logs)
    }

    /// The logs of `address` in the blocks `from..=to` whose topics match `topics` (`eth_getLogs`' filter: a list, a
    /// null standing for any).
    pub fn logs_topics(&self, address: &str, from: u64, to: u64, topics: Value) -> Result<Vec<Value>, String> {
        let filter = json!([{"address": address, "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{to:x}"), "topics": topics}]);
        match self.request("eth_getLogs", filter)? {
            Value::Array(logs) => Ok(logs),
            _ => Err("eth_getLogs returned no list".to_string()),
        }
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
