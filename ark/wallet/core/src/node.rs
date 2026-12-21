//! What the relay asks of a node, as a trait, so that every decision about a stalled transaction is tested against a
//! scripted node; and the JSON-RPC client that answers it on a real one, over whatever carries HTTP where the core
//! runs (`Host`): `ureq` in `pqsa-relay`, the browser's `fetch` in Ark.
//!
//! A node's URL may carry an API key, so no message here includes it: a host names a failed request by its kind,
//! never by its HTTP library's own text, which may quote the URL. Messages name the node by the host's `label`.

use serde_json::{Value, json};

use crate::Result;
use crate::eth::{Address, Hash, hex, parse_quantity, quantity, unhex, unhex_fixed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Latest,
    Pending,
}

/// Why a node did not take a transaction.
#[derive(Debug)]
pub enum SendError {
    /// The node answered and refused it: it holds nothing of it.
    Refused(String),
    /// The node did not answer: it may have taken it.
    Unknown(String),
}

#[derive(Clone, Debug)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<Hash>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Receipt {
    pub success: bool,
    /// The contract the transaction called; none for a creation.
    pub to: Option<Address>,
    pub gas_used: u64,
    pub logs: Vec<Log>,
}

pub trait Node {
    async fn chain_id(&self) -> Result<u64>;
    async fn nonce(&self, address: &Address, block: Block) -> Result<u64>;
    async fn balance(&self, address: &Address) -> Result<u128>;
    async fn code_size(&self, address: &Address) -> Result<usize>;
    async fn base_fee(&self) -> Result<u128>;
    /// The gas a call needs at the latest block: `Ok(Err(message))` when the node says it would fail.
    async fn estimate(&self, from: &Address, to: &Address, value: u128, data: &[u8]) -> Result<Result<u64>>;
    /// The same, with the state the node is told to suppose for this one estimate (`eth_estimateGas`'s state override):
    /// a key, a balance, that the chain does not hold.
    async fn estimate_over(&self, from: &Address, to: &Address, value: u128, data: &[u8], state: &Value) -> Result<Result<u64>>;
    async fn send(&self, raw: &[u8]) -> std::result::Result<(), SendError>;
    async fn receipt(&self, hash: &Hash) -> Result<Option<Receipt>>;
    /// The result of an `eth_call` at the latest block: `Ok(Err(message))` when it reverts.
    async fn call(&self, to: &Address, data: &[u8]) -> Result<Result<Vec<u8>>>;
    /// Waits between polls.
    async fn pause(&self, seconds: u64);
    /// The time, in Unix seconds.
    fn now(&self) -> u64;
}

/// What carries a JSON-RPC request to the node, and the clock.
pub trait Host {
    /// Posts a JSON-RPC request; answers the HTTP status and the body, or the kind of failure, never its text.
    async fn post(&self, body: String) -> std::result::Result<(u16, String), String>;
    async fn sleep(&self, seconds: u64);
    fn now(&self) -> u64;
    /// How messages name the node: "the node at ETH_RPC_URL".
    fn label(&self) -> &str;
}

/// A node over JSON-RPC.
pub struct Rpc<H: Host> {
    pub host: H,
}

/// What a JSON-RPC request came to.
enum Answer {
    Result(Value),
    Error(String),
}

impl<H: Host> Rpc<H> {
    pub fn new(host: H) -> Rpc<H> {
        Rpc { host }
    }

    async fn request(&self, method: &str, params: Value) -> std::result::Result<Answer, String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        let label = self.host.label();
        let (status, text) =
            self.host.post(body).await.map_err(|kind| format!("{label} did not answer {method}: {kind}"))?;
        let reply: Value = serde_json::from_str(&text)
            .map_err(|_| format!("{label} answered {method} with HTTP {status} and no JSON-RPC"))?;
        if let Some(error) = reply.get("error") {
            let message = error.get("message").and_then(Value::as_str).unwrap_or("an error with no message");
            return Ok(Answer::Error(message.to_string()));
        }
        Ok(Answer::Result(reply.get("result").cloned().unwrap_or(Value::Null)))
    }

    async fn value(&self, method: &str, params: Value) -> Result<Value> {
        match self.request(method, params).await? {
            Answer::Result(value) => Ok(value),
            Answer::Error(message) => Err(format!("the node refused {method}: {message}")),
        }
    }

    async fn quantity(&self, method: &str, params: Value) -> Result<u128> {
        let value = self.value(method, params).await?;
        parse_quantity(value.as_str().ok_or_else(|| format!("{method} answered no quantity"))?)
    }
}

fn tag(block: Block) -> &'static str {
    match block {
        Block::Latest => "latest",
        Block::Pending => "pending",
    }
}

fn narrow<T: TryFrom<u128>>(value: u128, what: &str) -> Result<T> {
    T::try_from(value).map_err(|_| format!("{what} out of range: {value}"))
}

/// A receipt, from its JSON-RPC form.
pub fn parse_receipt(receipt: &Value) -> Result<Receipt> {
    let field = |name: &str| receipt.get(name).and_then(Value::as_str).ok_or(format!("a receipt with no {name}"));
    let logs = receipt
        .get("logs")
        .and_then(Value::as_array)
        .ok_or("a receipt with no logs")?
        .iter()
        .map(|log| {
            let text = |name: &str| log.get(name).and_then(Value::as_str).ok_or(format!("a log with no {name}"));
            Ok(Log {
                address: unhex_fixed(text("address")?)?,
                topics: log
                    .get("topics")
                    .and_then(Value::as_array)
                    .ok_or("a log with no topics")?
                    .iter()
                    .map(|t| unhex_fixed(t.as_str().unwrap_or_default()))
                    .collect::<Result<_>>()?,
                data: unhex(text("data")?)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Receipt {
        success: parse_quantity(field("status")?)? == 1,
        gas_used: narrow(parse_quantity(field("gasUsed")?)?, "gas")?,
        to: match receipt.get("to").and_then(Value::as_str) {
            Some(to) => Some(unhex_fixed(to)?),
            None => None,
        },
        logs,
    })
}

impl<H: Host> Rpc<H> {
    /// `eth_estimateGas` with its parameters: `Ok(Err(message))` when the node says the call would fail.
    async fn gas_of(&self, params: Value) -> Result<Result<u64>> {
        match self.request("eth_estimateGas", params).await? {
            Answer::Result(gas) => {
                let gas = parse_quantity(gas.as_str().ok_or("eth_estimateGas answered no quantity")?)?;
                Ok(Ok(narrow(gas, "gas")?))
            }
            Answer::Error(message) => Ok(Err(message)),
        }
    }
}

impl<H: Host> Node for Rpc<H> {
    async fn chain_id(&self) -> Result<u64> {
        narrow(self.quantity("eth_chainId", json!([])).await?, "chain id")
    }

    async fn nonce(&self, address: &Address, block: Block) -> Result<u64> {
        narrow(self.quantity("eth_getTransactionCount", json!([hex(address), tag(block)])).await?, "nonce")
    }

    async fn balance(&self, address: &Address) -> Result<u128> {
        self.quantity("eth_getBalance", json!([hex(address), "latest"])).await
    }

    async fn code_size(&self, address: &Address) -> Result<usize> {
        let code = self.value("eth_getCode", json!([hex(address), "latest"])).await?;
        Ok(unhex(code.as_str().ok_or("eth_getCode answered no code")?)?.len())
    }

    async fn base_fee(&self) -> Result<u128> {
        let block = self.value("eth_getBlockByNumber", json!(["latest", false])).await?;
        parse_quantity(block.get("baseFeePerGas").and_then(Value::as_str).ok_or("the latest block has no base fee")?)
    }

    async fn estimate(&self, from: &Address, to: &Address, value: u128, data: &[u8]) -> Result<Result<u64>> {
        let call = json!({ "from": hex(from), "to": hex(to), "value": quantity(value), "data": hex(data) });
        self.gas_of(json!([call, "latest"])).await
    }

    async fn estimate_over(&self, from: &Address, to: &Address, value: u128, data: &[u8], state: &Value) -> Result<Result<u64>> {
        let call = json!({ "from": hex(from), "to": hex(to), "value": quantity(value), "data": hex(data) });
        self.gas_of(json!([call, "latest", state])).await
    }

    async fn send(&self, raw: &[u8]) -> std::result::Result<(), SendError> {
        match self.request("eth_sendRawTransaction", json!([hex(raw)])).await {
            Ok(Answer::Result(_)) => Ok(()),
            Ok(Answer::Error(message)) => Err(SendError::Refused(message)),
            Err(message) => Err(SendError::Unknown(message)),
        }
    }

    async fn receipt(&self, hash: &Hash) -> Result<Option<Receipt>> {
        let receipt = self.value("eth_getTransactionReceipt", json!([hex(hash)])).await?;
        if receipt.is_null() {
            return Ok(None);
        }
        parse_receipt(&receipt).map(Some)
    }

    async fn call(&self, to: &Address, data: &[u8]) -> Result<Result<Vec<u8>>> {
        let call = json!({ "to": hex(to), "data": hex(data) });
        match self.request("eth_call", json!([call, "latest"])).await? {
            Answer::Result(out) => Ok(Ok(unhex(out.as_str().ok_or("eth_call answered no data")?)?)),
            Answer::Error(message) => Ok(Err(message)),
        }
    }

    async fn pause(&self, seconds: u64) {
        self.host.sleep(seconds).await
    }

    fn now(&self) -> u64 {
        self.host.now()
    }
}
