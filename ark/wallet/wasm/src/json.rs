//! The JSON every value crosses to JavaScript in. Addresses are checksummed hex, bytes are hex, and every amount of wei
//! is a decimal string, since a JavaScript number cannot hold one exactly. What comes back from JavaScript is read as
//! untrusted: every field is checked, and a malformed one is an error.

use serde_json::{Value as Json, json};

use ark_core::Result;
use ark_core::account::Call;
use ark_core::chain::Record;
use ark_core::clear::Line;
use ark_core::eth::{Address, Fee, Hash, checksum, hex, unhex, unhex_fixed};
use ark_core::node::Receipt;
use ark_core::relay::{Plan, Sent, Value};
use ark_core::wallet::{Status, Submitted};

pub fn parse(text: &str, what: &str) -> Result<Json> {
    serde_json::from_str(text).map_err(|_| format!("{what} is not JSON"))
}

fn field<'j>(value: &'j Json, name: &str) -> Result<&'j Json> {
    value.get(name).ok_or_else(|| format!("{name} is missing"))
}

pub fn text<'j>(value: &'j Json, name: &str) -> Result<&'j str> {
    field(value, name)?.as_str().ok_or_else(|| format!("{name} is not a string"))
}

pub fn address(value: &Json, name: &str) -> Result<Address> {
    unhex_fixed(text(value, name)?).map_err(|_| format!("{name} is not an address"))
}

pub fn hash(value: &Json, name: &str) -> Result<Hash> {
    unhex_fixed(text(value, name)?).map_err(|_| format!("{name} is not a 32-byte hash"))
}

pub fn bytes(value: &Json, name: &str) -> Result<Vec<u8>> {
    unhex(text(value, name)?).map_err(|_| format!("{name} is not hex"))
}

pub fn wei(value: &Json, name: &str) -> Result<u128> {
    let text = text(value, name)?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name} is not a decimal amount"));
    }
    text.parse().map_err(|_| format!("{name} is too large"))
}

pub fn integer(value: &Json, name: &str) -> Result<u64> {
    field(value, name)?.as_u64().ok_or_else(|| format!("{name} is not a whole number"))
}

pub fn call_json(call: &Call) -> Json {
    json!({ "to": checksum(&call.target), "value": call.value.to_string(), "data": hex(&call.data) })
}

pub fn call_of(value: &Json) -> Result<Call> {
    Ok(Call { target: address(value, "to")?, value: wei(value, "value")?, data: bytes(value, "data")? })
}

pub fn calls_of(text: &str) -> Result<Vec<Call>> {
    parse(text, "the calls")?.as_array().ok_or("the calls are not a list")?.iter().map(call_of).collect()
}

pub fn record_json(r: &Record) -> Json {
    json!({
        "from": checksum(&r.from),
        "nonce": r.nonce,
        "price": r.price.to_string(),
        "tip": r.tip.to_string(),
        "hash": hex(&r.hash),
        "kind": r.kind,
        "sent": r.sent,
    })
}

pub fn record_of(value: &Json) -> Result<Record> {
    Ok(Record {
        from: address(value, "from")?,
        nonce: integer(value, "nonce")?,
        price: wei(value, "price")?,
        tip: wei(value, "tip")?,
        hash: hash(value, "hash")?,
        kind: text(value, "kind")?.to_string(),
        sent: integer(value, "sent")?,
    })
}

fn fee_json(fee: &Fee) -> Json {
    match fee {
        Fee::Legacy { price } => json!({ "price": price.to_string() }),
        Fee::Dynamic { max_fee, tip } => json!({ "maxFee": max_fee.to_string(), "tip": tip.to_string() }),
    }
}

fn fee_of(value: &Json) -> Result<Fee> {
    if value.get("price").is_some() {
        return Ok(Fee::Legacy { price: wei(value, "price")? });
    }
    Ok(Fee::Dynamic { max_fee: wei(value, "maxFee")?, tip: wei(value, "tip")? })
}

pub fn plan_json(plan: &Plan) -> Json {
    json!({
        "index": plan.index,
        "to": checksum(&plan.to),
        "value": match plan.value { Value::All => "all".to_string(), Value::Wei(v) => v.to_string() },
        "data": hex(&plan.data),
        "gas": plan.gas,
        "fee": fee_json(&plan.fee),
        "kind": plan.kind,
    })
}

pub fn plan_of(value: &Json) -> Result<Plan> {
    Ok(Plan {
        index: integer(value, "index")?,
        to: address(value, "to")?,
        value: if text(value, "value")? == "all" { Value::All } else { Value::Wei(wei(value, "value")?) },
        data: bytes(value, "data")?,
        gas: integer(value, "gas")?,
        fee: fee_of(field(value, "fee")?)?,
        kind: text(value, "kind")?.to_string(),
    })
}

fn sent_json(sent: &Sent) -> Json {
    json!({
        "hash": hex(&sent.hash),
        "from": checksum(&sent.from),
        "nonce": sent.nonce,
        "gas": sent.gas,
        "fee": fee_json(&sent.fee),
        "value": sent.value.to_string(),
    })
}

pub fn submitted_json(s: &Submitted) -> Json {
    json!({
        "sent": sent_json(&s.sent),
        "plan": plan_json(&s.plan),
        "calls": s.calls.iter().map(call_json).collect::<Vec<_>>(),
    })
}

pub fn receipt_json(receipt: &Receipt) -> Json {
    json!({ "success": receipt.success, "gasUsed": receipt.gas_used })
}

pub fn status_json(s: &Status) -> Json {
    json!({
        "chainId": s.chain_id,
        "account": checksum(&s.account),
        "balance": s.balance.to_string(),
        "deployed": s.deployed,
        "keyWords": s.key_words.map(|(seed, root)| vec![hex(&seed), hex(&root)]),
        "headIndex": s.head_index,
        "head": checksum(&s.head),
        "headBalance": s.head_balance.to_string(),
        "next": checksum(&s.next),
        "priorBalance": s.prior_balance.to_string(),
        "pending": s.pending.iter().map(record_json).collect::<Vec<_>>(),
    })
}

pub fn lines_json(lines: &[Line]) -> Json {
    Json::Array(lines.iter().map(|l| json!({ "text": l.text, "warning": l.warning })).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_and_records_round_trip() {
        let plan = Plan {
            index: 3,
            to: [1; 20],
            value: Value::All,
            data: vec![1, 2, 3],
            gas: 21_000,
            fee: Fee::Dynamic { max_fee: u128::MAX, tip: 7 },
            kind: "direct".into(),
        };
        let back = plan_of(&plan_json(&plan)).unwrap();
        assert_eq!(plan_json(&back), plan_json(&plan));
        let record = Record { from: [2; 20], nonce: 1, price: 9, tip: 0, hash: [3; 32], kind: "sweep".into(), sent: 5 };
        assert_eq!(record_of(&record_json(&record)).unwrap(), record);
    }

    #[test]
    fn untrusted_fields_are_checked() {
        assert!(calls_of(r#"[{"to":"0x01","value":"0","data":"0x"}]"#).unwrap_err().contains("address"));
        let to = "0x1111111111111111111111111111111111111111";
        assert!(calls_of(&format!(r#"[{{"to":"{to}","value":"-1","data":"0x"}}]"#)).is_err());
        assert!(calls_of(&format!(r#"[{{"to":"{to}","value":"1e18","data":"0x"}}]"#)).is_err());
        assert!(calls_of(&format!(r#"[{{"to":"{to}","value":"1","data":"0xzz"}}]"#)).is_err());
        assert_eq!(calls_of(&format!(r#"[{{"to":"{to}","value":"1","data":"0x"}}]"#)).unwrap().len(), 1);
    }
}
