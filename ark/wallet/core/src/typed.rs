//! EIP-712 typed data, as `eth_signTypedData_v4` gives it, hashed; and EIP-191's signed message hash, for
//! `personal_sign`. The input is a page's: every type is checked, every integer bounded by its width, and recursion and
//! size are capped. Checked against forge's own hashing (`contracts/script/TypedDataVectors.s.sol`).

use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value};

use crate::Result;
use crate::eth::{Hash, keccak, unhex};

/// How deep structs and arrays may nest, and how many values a whole document may hold.
const DEPTH: usize = 16;
const VALUES: usize = 4096;

/// EIP-191's hash of a message: `keccak256("\x19Ethereum Signed Message:\n" + len + message)`.
pub fn personal_hash(message: &[u8]) -> Hash {
    let mut preimage = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    preimage.extend_from_slice(message);
    keccak(&preimage)
}

struct Field {
    name: String,
    kind: String,
}

struct Typed {
    types: HashMap<String, Vec<Field>>,
    values: std::cell::Cell<usize>,
}

/// The fields of `EIP712Domain` a domain has, in the standard's order, when the document does not name them.
fn domain_fields(domain: &Map<String, Value>) -> Vec<Field> {
    [("name", "string"), ("version", "string"), ("chainId", "uint256"), ("verifyingContract", "address"), ("salt", "bytes32")]
        .into_iter()
        .filter(|(name, _)| domain.contains_key(*name))
        .map(|(name, kind)| Field { name: name.into(), kind: kind.into() })
        .collect()
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        && !name.as_bytes()[0].is_ascii_digit()
}

/// A type's base and, for an array, its length (`None` for a dynamic array).
fn array_of(kind: &str) -> Option<(&str, Option<usize>)> {
    let open = kind.rfind('[')?;
    if !kind.ends_with(']') {
        return None;
    }
    let inner = &kind[open + 1..kind.len() - 1];
    let length = if inner.is_empty() { None } else { Some(inner.parse().ok()?) };
    Some((&kind[..open], length))
}

impl Typed {
    fn parse(document: &Value) -> Result<(Typed, String, Map<String, Value>, Value)> {
        let object = document.as_object().ok_or("the typed data is not an object")?;
        let types_json = object.get("types").and_then(Value::as_object).ok_or("the typed data has no types")?;
        let primary = object.get("primaryType").and_then(Value::as_str).ok_or("the typed data has no primaryType")?;
        let domain = object.get("domain").and_then(Value::as_object).ok_or("the typed data has no domain")?.clone();
        let message = object.get("message").cloned().unwrap_or(Value::Object(Map::new()));
        let mut types = HashMap::new();
        for (name, fields) in types_json {
            if !valid_name(name) {
                return Err(format!("{name:?} is not a type name"));
            }
            let fields = fields.as_array().ok_or_else(|| format!("the type {name} is not a list of fields"))?;
            let mut parsed = Vec::new();
            for field in fields {
                let field_name = field.get("name").and_then(Value::as_str).ok_or_else(|| format!("a field of {name} has no name"))?;
                let kind = field.get("type").and_then(Value::as_str).ok_or_else(|| format!("{name}.{field_name} has no type"))?;
                if !valid_name(field_name) {
                    return Err(format!("{field_name:?} is not a field name"));
                }
                parsed.push(Field { name: field_name.into(), kind: kind.into() });
            }
            types.insert(name.clone(), parsed);
        }
        types.entry("EIP712Domain".into()).or_insert_with(|| domain_fields(&domain));
        if !types.contains_key(primary) {
            return Err(format!("the primary type {primary} is not defined"));
        }
        let typed = Typed { types, values: std::cell::Cell::new(0) };
        for fields in typed.types.values() {
            for field in fields {
                typed.check_kind(&field.kind)?;
            }
        }
        Ok((typed, primary.to_string(), domain, message))
    }

    fn check_kind(&self, kind: &str) -> Result<()> {
        if kind.len() > 256 || kind.matches('[').count() > 8 {
            return Err("a type name is too long, or nests arrays too deeply".into());
        }
        if let Some((base, _)) = array_of(kind) {
            return self.check_kind(base);
        }
        if self.types.contains_key(kind) || matches!(kind, "address" | "bool" | "string" | "bytes") {
            return Ok(());
        }
        let width = |rest: &str, max: usize, step: usize| -> bool {
            rest.parse::<usize>().map(|n| n >= step && n <= max && n % step == 0).unwrap_or(false)
        };
        let ok = match kind {
            k if k.starts_with("uint") => width(&k[4..], 256, 8),
            k if k.starts_with("int") => width(&k[3..], 256, 8),
            k if k.starts_with("bytes") => width(&k[5..], 32, 1),
            _ => false,
        };
        if ok { Ok(()) } else { Err(format!("{kind} is not a type")) }
    }

    /// The struct types `kind` refers to, itself included.
    fn dependencies(&self, kind: &str, found: &mut BTreeSet<String>) {
        let base = array_of(kind).map(|(b, _)| b).unwrap_or(kind);
        if let Some((inner, _)) = array_of(base) {
            return self.dependencies(inner, found);
        }
        let Some(fields) = self.types.get(base) else { return };
        if !found.insert(base.to_string()) {
            return;
        }
        for field in fields {
            self.dependencies(&field.kind, found);
        }
    }

    fn encode_type(&self, primary: &str) -> String {
        let mut found = BTreeSet::new();
        self.dependencies(primary, &mut found);
        found.remove(primary);
        std::iter::once(primary.to_string())
            .chain(found)
            .map(|name| {
                let fields: Vec<String> =
                    self.types[&name].iter().map(|f| format!("{} {}", f.kind, f.name)).collect();
                format!("{name}({})", fields.join(","))
            })
            .collect()
    }

    fn hash_struct(&self, kind: &str, value: &Value, depth: usize) -> Result<Hash> {
        if depth > DEPTH {
            return Err("the typed data nests too deeply".into());
        }
        let object = value.as_object().ok_or_else(|| format!("a {kind} is not an object"))?;
        let mut encoded = keccak(self.encode_type(kind).as_bytes()).to_vec();
        for field in &self.types[kind] {
            let value = object.get(&field.name).ok_or_else(|| format!("{kind}.{} is missing", field.name))?;
            encoded.extend_from_slice(&self.encode_value(&field.kind, value, depth + 1)?);
        }
        Ok(keccak(&encoded))
    }

    fn encode_value(&self, kind: &str, value: &Value, depth: usize) -> Result<Hash> {
        self.values.set(self.values.get() + 1);
        if self.values.get() > VALUES {
            return Err("the typed data holds too many values".into());
        }
        if let Some((base, length)) = array_of(kind) {
            let items = value.as_array().ok_or_else(|| format!("a {kind} is not a list"))?;
            if length.is_some_and(|n| n != items.len()) {
                return Err(format!("a {kind} holds {} items", items.len()));
            }
            let mut encoded = Vec::with_capacity(32 * items.len());
            for item in items {
                encoded.extend_from_slice(&self.encode_value(base, item, depth + 1)?);
            }
            return Ok(keccak(&encoded));
        }
        if self.types.contains_key(kind) {
            return self.hash_struct(kind, value, depth);
        }
        match kind {
            "string" => Ok(keccak(value.as_str().ok_or("a string is not a string")?.as_bytes())),
            "bytes" => Ok(keccak(&hex_bytes(value)?)),
            "bool" => {
                let flag = match value {
                    Value::Bool(b) => *b,
                    Value::String(s) if s == "true" || s == "false" => s == "true",
                    _ => return Err("a bool is not true or false".into()),
                };
                Ok(crate::abi::word_of(flag.into()))
            }
            "address" => {
                let bytes = hex_bytes(value)?;
                if bytes.len() != 20 {
                    return Err("an address is not 20 bytes".into());
                }
                Ok(crate::abi::address_word(&bytes.try_into().expect("20 bytes")))
            }
            k if k.starts_with("bytes") => {
                let width: usize = k[5..].parse().expect("checked");
                let bytes = hex_bytes(value)?;
                if bytes.len() > width {
                    return Err(format!("a {k} holds {} bytes", bytes.len()));
                }
                let mut word = [0u8; 32];
                word[..bytes.len()].copy_from_slice(&bytes);
                Ok(word)
            }
            k if k.starts_with("uint") => integer(value, k[4..].parse().expect("checked"), false),
            k if k.starts_with("int") => integer(value, k[3..].parse().expect("checked"), true),
            _ => Err(format!("{kind} is not a type")),
        }
    }
}

fn hex_bytes(value: &Value) -> Result<Vec<u8>> {
    let text = value.as_str().ok_or("bytes are not a hex string")?;
    if !text.starts_with("0x") {
        return Err("bytes are not 0x-prefixed hex".into());
    }
    unhex(text)
}

/// A 256-bit word from decimal digits, or `None` past 2^256.
fn decimal_word(digits: &str) -> Option<Hash> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut word = [0u8; 32];
    for digit in digits.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in word.iter_mut().rev() {
            let value = u32::from(*byte) * 10 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(word)
}

/// An integer of `bits` as its word: two's complement when signed, refused outside its range.
fn integer(value: &Value, bits: usize, signed: bool) -> Result<Hash> {
    let text = match value {
        Value::Number(n) if n.is_u64() || n.is_i64() => n.to_string(),
        Value::String(s) => s.trim().to_string(),
        _ => return Err("an integer is not a whole number".into()),
    };
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) if signed => (true, rest.to_string()),
        Some(_) => return Err("an unsigned integer is negative".into()),
        None => (false, text),
    };
    let magnitude = if let Some(hex) = digits.strip_prefix("0x") {
        let bytes = unhex(&format!("0x{}{hex}", if hex.len() % 2 == 1 { "0" } else { "" }))?;
        let bytes: Vec<u8> = bytes.into_iter().skip_while(|&b| b == 0).collect();
        if bytes.len() > 32 {
            return Err("an integer is too large".into());
        }
        let mut word = [0u8; 32];
        word[32 - bytes.len()..].copy_from_slice(&bytes);
        word
    } else {
        decimal_word(&digits).ok_or("an integer is not a whole number, or too large")?
    };
    // The largest magnitude: 2^bits - 1 unsigned; 2^(bits-1) - 1, or 2^(bits-1) when negative, signed.
    let limit_bits = if signed { bits - 1 } else { bits };
    let leading = magnitude.iter().take_while(|&&b| b == 0).count() * 8
        + magnitude.iter().find(|&&b| b != 0).map_or(0, |b| b.leading_zeros() as usize);
    let used = 256 - leading.min(256);
    let exactly_power = used == limit_bits + 1 && {
        // Is the magnitude exactly 2^limit_bits?
        let mut power = [0u8; 32];
        power[31 - limit_bits / 8] = 1 << (limit_bits % 8);
        magnitude == power
    };
    if used > limit_bits && !(negative && exactly_power) {
        return Err(format!("an integer does not fit in {}{bits}", if signed { "int" } else { "uint" }));
    }
    if !negative {
        return Ok(magnitude);
    }
    // Two's complement: invert and add one.
    let mut word = magnitude.map(|b| !b);
    for byte in word.iter_mut().rev() {
        let (sum, overflow) = byte.overflowing_add(1);
        *byte = sum;
        if !overflow {
            break;
        }
    }
    Ok(word)
}

/// The hash `eth_signTypedData_v4` signs, and the document's domain, for the approval's view.
pub fn typed_hash(document: &Value) -> Result<Hash> {
    let (typed, primary, domain, message) = Typed::parse(document)?;
    let domain_hash = typed.hash_struct("EIP712Domain", &Value::Object(domain), 0)?;
    let mut preimage = vec![0x19, 0x01];
    preimage.extend_from_slice(&domain_hash);
    if primary != "EIP712Domain" {
        preimage.extend_from_slice(&typed.hash_struct(&primary, &message, 0)?);
    }
    Ok(keccak(&preimage))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eth::hex;

    #[test]
    fn personal_messages() {
        // cast hash-message "hello ark"
        assert_eq!(
            hex(&personal_hash(b"hello ark")),
            "0x145ffc36ea78bbdda9e58dec360f4f799be230ca39d58107933609edb143b5cc"
        );
    }

    #[test]
    fn forge_agrees() {
        let vectors: Value = serde_json::from_str(include_str!("../tests/typed.json")).unwrap();
        for case in vectors.as_array().unwrap() {
            let document = &case["document"];
            let want = case["hash"].as_str().unwrap();
            assert_eq!(hex(&typed_hash(document).unwrap()), want, "{}", case["name"]);
        }
    }

    #[test]
    fn integers_are_bounded() {
        let word = |v: &str, bits, signed| integer(&Value::String(v.into()), bits, signed);
        assert!(word("255", 8, false).is_ok() && word("256", 8, false).is_err());
        assert!(word("127", 8, true).is_ok() && word("128", 8, true).is_err());
        let mut least = [0xff; 32];
        least[31] = 0x80;
        assert_eq!(word("-128", 8, true).unwrap(), least);
        assert!(word("-129", 8, true).is_err());
        assert_eq!(word("-1", 256, true).unwrap(), [0xff; 32]);
        assert!(word("-1", 256, false).is_err());
        assert!(word("0x100", 8, false).is_err() && word("0xff", 8, false).is_ok());
        assert!(word("1.5", 256, false).is_err() && word("1e3", 256, false).is_err());
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(word(max, 256, false).unwrap(), [0xff; 32]);
        assert!(word(&format!("{max}0"), 256, false).is_err());
    }

    #[test]
    fn hostile_documents_are_refused() {
        let nested = serde_json::json!({
            "types": { "A": [{ "name": "a", "type": "A[]" }] },
            "primaryType": "A", "domain": {}, "message": { "a": [] }
        });
        // A recursive type with an empty list hashes; one nested past the cap does not.
        assert!(typed_hash(&nested).is_ok());
        let mut message = serde_json::json!({ "a": [] });
        for _ in 0..40 {
            message = serde_json::json!({ "a": [message] });
        }
        let deep = serde_json::json!({ "types": nested["types"], "primaryType": "A", "domain": {}, "message": message });
        assert!(typed_hash(&deep).unwrap_err().contains("deeply"));
        let bad = serde_json::json!({ "types": { "A": [{ "name": "x", "type": "uint7" }] }, "primaryType": "A", "domain": {}, "message": {} });
        assert!(typed_hash(&bad).unwrap_err().contains("not a type"));
        let arrays = format!("uint8{}", "[]".repeat(50_000));
        let nested_arrays = serde_json::json!({ "types": { "A": [{ "name": "x", "type": arrays }] }, "primaryType": "A", "domain": {}, "message": { "x": [] } });
        assert!(typed_hash(&nested_arrays).unwrap_err().contains("too deeply"));
        let missing = serde_json::json!({ "types": { "A": [{ "name": "x", "type": "uint8" }] }, "primaryType": "A", "domain": {}, "message": {} });
        assert!(typed_hash(&missing).unwrap_err().contains("missing"));
    }
}
