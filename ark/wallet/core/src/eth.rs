//! What the relay chain needs of Ethereum: Keccak-256, hex, addresses, secp256k1 keys, and signed transactions, legacy
//! (EIP-155) and dynamic-fee (EIP-1559, with an empty access list), encoded here so that the tool chooses every field
//! itself. The encoding is checked byte for byte against `cast mktx`.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};

use crate::Result;

pub type Address = [u8; 20];
pub type Hash = [u8; 32];

pub fn keccak(data: &[u8]) -> Hash {
    let mut hasher = keccak256::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn unhex(text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.len() % 2 != 0 {
        return Err(format!("odd-length hex: {text:.24}"));
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).map_err(|_| format!("not hex: {text:.24}")))
        .collect()
}

pub fn unhex_fixed<const L: usize>(text: &str) -> Result<[u8; L]> {
    let bytes = unhex(text)?;
    let len = bytes.len();
    bytes.try_into().map_err(|_| format!("expected {L} bytes, got {len}"))
}

/// An address in EIP-55 mixed case.
pub fn checksum(address: &Address) -> String {
    let lower = hex(address);
    let digest = keccak(lower[2..].as_bytes());
    let mut out = String::from("0x");
    for (i, c) in lower[2..].chars().enumerate() {
        let nibble = (digest[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0xf;
        out.push(if nibble >= 8 { c.to_ascii_uppercase() } else { c });
    }
    out
}

/// Wei as ether with all eighteen decimals, as `cast from-wei` prints it.
pub fn ether(wei: u128) -> String {
    format!("{}.{:018}", wei / 1_000_000_000_000_000_000, wei % 1_000_000_000_000_000_000)
}

/// Wei as ether without trailing zeros: 0.01, 1, 0.000000000000000001.
pub fn ether_short(wei: u128) -> String {
    let full = ether(wei);
    let trimmed = full.trim_end_matches('0');
    trimmed.strip_suffix('.').unwrap_or(trimmed).to_string()
}

/// A JSON-RPC quantity, "0x"-prefixed hex.
pub fn quantity(value: u128) -> String {
    format!("{value:#x}")
}

pub fn parse_quantity(text: &str) -> Result<u128> {
    let digits = text.strip_prefix("0x").ok_or_else(|| format!("not a quantity: {text:.40}"))?;
    if digits.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(digits, 16).map_err(|_| format!("not a quantity, or too large: {text:.40}"))
}

/// An ordinary secp256k1 key.
pub struct Key(SigningKey);

impl Key {
    pub fn from_scalar(scalar: &[u8; 32]) -> Result<Key> {
        SigningKey::from_bytes(scalar.into()).map(Key).map_err(|_| "not a valid secp256k1 key".to_string())
    }

    pub fn address(&self) -> Address {
        address_of(self.0.verifying_key())
    }

    /// Signs a hash: the recovery parity, r and s, with s in the lower half as Ethereum requires.
    fn sign(&self, hash: &Hash) -> Result<(u8, [u8; 32], [u8; 32])> {
        let (signature, recovery) =
            self.0.sign_prehash_recoverable(hash).map_err(|_| "signing failed".to_string())?;
        let (signature, recovery) = match signature.normalize_s() {
            Some(low) => (low, RecoveryId::new(!recovery.is_y_odd(), recovery.is_x_reduced())),
            None => (signature, recovery),
        };
        let (r, s) = signature.split_bytes();
        Ok((recovery.to_byte(), r.into(), s.into()))
    }
}

fn address_of(key: &VerifyingKey) -> Address {
    let point = key.to_encoded_point(false);
    let digest = keccak(&point.as_bytes()[1..]);
    digest[12..].try_into().expect("20 bytes")
}

/// The address that signed `hash` with parity, r and s.
fn recover(hash: &Hash, parity: u8, r: &[u8; 32], s: &[u8; 32]) -> Result<Address> {
    let signature = Signature::from_scalars(*r, *s).map_err(|_| "a malformed signature".to_string())?;
    let recovery = RecoveryId::from_byte(parity).ok_or("a malformed recovery id")?;
    VerifyingKey::recover_from_prehash(hash, &signature, recovery)
        .map(|key| address_of(&key))
        .map_err(|_| "a signature that recovers no key".to_string())
}

/// How a transaction prices its gas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fee {
    /// A legacy transaction at a gas price.
    Legacy { price: u128 },
    /// An EIP-1559 transaction: a maximum fee per gas and a priority fee.
    Dynamic { max_fee: u128, tip: u128 },
}

impl Fee {
    /// The most a unit of gas can cost: what the sender must hold for each unit of the limit.
    pub fn ceiling(&self) -> u128 {
        match self {
            Fee::Legacy { price } => *price,
            Fee::Dynamic { max_fee, .. } => *max_fee,
        }
    }
}

/// A transaction's fields.
#[derive(Clone, Debug)]
pub struct Transaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub fee: Fee,
    pub gas: u64,
    pub to: Address,
    pub value: u128,
    pub data: Vec<u8>,
}

/// A signed transaction: its bytes, ready to publish, and its hash.
pub struct Signed {
    pub raw: Vec<u8>,
    pub hash: Hash,
}

impl Transaction {
    /// The hash a key signs.
    pub fn signing_hash(&self) -> Hash {
        match self.fee {
            Fee::Legacy { .. } => {
                let mut body = self.body();
                body.extend(rlp_uint(self.chain_id.into()));
                body.extend(rlp_uint(0));
                body.extend(rlp_uint(0));
                keccak(&rlp_list(&body))
            }
            Fee::Dynamic { .. } => keccak(&[&[0x02], rlp_list(&self.body()).as_slice()].concat()),
        }
    }

    /// Signs the transaction, and checks that the signature recovers the key's address.
    pub fn sign(&self, key: &Key) -> Result<Signed> {
        let hash = self.signing_hash();
        let (parity, r, s) = key.sign(&hash)?;
        if recover(&hash, parity, &r, &s)? != key.address() {
            return Err("the signature does not recover the signing address".into());
        }
        let mut body = self.body();
        let raw = match self.fee {
            Fee::Legacy { .. } => {
                body.extend(rlp_uint(u128::from(parity) + 35 + 2 * u128::from(self.chain_id)));
                body.extend(rlp_bytes(&trim(&r)));
                body.extend(rlp_bytes(&trim(&s)));
                rlp_list(&body)
            }
            Fee::Dynamic { .. } => {
                body.extend(rlp_uint(parity.into()));
                body.extend(rlp_bytes(&trim(&r)));
                body.extend(rlp_bytes(&trim(&s)));
                [&[0x02], rlp_list(&body).as_slice()].concat()
            }
        };
        Ok(Signed { hash: keccak(&raw), raw })
    }

    fn body(&self) -> Vec<u8> {
        let mut body = Vec::new();
        match self.fee {
            Fee::Legacy { price } => {
                body.extend(rlp_uint(self.nonce.into()));
                body.extend(rlp_uint(price));
            }
            Fee::Dynamic { max_fee, tip } => {
                body.extend(rlp_uint(self.chain_id.into()));
                body.extend(rlp_uint(self.nonce.into()));
                body.extend(rlp_uint(tip));
                body.extend(rlp_uint(max_fee));
            }
        }
        body.extend(rlp_uint(self.gas.into()));
        body.extend(rlp_bytes(&self.to));
        body.extend(rlp_uint(self.value));
        body.extend(rlp_bytes(&self.data));
        if let Fee::Dynamic { .. } = self.fee {
            body.push(0xc0);
        }
        body
    }
}

fn trim(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn rlp_uint(value: u128) -> Vec<u8> {
    rlp_bytes(&trim(&value.to_be_bytes()))
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    [rlp_prefix(0x80, bytes.len()), bytes.to_vec()].concat()
}

fn rlp_list(payload: &[u8]) -> Vec<u8> {
    [rlp_prefix(0xc0, payload.len()), payload.to_vec()].concat()
}

fn rlp_prefix(offset: u8, len: usize) -> Vec<u8> {
    if len <= 55 {
        return vec![offset + len as u8];
    }
    let len_bytes = trim(&(len as u64).to_be_bytes());
    [vec![offset + 55 + len_bytes.len() as u8], len_bytes].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Anvil's first development key: public, and only signs here.
    const ANVIL: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

    fn fields(nonce: u64, value: u128, length: usize, fee: Fee) -> Transaction {
        Transaction {
            chain_id: 11155111,
            nonce,
            fee,
            gas: 482770,
            to: unhex_fixed("0x8772143D63fB06F436ed361C593a5116189ecce3").unwrap(),
            value,
            data: (0..length).map(|i| if i % 7 == 0 { 0 } else { i as u8 }).collect(),
        }
    }

    const LEGACY: Fee = Fee::Legacy { price: 3456789012 };
    const DYNAMIC: Fee = Fee::Dynamic { max_fee: 3456789012, tip: 100000000 };
    const ETHER: u128 = 1_000_000_000_000_000_000;

    #[test]
    fn keccak_of_nothing() {
        assert_eq!(hex(&keccak(b"")), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }

    #[test]
    fn anvil_key_address() {
        let key = Key::from_scalar(&unhex_fixed(ANVIL).unwrap()).unwrap();
        assert_eq!(checksum(&key.address()), "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    }

    /// Each transaction is byte for byte the one `cast mktx` signs from the same fields (hashes of its output).
    #[test]
    fn transactions_match_cast() {
        let key = Key::from_scalar(&unhex_fixed(ANVIL).unwrap()).unwrap();
        let cases = [
            (fields(0, 0, 0, LEGACY), "0xa9808a6c590865b2a0d9aa575d3d40542982ddfae6bb052b0634a143c3aea928"),
            (fields(1, 1, 1, LEGACY), "0x9e66cfb4924f64fd976f0c493d083656fac9bdbdf3f3e041477ddb57fc64a605"),
            (fields(127, 5 * ETHER, 55, LEGACY), "0xf44078a2abe0c1e257d78b150eda1dd644801abffa1403b26468cd355ebb3cf3"),
            (fields(128, 10 * ETHER, 12004, LEGACY), "0x2e307ee410c6a4d712810284a6873aa8b863045863622840b4253200c9f3b185"),
            (fields(0, 0, 0, DYNAMIC), "0x8b36ca916703fee65f13d01842447d0753e5c8d888d1e938ae73549c4ee0804e"),
            (fields(300, 10 * ETHER, 12004, DYNAMIC), "0x5ad734cc85070d1899216ef392dca00b01bd93a33f89e553c938be63e3b4dc12"),
        ];
        for (tx, expected) in cases {
            let signed = tx.sign(&key).unwrap();
            assert_eq!(hex(&signed.hash), expected, "nonce {}", tx.nonce);
            assert_eq!(signed.hash, keccak(&signed.raw));
        }
    }

    #[test]
    fn checksums() {
        // EIP-55's own examples.
        for address in ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"] {
            assert_eq!(checksum(&unhex_fixed(address).unwrap()), address);
        }
    }

    #[test]
    fn amounts() {
        assert_eq!(ether(10_000_000_000_000_000), "0.010000000000000000");
        assert_eq!(ether(12 * ETHER + 1), "12.000000000000000001");
        assert_eq!(ether_short(10_000_000_000_000_000), "0.01");
        assert_eq!(ether_short(2 * ETHER), "2");
        assert_eq!(ether_short(1), "0.000000000000000001");
        assert_eq!(parse_quantity("0x5208").unwrap(), 21000);
        assert_eq!(parse_quantity("0x0").unwrap(), 0);
        assert_eq!(quantity(21000), "0x5208");
        assert!(parse_quantity("5208").is_err());
        assert!(parse_quantity(&format!("0x1{}", "0".repeat(32))).is_err());
    }
}
