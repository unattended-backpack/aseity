//! The relay chain's keys, and its pending record. A seed derives the chain: key `i` is Keccak-256 of a tag, the seed
//! and `i`, reduced to a secp256k1 key, and address `i` is that key's address. The pending record holds every
//! transaction sent and not yet known to have landed; where it is kept is the shell's affair (a file beside the seed
//! for `pqsa-relay`, the extension's storage for Ark), behind `Store`.

use std::cell::{Cell, RefCell};

use crate::Result;
use crate::eth::{Address, Hash, Key, keccak};

/// The secp256k1 group order less one: keys are reduced into [1, n - 1].
const ORDER_LESS_ONE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40,
];

/// `x mod (n - 1) + 1`, as `uint256(...) % (SECP256K1_ORDER - 1) + 1` in Solidity. Every 256-bit `x` is less than
/// twice `n - 1`, so one subtraction reduces it.
fn reduce(x: [u8; 32]) -> [u8; 32] {
    let mut r = if x >= ORDER_LESS_ONE { sub(&x, &ORDER_LESS_ONE) } else { x };
    for byte in r.iter_mut().rev() {
        let (sum, carry) = byte.overflowing_add(1);
        *byte = sum;
        if !carry {
            break;
        }
    }
    r
}

fn sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = i16::from(d < 0);
        out[i] = (d + 256 * borrow) as u8;
    }
    out
}

/// Key `index` of a seed's chain: Keccak-256 of `abi.encode("pqsa relay", seed, index)`, reduced to a key.
pub fn chain_scalar(seed: &[u8; 32], index: u64) -> [u8; 32] {
    let mut encoded = [0u8; 160];
    encoded[31] = 0x60; // the string's offset, past the three head words
    encoded[32..64].copy_from_slice(seed);
    encoded[88..96].copy_from_slice(&index.to_be_bytes());
    encoded[127] = 10; // the string's length
    encoded[128..138].copy_from_slice(b"pqsa relay");
    reduce(keccak(&encoded))
}

pub fn chain_key(seed: &[u8; 32], index: u64) -> Key {
    Key::from_scalar(&chain_scalar(seed, index)).expect("a reduced scalar is a key")
}

pub fn chain_address(seed: &[u8; 32], index: u64) -> Address {
    chain_key(seed, index).address()
}

/// A relay chain: its seed, and the keys and addresses it derives. Deliberately not `Debug`: it holds the seed.
pub struct Chain {
    secret: [u8; 32],
}

impl Chain {
    pub fn new(secret: [u8; 32]) -> Chain {
        Chain { secret }
    }

    pub fn key(&self, index: u64) -> Key {
        chain_key(&self.secret, index)
    }

    pub fn address(&self, index: u64) -> Address {
        chain_address(&self.secret, index)
    }
}

/// One transaction sent: its sender, nonce, fees and hash, what it was for, and when it was sent (Unix seconds; 0
/// for a record written before the time was kept).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub from: Address,
    pub nonce: u64,
    /// The legacy price, or the maximum fee per gas of a dynamic-fee transaction.
    pub price: u128,
    /// The priority fee of a dynamic-fee transaction; 0 for a legacy one.
    pub tip: u128,
    pub hash: Hash,
    pub kind: String,
    pub sent: u64,
}

/// Where the pending record and the index hint are kept. The record is written before every transaction is sent, and
/// kept until its sender's nonce is spent.
pub trait Store {
    async fn records(&self) -> Result<Vec<Record>>;
    /// Replaces the whole record.
    async fn set_records(&self, records: &[Record]) -> Result<()>;
    /// Where the search for the head starts: an index below which every address has sent.
    async fn hint(&self) -> Result<u64>;
    async fn set_hint(&self, index: u64) -> Result<()>;
    /// Where the record is kept, for messages.
    fn describe(&self) -> String;

    /// Keeps what a transaction is, under its hash, before it is recorded and sent: a shell whose holder signs a
    /// stalled transaction again needs it even when the node's answer to the send was lost. The command line, which
    /// replaces by itself, keeps none.
    async fn keep_plan(&self, _hash: &Hash, _plan: &crate::relay::Plan) -> Result<()> {
        Ok(())
    }

    async fn add(&self, record: Record) -> Result<()> {
        let mut records = self.records().await?;
        records.push(record);
        self.set_records(&records).await
    }

    async fn forget_hash(&self, hash: &Hash) -> Result<()> {
        let records: Vec<Record> = self.records().await?.into_iter().filter(|r| r.hash != *hash).collect();
        self.set_records(&records).await
    }

    async fn forget_sender(&self, from: &Address) -> Result<()> {
        let records: Vec<Record> = self.records().await?.into_iter().filter(|r| r.from != *from).collect();
        self.set_records(&records).await
    }

    /// The transactions sent from an address at a nonce, oldest first.
    async fn at(&self, from: &Address, nonce: u64) -> Result<Vec<Record>> {
        Ok(self.records().await?.into_iter().filter(|r| r.from == *from && r.nonce == nonce).collect())
    }
}

/// A store in memory: for tests, and for a shell that loads and saves the whole record itself.
#[derive(Default)]
pub struct MemoryStore {
    pub records: RefCell<Vec<Record>>,
    pub hint: Cell<u64>,
    /// The plans kept, by hash, oldest first.
    pub plans: RefCell<Vec<(Hash, crate::relay::Plan)>>,
}

impl Store for MemoryStore {
    async fn records(&self) -> Result<Vec<Record>> {
        Ok(self.records.borrow().clone())
    }

    async fn set_records(&self, records: &[Record]) -> Result<()> {
        *self.records.borrow_mut() = records.to_vec();
        Ok(())
    }

    async fn hint(&self) -> Result<u64> {
        Ok(self.hint.get())
    }

    async fn set_hint(&self, index: u64) -> Result<()> {
        self.hint.set(index);
        Ok(())
    }

    fn describe(&self) -> String {
        "the pending record".into()
    }

    async fn keep_plan(&self, hash: &Hash, plan: &crate::relay::Plan) -> Result<()> {
        self.plans.borrow_mut().push((*hash, plan.clone()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eth::{checksum, unhex_fixed};

    /// Addresses of the Solidity derivation this replaces (`Op.head()`, before its removal), for two seeds.
    #[test]
    fn derivation_matches_solidity() {
        let one = unhex_fixed("0x0000000000000000000000000000000000000000000000000000000000000001").unwrap();
        let seed = unhex_fixed("0x5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed").unwrap();
        let cases = [
            (one, 0, "0xB1D9c13585b92FD7cfe2B7CA52E49c931eeD6a00"),
            (one, 1, "0x9fd16a42C39dC81f1Acc74F6685233A19673C66A"),
            (one, 2, "0x0a900f60CFC659dec9Bc8008fc5415004C49367E"),
            (one, 1000, "0xC348A324E5259f1Fe56b7028D43ae8C48e33E888"),
            (seed, 0, "0xf7a82004dCb30c652324E83210244105db72775A"),
            (seed, 1, "0xE189d5683A580ad1c950DA4620cdE9F0e03649A6"),
            (seed, 2, "0xd36AB76406C5d3B05ab61Ae3BD459776339BaE5E"),
            (seed, 1000, "0x9670a4078b30D04039D6Af0645008Da6439e5025"),
        ];
        for (seed, index, expected) in cases {
            assert_eq!(checksum(&chain_address(&seed, index)), expected, "index {index}");
        }
    }

    /// The reduction at its edges, which no real hash reaches.
    #[test]
    fn reduction_bounds() {
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(reduce([0; 32]), one);
        assert_eq!(reduce(ORDER_LESS_ONE), one);
        let mut below = ORDER_LESS_ONE;
        below[31] -= 1;
        assert_eq!(reduce(below), ORDER_LESS_ONE);
        // 2^256 - 1 - (n - 1) + 1 = 2^256 - n + 1.
        let mut top = sub(&[0xff; 32], &ORDER_LESS_ONE);
        top[31] += 1;
        assert_eq!(reduce([0xff; 32]), top);
        Key::from_scalar(&reduce([0xff; 32])).unwrap();
        Key::from_scalar(&reduce(ORDER_LESS_ONE)).unwrap();
    }

    #[test]
    fn pending_record() {
        pollster::block_on(async {
            let store = MemoryStore::default();
            assert!(store.records().await.unwrap().is_empty());
            let record = |from: u8, nonce, hash: u8| Record {
                from: [from; 20], nonce, price: 10, tip: 1, hash: [hash; 32], kind: "direct".into(), sent: 5,
            };
            store.add(record(1, 0, 1)).await.unwrap();
            store.add(record(1, 0, 2)).await.unwrap();
            store.add(record(2, 3, 3)).await.unwrap();
            assert_eq!(store.at(&[1; 20], 0).await.unwrap().len(), 2);
            store.forget_hash(&[2; 32]).await.unwrap();
            assert_eq!(store.at(&[1; 20], 0).await.unwrap(), vec![record(1, 0, 1)]);
            store.forget_sender(&[1; 20]).await.unwrap();
            assert_eq!(store.records().await.unwrap(), vec![record(2, 3, 3)]);
        });
    }
}
