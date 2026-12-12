//! Solidity's ABI encoding, as much of it as the account's calls need: addresses, unsigned integers, fixed words,
//! dynamic bytes, arrays and tuples, with the head and tail layout `abi.encode` gives. Also decoding of the few
//! answers read back: a word, and an `execute` or `executeBatch` call unpacked into its calls.

use crate::Result;
use crate::eth::{Address, Hash, keccak};

/// One value to encode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    Address(Address),
    Uint(u128),
    /// A 32-byte word as it is: a `bytes32`, or a `uint256` too large for `Uint`.
    Word(Hash),
    Bytes(Vec<u8>),
    Array(Vec<Token>),
    Tuple(Vec<Token>),
}

impl Token {
    fn dynamic(&self) -> bool {
        match self {
            Token::Bytes(_) | Token::Array(_) => true,
            Token::Tuple(items) => items.iter().any(Token::dynamic),
            _ => false,
        }
    }
}

pub fn word_of(value: u128) -> Hash {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

pub fn address_word(address: &Address) -> Hash {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

/// `abi.encode(tokens...)`.
pub fn encode(tokens: &[Token]) -> Vec<u8> {
    // A dynamic value's head is one word, its offset; a static one is encoded in place, a static tuple in as many
    // words as it has.
    let head_size: usize = tokens.iter().map(|t| if t.dynamic() { 32 } else { encode_one(t).len() }).sum();
    let mut head = Vec::with_capacity(head_size);
    let mut tail = Vec::new();
    for token in tokens {
        if token.dynamic() {
            head.extend_from_slice(&word_of((head_size + tail.len()) as u128));
            tail.extend(encode_one(token));
        } else {
            head.extend(encode_one(token));
        }
    }
    head.extend(tail);
    head
}

fn encode_one(token: &Token) -> Vec<u8> {
    match token {
        Token::Address(address) => address_word(address).to_vec(),
        Token::Uint(value) => word_of(*value).to_vec(),
        Token::Word(word) => word.to_vec(),
        Token::Bytes(bytes) => {
            let mut out = word_of(bytes.len() as u128).to_vec();
            out.extend_from_slice(bytes);
            out.resize(32 + bytes.len().div_ceil(32) * 32, 0);
            out
        }
        Token::Array(items) => {
            let mut out = word_of(items.len() as u128).to_vec();
            out.extend(encode(items));
            out
        }
        Token::Tuple(items) => encode(items),
    }
}

/// A function's selector: the first four bytes of the Keccak-256 of its signature.
pub fn selector(signature: &str) -> [u8; 4] {
    keccak(signature.as_bytes())[..4].try_into().expect("four bytes")
}

/// A call's calldata: the selector, then the arguments' encoding.
pub fn call(signature: &str, arguments: &[Token]) -> Vec<u8> {
    let mut out = selector(signature).to_vec();
    out.extend(encode(arguments));
    out
}

/// The word at `offset` of `data`.
pub fn word_at(data: &[u8], offset: usize) -> Result<Hash> {
    data.get(offset..offset + 32)
        .map(|w| w.try_into().expect("32 bytes"))
        .ok_or_else(|| "the ABI data ends early".to_string())
}

/// A word read as an unsigned integer that fits in 128 bits.
pub fn uint_at(data: &[u8], offset: usize) -> Result<u128> {
    let word = word_at(data, offset)?;
    if word[..16].iter().any(|&b| b != 0) {
        return Err("an ABI integer too large".into());
    }
    Ok(u128::from_be_bytes(word[16..].try_into().expect("16 bytes")))
}

/// A word read as an offset or a length, bounded by the data it points into.
pub fn size_at(data: &[u8], offset: usize) -> Result<usize> {
    let value = uint_at(data, offset)?;
    usize::try_from(value).ok().filter(|v| *v <= data.len()).ok_or_else(|| "an ABI offset out of range".into())
}

pub fn address_at(data: &[u8], offset: usize) -> Result<Address> {
    let word = word_at(data, offset)?;
    if word[..12].iter().any(|&b| b != 0) {
        return Err("an ABI address with high bits set".into());
    }
    Ok(word[12..].try_into().expect("20 bytes"))
}

/// The dynamic `bytes` whose offset is at `offset` within the tuple starting at `base`.
pub fn bytes_at(data: &[u8], base: usize, offset: usize) -> Result<Vec<u8>> {
    let start = base + size_at(data, base + offset)?;
    let length = size_at(data, start)?;
    data.get(start + 32..start + 32 + length).map(<[u8]>::to_vec).ok_or_else(|| "the ABI bytes end early".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eth::hex;

    /// `abi.encode(uint256(1), bytes(0x0102), (address(0xaa..), uint256(2)))`, worked by hand.
    #[test]
    fn encodes_heads_and_tails() {
        let encoded = encode(&[
            Token::Uint(1),
            Token::Bytes(vec![1, 2]),
            Token::Tuple(vec![Token::Address([0xaa; 20]), Token::Uint(2)]),
        ]);
        let words: Vec<String> = encoded.chunks(32).map(|w| hex(w)[2..].to_string()).collect();
        assert_eq!(words.len(), 6);
        assert!(words[0].ends_with("01"));
        assert!(words[1].ends_with("80")); // the bytes' offset: past a head of four words
        assert!(words[2].ends_with(&"aa".repeat(20)));
        assert!(words[3].ends_with("02"));
        assert!(words[4].ends_with("02")); // the bytes' length
        assert!(words[5].starts_with("0102") && words[5].ends_with("00"));
    }

    #[test]
    fn selectors() {
        assert_eq!(selector("transfer(address,uint256)"), [0xa9, 0x05, 0x9c, 0xbb]);
    }

    #[test]
    fn reads_are_bounded() {
        assert!(word_at(&[0; 31], 0).is_err());
        let mut data = word_of(1 << 100).to_vec();
        assert!(size_at(&data, 0).is_err());
        data = word_of(u128::MAX).to_vec();
        data[0] = 1;
        assert!(uint_at(&data, 0).is_err());
    }
}
