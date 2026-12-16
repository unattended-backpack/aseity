//! The post-quantum account, as the wallet builds for it: its address, its calls and their calldata, its EIP-712
//! digests, and the ERC-4337 v0.9 operation that creates it or runs a call through the EntryPoint. Everything here is
//! computed from the chain id, the canonical addresses and the key; nothing is read from a node, so that what the key
//! signs and what the holder is shown never rests on a node's word. Checked against the deployed contracts by
//! golden vectors (`scripts/ark-vectors.sh`).
//!
//! The key signs a 40-byte message: a 32-byte digest and eight zero bytes, which is how the verifier reads a
//! leanSPHINCS message of a digest and a zero word. The scheme is leanSPHINCS at 160 bits (leanVM `bindings-v0.24.0`):
//! hash values of 20 bytes, a 40-byte key, a 6,772-byte signature.

use crate::Result;
use crate::abi::{self, Token, address_at, bytes_at, selector, size_at, uint_at, word_of};
use crate::eth::{Address, Hash, keccak, unhex_fixed};

/// The EntryPoint v0.9, at its address on every chain.
pub const ENTRY_POINT: Address = address("0x433709009B8330FDa32311DF1C2AFA402eD8D009");
/// The leanSPHINCS verifier, where CreateX puts it (`contracts/script/Addresses.sol`).
pub const VERIFIER: Address = address("0x00000000504c1EB267e761dE9af42eAA3a1ba949");
/// The account factory, where CreateX puts it.
pub const FACTORY: Address = address("0x0000000063a9c5AE0D5f1F24a389D17143b82007");

/// A leanSPHINCS hash value, and each half of a public key: 20 bytes.
pub const VALUE_LENGTH: usize = 20;
/// A leanSPHINCS public key: 40 bytes, `PK.seed` then the root.
pub type PublicKey = [u8; 2 * VALUE_LENGTH];
/// A leanSPHINCS message: 40 bytes.
pub const MESSAGE_LENGTH: usize = 40;
/// What the key signs.
pub type Message = [u8; MESSAGE_LENGTH];
/// A leanSPHINCS signature: 6,772 bytes.
pub const SIGNATURE_LENGTH: usize = 6772;

const fn address(text: &str) -> Address {
    let bytes = text.as_bytes();
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = nibble(bytes[2 + 2 * i]) << 4 | nibble(bytes[3 + 2 * i]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("not hex"),
    }
}

/// One call an account makes: `PQAccount.Call`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub target: Address,
    pub value: u128,
    pub data: Vec<u8>,
}

impl Call {
    fn token(&self) -> Token {
        Token::Tuple(vec![Token::Address(self.target), Token::Uint(self.value), Token::Bytes(self.data.clone())])
    }
}

fn calls_token(calls: &[Call]) -> Token {
    Token::Array(calls.iter().map(Call::token).collect())
}

/// The public key's two words as the account stores them: its first 20 bytes, and its last 20, each left-aligned.
pub fn key_words(public_key: &PublicKey) -> (Hash, Hash) {
    let mut seed = [0u8; 32];
    let mut root = [0u8; 32];
    seed[..VALUE_LENGTH].copy_from_slice(&public_key[..VALUE_LENGTH]);
    root[..VALUE_LENGTH].copy_from_slice(&public_key[VALUE_LENGTH..]);
    (seed, root)
}

/// The address `CREATE` gives a deployer at a nonce below 128.
fn create_address(deployer: &Address, nonce: u8) -> Address {
    assert!(nonce > 0 && nonce < 0x80);
    let mut rlp = vec![0xd6, 0x94];
    rlp.extend_from_slice(deployer);
    rlp.push(nonce);
    keccak(&rlp)[12..].try_into().expect("20 bytes")
}

/// The account implementation: the factory's first `CREATE`, made in its constructor.
pub fn implementation() -> Address {
    create_address(&FACTORY, 1)
}

/// The account of a verifier and a public key: the factory's `CREATE2` of a Solady clone of the implementation,
/// salted with `keccak256(abi.encode(verifier, seed, root))`, whether or not it exists yet.
pub fn account_address(verifier: &Address, public_key: &PublicKey) -> Address {
    let (seed, root) = key_words(public_key);
    let salt = keccak(&abi::encode(&[Token::Address(*verifier), Token::Word(seed), Token::Word(root)]));
    let mut init = hex_bytes("602c3d8160093d39f33d3d3d3d363d3d37363d73");
    init.extend_from_slice(&implementation());
    init.extend(hex_bytes("5af43d3d93803e602a57fd5bf3"));
    let mut preimage = vec![0xff];
    preimage.extend_from_slice(&FACTORY);
    preimage.extend_from_slice(&salt);
    preimage.extend_from_slice(&keccak(&init));
    keccak(&preimage)[12..].try_into().expect("20 bytes")
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

/// The `initCode` that creates the account: the factory, then `createAccount(verifier, seed, root)`.
pub fn init_code(verifier: &Address, public_key: &PublicKey) -> Vec<u8> {
    let (seed, root) = key_words(public_key);
    let mut out = FACTORY.to_vec();
    out.extend(abi::call(
        "createAccount(address,bytes32,bytes32)",
        &[Token::Address(*verifier), Token::Word(seed), Token::Word(root)],
    ));
    out
}

pub fn execute(call: &Call) -> Vec<u8> {
    abi::call(
        "execute(address,uint256,bytes)",
        &[Token::Address(call.target), Token::Uint(call.value), Token::Bytes(call.data.clone())],
    )
}

pub fn execute_batch(calls: &[Call]) -> Vec<u8> {
    abi::call("executeBatch((address,uint256,bytes)[])", &[calls_token(calls)])
}

pub fn execute_signed(calls: &[Call], submitter: &Address, signature: &[u8]) -> Vec<u8> {
    abi::call(
        "executeSigned((address,uint256,bytes)[],address,bytes)",
        &[calls_token(calls), Token::Address(*submitter), Token::Bytes(signature.to_vec())],
    )
}

/// `rotate(verifier, seed, root, signature)`: the account adopts a new key, which signed `rotation_digest`.
pub fn rotate(verifier: &Address, public_key: &PublicKey, signature: &[u8]) -> Vec<u8> {
    let (seed, root) = key_words(public_key);
    abi::call(
        "rotate(address,bytes32,bytes32,bytes)",
        &[Token::Address(*verifier), Token::Word(seed), Token::Word(root), Token::Bytes(signature.to_vec())],
    )
}

/// The calldata of `directNonce()`, for `eth_call`.
pub fn direct_nonce_call() -> Vec<u8> {
    selector("directNonce()").to_vec()
}

/// The calldata of `publicKeySeed()`, for `eth_call`.
pub fn public_key_seed_call() -> Vec<u8> {
    selector("publicKeySeed()").to_vec()
}

/// The calldata of `publicKeyRoot()`, for `eth_call`.
pub fn public_key_root_call() -> Vec<u8> {
    selector("publicKeyRoot()").to_vec()
}

/// The calldata of the EntryPoint's `getNonce(account, key)`, for `eth_call`.
pub fn entry_point_nonce_call(account: &Address, key: u128) -> Vec<u8> {
    abi::call("getNonce(address,uint192)", &[Token::Address(*account), Token::Uint(key)])
}

/// A call on the account, as the calls `executeSigned` makes: an `execute` as its one call, an `executeBatch` as its
/// calls, anything else as one call of the account on itself, and nothing as no call (`Op.s.sol`'s `_unpack`).
pub fn unpack(account: &Address, data: &[u8]) -> Result<Vec<Call>> {
    if data.len() < 4 {
        return Ok(Vec::new());
    }
    let arguments = &data[4..];
    if data[..4] == selector("execute(address,uint256,bytes)") {
        return Ok(vec![Call {
            target: address_at(arguments, 0)?,
            value: uint_at(arguments, 32)?,
            data: bytes_at(arguments, 0, 64)?,
        }]);
    }
    if data[..4] == selector("executeBatch((address,uint256,bytes)[])") {
        let array = size_at(arguments, 0)?;
        let count = size_at(arguments, array)?;
        let items = array + 32;
        return (0..count)
            .map(|i| {
                let tuple = items + size_at(arguments, items + 32 * i)?;
                Ok(Call {
                    target: address_at(arguments, tuple)?,
                    value: uint_at(arguments, tuple + 32)?,
                    data: bytes_at(arguments, tuple, 64)?,
                })
            })
            .collect();
    }
    Ok(vec![Call { target: *account, value: 0, data: data.to_vec() }])
}

/// The account's EIP-712 domain: name `PQAccount`, version `1`, the chain, the account.
pub fn domain_separator(chain_id: u64, account: &Address) -> Hash {
    keccak(&abi::encode(&[
        Token::Word(keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
        Token::Word(keccak(b"PQAccount")),
        Token::Word(keccak(b"1")),
        Token::Uint(chain_id.into()),
        Token::Address(*account),
    ]))
}

fn typed(chain_id: u64, account: &Address, struct_hash: Hash) -> Hash {
    let mut preimage = vec![0x19, 0x01];
    preimage.extend_from_slice(&domain_separator(chain_id, account));
    preimage.extend_from_slice(&struct_hash);
    keccak(&preimage)
}

/// What the key signs for a direct execution: `PQAccountDirect(callsHash, nonce, submitter)`.
pub fn direct_digest(chain_id: u64, account: &Address, calls: &[Call], nonce: u128, submitter: &Address) -> Hash {
    let calls_hash = keccak(&abi::encode(&[calls_token(calls)]));
    typed(
        chain_id,
        account,
        keccak(&abi::encode(&[
            Token::Word(keccak(b"PQAccountDirect(bytes32 callsHash,uint256 nonce,address submitter)")),
            Token::Word(calls_hash),
            Token::Uint(nonce),
            Token::Address(*submitter),
        ])),
    )
}

/// What the key signs for an application's hash (ERC-1271): `PQAccountMessage(hash)`.
pub fn message_digest(chain_id: u64, account: &Address, hash: &Hash) -> Hash {
    typed(
        chain_id,
        account,
        keccak(&abi::encode(&[Token::Word(keccak(b"PQAccountMessage(bytes32 hash)")), Token::Word(*hash)])),
    )
}

/// What a new key signs to adopt itself on the account: `PQAccountRotation(verifier, seed, root)`.
pub fn rotation_digest(chain_id: u64, account: &Address, verifier: &Address, public_key: &PublicKey) -> Hash {
    let (seed, root) = key_words(public_key);
    typed(
        chain_id,
        account,
        keccak(&abi::encode(&[
            Token::Word(keccak(b"PQAccountRotation(address verifier,bytes32 publicKeySeed,bytes32 publicKeyRoot)")),
            Token::Address(*verifier),
            Token::Word(seed),
            Token::Word(root),
        ])),
    )
}

/// The 40-byte message the key signs for a digest.
pub fn message(digest: &Hash) -> Message {
    let mut out = [0u8; MESSAGE_LENGTH];
    out[..32].copy_from_slice(digest);
    out
}

/// An ERC-4337 v0.9 `PackedUserOperation`, with no paymaster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserOperation {
    pub sender: Address,
    pub nonce: Hash,
    pub init_code: Vec<u8>,
    pub call_data: Vec<u8>,
    pub verification_gas: u128,
    pub call_gas: u128,
    pub pre_verification_gas: u128,
    pub max_priority_fee: u128,
    pub max_fee: u128,
    pub signature: Vec<u8>,
}

/// Two 128-bit values in one word, the first high.
fn packed(high: u128, low: u128) -> Hash {
    let mut word = [0u8; 32];
    word[..16].copy_from_slice(&high.to_be_bytes());
    word[16..].copy_from_slice(&low.to_be_bytes());
    word
}

impl UserOperation {
    /// An operation of the account making `call_data`, with `Op.s.sol`'s gas: 400,000 to verify one that creates the
    /// account and 250,000 otherwise, 300,000 for the call, and pre-verification gas for its calldata with room.
    pub fn new(
        sender: Address,
        nonce: Hash,
        init_code: Vec<u8>,
        call_data: Vec<u8>,
        max_priority_fee: u128,
        max_fee: u128,
    ) -> UserOperation {
        let verification_gas = if init_code.is_empty() { 250_000 } else { 400_000 };
        let pre_verification_gas =
            21_000 + 16 * (SIGNATURE_LENGTH + call_data.len() + init_code.len() + 1024) as u128;
        UserOperation {
            sender,
            nonce,
            init_code,
            call_data,
            verification_gas,
            call_gas: 300_000,
            pre_verification_gas,
            max_priority_fee,
            max_fee,
            signature: Vec::new(),
        }
    }

    /// The most the operation can cost the account: every gas limit at the maximum fee.
    pub fn prefund(&self) -> u128 {
        (self.verification_gas + self.call_gas + self.pre_verification_gas) * self.max_fee
    }

    fn token(&self) -> Token {
        Token::Tuple(vec![
            Token::Address(self.sender),
            Token::Word(self.nonce),
            Token::Bytes(self.init_code.clone()),
            Token::Bytes(self.call_data.clone()),
            Token::Word(packed(self.verification_gas, self.call_gas)),
            Token::Uint(self.pre_verification_gas),
            Token::Word(packed(self.max_priority_fee, self.max_fee)),
            Token::Bytes(Vec::new()),
            Token::Bytes(self.signature.clone()),
        ])
    }

    /// The EntryPoint v0.9's hash of the operation: EIP-712, under the domain `ERC4337`, version `1`.
    pub fn hash(&self, chain_id: u64) -> Hash {
        let struct_hash = keccak(&abi::encode(&[
            Token::Word(keccak(
                b"PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 \
                  accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)",
            )),
            Token::Address(self.sender),
            Token::Word(self.nonce),
            Token::Word(keccak(&self.init_code)),
            Token::Word(keccak(&self.call_data)),
            Token::Word(packed(self.verification_gas, self.call_gas)),
            Token::Uint(self.pre_verification_gas),
            Token::Word(packed(self.max_priority_fee, self.max_fee)),
            Token::Word(keccak(&[])),
        ]));
        let domain = keccak(&abi::encode(&[
            Token::Word(keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
            Token::Word(keccak(b"ERC4337")),
            Token::Word(keccak(b"1")),
            Token::Uint(chain_id.into()),
            Token::Address(ENTRY_POINT),
        ]));
        let mut preimage = vec![0x19, 0x01];
        preimage.extend_from_slice(&domain);
        preimage.extend_from_slice(&struct_hash);
        keccak(&preimage)
    }
}

/// `handleOps(ops, beneficiary)`.
pub fn handle_ops(ops: &[UserOperation], beneficiary: &Address) -> Vec<u8> {
    abi::call(
        "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)",
        &[Token::Array(ops.iter().map(UserOperation::token).collect()), Token::Address(*beneficiary)],
    )
}

/// An operation's call that also pays the relay chain's next address: `Op.s.sol`'s `_funding`. An empty call becomes
/// `execute(next, fund, "")`; any other becomes a batch of itself, as a call of the account on itself, and the payment.
pub fn with_funding(account: &Address, call_data: Vec<u8>, next: &Address, fund: u128) -> Vec<u8> {
    let payment = Call { target: *next, value: fund, data: Vec::new() };
    if call_data.is_empty() {
        return execute(&payment);
    }
    execute_batch(&[Call { target: *account, value: 0, data: call_data }, payment])
}

/// A 192-bit EntryPoint nonce key and a sequence, as the operation's nonce word.
pub fn nonce_word(nonce: u128) -> Hash {
    word_of(nonce)
}

/// An address from hex, for the vectors and the shells.
pub fn parse_address(text: &str) -> Result<Address> {
    unhex_fixed(text)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::eth::{hex, unhex};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors.json")).unwrap()
    }

    fn text(v: &Value, name: &str) -> String {
        v[name].as_str().unwrap().to_string()
    }

    fn bytes(v: &Value, name: &str) -> Vec<u8> {
        unhex(&text(v, name)).unwrap()
    }

    fn word(v: &Value, name: &str) -> Hash {
        unhex_fixed(&text(v, name)).unwrap()
    }

    const TO: &str = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
    const NEXT: &str = "0x4D9401E9be3e06016B4B06FFF93d16f7410a193A";

    #[test]
    fn the_implementation_is_the_factorys_first_creation() {
        assert_eq!(implementation(), parse_address("0x9CB08aed3E8382a79f283B5878097A26Af3084aa").unwrap());
    }

    #[test]
    fn the_account_and_its_creation() {
        let v = vectors();
        let public_key: PublicKey = unhex_fixed(&text(&v, "publicKey")).unwrap();
        let sender = account_address(&VERIFIER, &public_key);
        assert_eq!(sender, unhex_fixed::<20>(&text(&v, "sender")).unwrap());
        assert_eq!(init_code(&VERIFIER, &public_key), bytes(&v, "initCode"));
    }

    #[test]
    fn the_operation_and_its_hash() {
        let v = vectors();
        let chain_id = v["chainId"].as_u64().unwrap();
        let public_key: PublicKey = unhex_fixed(&text(&v, "publicKey")).unwrap();
        let sender = account_address(&VERIFIER, &public_key);
        let to = parse_address(TO).unwrap();
        let next = parse_address(NEXT).unwrap();
        let fund = 10_000_000_000_000_000;
        let inner = execute(&Call { target: to, value: fund, data: Vec::new() });
        assert_eq!(inner, bytes(&v, "inner"));
        let call_data = with_funding(&sender, inner.clone(), &next, fund);
        assert_eq!(call_data, bytes(&v, "callData"));
        assert_eq!(unpack(&sender, &call_data).unwrap(), vec![
            Call { target: sender, value: 0, data: inner },
            Call { target: next, value: fund, data: Vec::new() },
        ]);
        let mut op = UserOperation {
            sender,
            nonce: [0; 32],
            init_code: init_code(&VERIFIER, &public_key),
            call_data,
            verification_gas: 400_000,
            call_gas: 300_000,
            pre_verification_gas: 123_456,
            max_priority_fee: 100_000_000,
            max_fee: 2_100_000_000,
            signature: Vec::new(),
        };
        assert_eq!(hex(&op.hash(chain_id)), text(&v, "opHash"));
        op.signature = vec![1, 2];
        let account = unhex_fixed::<20>(&text(&v, "account")).unwrap();
        assert_eq!(handle_ops(&[op], &account), bytes(&v, "handleOps"));
    }

    #[test]
    fn the_accounts_digests() {
        let v = vectors();
        let chain_id = v["chainId"].as_u64().unwrap();
        let account = unhex_fixed::<20>(&text(&v, "account")).unwrap();
        let public_key: PublicKey = unhex_fixed(&text(&v, "publicKey")).unwrap();
        let to = parse_address(TO).unwrap();
        let next = parse_address(NEXT).unwrap();
        let fund = 10_000_000_000_000_000;
        let calls = vec![
            Call { target: to, value: fund, data: Vec::new() },
            Call { target: account, value: 0, data: vec![0xde, 0xad, 0xbe, 0xef] },
            Call { target: next, value: fund, data: Vec::new() },
        ];
        assert_eq!(hex(&domain_separator(chain_id, &account)), text(&v, "domainSeparator"));
        assert_eq!(direct_digest(chain_id, &account, &calls, 7, &next), word(&v, "directDigest"));
        assert_eq!(execute_signed(&calls, &next, &[10, 11, 12]), bytes(&v, "executeSigned"));
        assert_eq!(message_digest(chain_id, &account, &[0xab; 32]), word(&v, "messageDigest"));
        assert_eq!(rotation_digest(chain_id, &account, &VERIFIER, &public_key), word(&v, "rotationDigest"));
        assert_eq!(rotate(&VERIFIER, &public_key, &[10, 11, 12]), bytes(&v, "rotate"));
        // A batch unpacks to its calls; anything else is a call of the account on itself.
        assert_eq!(unpack(&account, &execute_batch(&calls)).unwrap(), calls);
        assert_eq!(unpack(&account, &[1, 2, 3, 4, 5]).unwrap(), vec![Call {
            target: account,
            value: 0,
            data: vec![1, 2, 3, 4, 5]
        }]);
        assert!(unpack(&account, &[]).unwrap().is_empty());
    }

    #[test]
    fn creation_gas_follows_the_script() {
        let op = UserOperation::new([1; 20], [0; 32], vec![0; 88], vec![0; 100], 1, 10);
        assert_eq!(op.verification_gas, 400_000);
        assert_eq!(op.pre_verification_gas, 21_000 + 16 * (SIGNATURE_LENGTH as u128 + 100 + 88 + 1024));
        assert_eq!(op.prefund(), (400_000 + 300_000 + op.pre_verification_gas) * 10);
        assert_eq!(UserOperation::new([1; 20], [0; 32], vec![], vec![], 1, 10).verification_gas, 250_000);
    }

    #[test]
    fn a_truncated_batch_is_refused() {
        let batch = execute_batch(&[Call { target: [1; 20], value: 1, data: vec![1; 40] }]);
        assert!(unpack(&[2; 20], &batch[..batch.len() - 40]).is_err());
    }
}
