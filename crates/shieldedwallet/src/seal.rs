//! Notes encrypted to their owners: ML-KEM-768 (FIPS 203) to agree a key, Keccak to encrypt and authenticate with
//! it.
//!
//! A wallet's encryption keys follow from its spending key, so the spending key alone recovers every note it was
//! ever sent. An address is the owner (the hash of the spending key) and the ML-KEM encapsulation key.
//!
//! A note's ciphertext ([`shielded::NOTE_CIPHERTEXT`] bytes) is an encapsulation to the owner's key (1088 bytes),
//! then the note's value as a cell and its `rcm`, XORed with a Keccak stream of the shared key (48 bytes), then a tag:
//! the first sixteen bytes of the Keccak hash of the shared key, the encapsulation and the encrypted bytes. The key is
//! fresh for every note, so the stream is never used twice. A ciphertext that does not open under a wallet's key
//! (the tag fails) is someone else's note.

use ml_kem::{B32, Decapsulate, KeyExport, MlKem768, Seed};
use shielded::{Address, Ciphertext, NOTE_CIPHERTEXT, SpendingKey, Word};

type DecapsulationKey = ml_kem::DecapsulationKey<MlKem768>;
type EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;

/// The bytes of an ML-KEM-768 encapsulation key, and of an encapsulation.
pub const KEY_BYTES: usize = 1184;
const KEM_BYTES: usize = 1088;
const SECRET_BYTES: usize = 48;
/// The bytes of an address: the owner, then the encapsulation key.
pub const ADDRESS_BYTES: usize = 32 + KEY_BYTES;
/// How an address is written: this prefix, then its bytes in hex.
pub const ADDRESS_PREFIX: &str = "shld";

fn keccak(parts: &[&[u8]]) -> Word {
    keccak256::hash(&parts.concat())
}

/// The wallet's decapsulation key, from its spending key.
fn decapsulation_key(key: &SpendingKey) -> DecapsulationKey {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&keccak(&[key, b"shld/kem/d"]));
    seed[32..].copy_from_slice(&keccak(&[key, b"shld/kem/z"]));
    DecapsulationKey::from_seed(Seed::from(seed))
}

/// Where a note goes: its owner, and the key its ciphertext is sealed to.
#[derive(Clone)]
pub struct Recipient {
    pub owner: Address,
    key: EncapsulationKey,
}

impl Recipient {
    /// The address of the wallet whose spending key is `key`.
    pub fn of(key: &SpendingKey) -> Self {
        Self { owner: shielded::address(key), key: decapsulation_key(key).encapsulation_key().clone() }
    }

    /// The address as it is written.
    pub fn text(&self) -> String {
        let mut bytes = self.owner.to_vec();
        bytes.extend_from_slice(self.key.to_bytes().as_slice());
        format!("{ADDRESS_PREFIX}{}", crate::hex(&bytes))
    }

    /// An address as it is written.
    pub fn parse(text: &str) -> Result<Self, String> {
        let digits = text.trim().strip_prefix(ADDRESS_PREFIX).ok_or("an address starts with shld")?;
        let bytes = crate::unhex(digits)?;
        if bytes.len() != ADDRESS_BYTES {
            return Err(format!("an address is {ADDRESS_BYTES} bytes, not {}", bytes.len()));
        }
        let owner: Address = bytes[..32].try_into().unwrap();
        let key = ml_kem::Key::<EncapsulationKey>::try_from(&bytes[32..]).map_err(|_| "no encapsulation key")?;
        let key = EncapsulationKey::new(&key).map_err(|_| "the address holds no ML-KEM-768 key")?;
        Ok(Self { owner, key })
    }

    /// Seal a note of `value` hidden by `rcm` to this recipient, with fresh randomness `m`.
    pub fn seal(&self, value: u32, rcm: &Word, m: [u8; 32]) -> Ciphertext {
        let (encapsulation, shared) = self.key.encapsulate_deterministic(&B32::from(m));
        let mut out = [0u8; NOTE_CIPHERTEXT];
        out[..KEM_BYTES].copy_from_slice(encapsulation.as_slice());
        let mut secret = coins::cell(value.into()).to_vec();
        secret.extend_from_slice(rcm);
        for (byte, k) in secret.iter_mut().zip(stream(shared.as_slice())) {
            *byte ^= k;
        }
        out[KEM_BYTES..KEM_BYTES + SECRET_BYTES].copy_from_slice(&secret);
        let tag = tag(shared.as_slice(), &out[..KEM_BYTES + SECRET_BYTES]);
        out[KEM_BYTES + SECRET_BYTES..].copy_from_slice(&tag[..16]);
        out
    }
}

/// The Keccak stream a shared key encrypts with: enough for the secret.
fn stream(shared: &[u8]) -> Vec<u8> {
    [0u8, 1].iter().flat_map(|block| keccak(&[shared, b"shld/enc", &[*block]])).collect()
}

fn tag(shared: &[u8], sealed: &[u8]) -> Word {
    keccak(&[shared, b"shld/mac", sealed])
}

/// What a wallet holds to open the notes sealed to it.
pub struct Opener(DecapsulationKey);

impl Opener {
    pub fn of(key: &SpendingKey) -> Self {
        Self(decapsulation_key(key))
    }

    /// The value and `rcm` of a note sealed to this wallet, or `None` for a ciphertext that is not.
    pub fn open(&self, ciphertext: &Ciphertext) -> Option<(u32, Word)> {
        let encapsulation = ml_kem::Ciphertext::<MlKem768>::try_from(&ciphertext[..KEM_BYTES]).ok()?;
        let shared = self.0.decapsulate(&encapsulation);
        let expected = tag(shared.as_slice(), &ciphertext[..KEM_BYTES + SECRET_BYTES]);
        if expected[..16] != ciphertext[KEM_BYTES + SECRET_BYTES..] {
            return None;
        }
        let mut secret = ciphertext[KEM_BYTES..KEM_BYTES + SECRET_BYTES].to_vec();
        for (byte, k) in secret.iter_mut().zip(stream(shared.as_slice())) {
            *byte ^= k;
        }
        if secret[4..16].iter().any(|b| *b != 0) {
            return None;
        }
        let value = u32::from_le_bytes(secret[..4].try_into().unwrap());
        Some((value, secret[16..].try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_opens_for_its_owner_alone() {
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let to_bob = Recipient::of(&bob);
        let sealed = to_bob.seal(30, &[9; 32], [5; 32]);
        assert_eq!(Opener::of(&bob).open(&sealed), Some((30, [9; 32])));
        assert_eq!(Opener::of(&alice).open(&sealed), None);
        // A byte changed anywhere and the note does not open.
        for at in [0, 700, KEM_BYTES, KEM_BYTES + 20, NOTE_CIPHERTEXT - 1] {
            let mut bad = sealed;
            bad[at] ^= 1;
            assert_eq!(Opener::of(&bob).open(&bad), None, "byte {at}");
        }
        // The address survives being written and read.
        let back = Recipient::parse(&to_bob.text()).unwrap();
        assert_eq!(back.owner, shielded::address(&bob));
        assert_eq!(Opener::of(&bob).open(&back.seal(7, &[3; 32], [6; 32])), Some((7, [3; 32])));
        assert_eq!(to_bob.text().len(), ADDRESS_PREFIX.len() + 2 * ADDRESS_BYTES);
    }
}
