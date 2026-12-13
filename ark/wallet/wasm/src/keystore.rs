//! The keystore: secrets sealed under a password, with nothing an attacker with a quantum computer can open faster
//! than by guessing the password. Argon2id stretches the password into a 256-bit key; XChaCha20-Poly1305 seals under
//! it. Both are symmetric: Grover's search at best halves a key's bits, and 128 bits remain. No public-key step is
//! anywhere in it.
//!
//! A sealed file is JSON: the format's version, the KDF and its parameters and salt, the nonce, and the ciphertext.
//! The header is the AEAD's associated data, so a file whose parameters were lowered, or changed at all, does not
//! open. Parameters are read from the file, so a file sealed with stronger ones opens; those below `MINIMUM` or above
//! `MAXIMUM` are refused before any work is done. Randomness, the salt and the nonce, comes from the caller.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use ark_core::Result;
use ark_core::eth::{hex, unhex};

/// Argon2id's cost: memory in KiB, passes, and lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub memory: u32,
    pub passes: u32,
    pub lanes: u32,
}

/// What Ark seals with: 256 MiB, three passes, one lane; about half a second in a browser.
pub const DEFAULT: Cost = Cost { memory: 256 * 1024, passes: 3, lanes: 1 };
/// The least a file may ask: OWASP's floor for Argon2id, 19 MiB and two passes.
pub const MINIMUM: Cost = Cost { memory: 19 * 1024, passes: 2, lanes: 1 };
/// The most a file may ask, so that a file cannot make the browser work without end: 2 GiB, ten passes, eight lanes.
pub const MAXIMUM: Cost = Cost { memory: 2 * 1024 * 1024, passes: 10, lanes: 8 };

const VERSION: u64 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

/// A sealed file's header: everything but the nonce and the ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub cost: Cost,
    pub salt: [u8; SALT_LEN],
}

impl Header {
    pub fn new(cost: Cost, salt: &[u8]) -> Result<Header> {
        check(cost)?;
        let salt = salt.try_into().map_err(|_| format!("a salt must be {SALT_LEN} bytes"))?;
        Ok(Header { cost, salt })
    }

    /// The associated data: one canonical line, independent of the JSON's spacing and key order.
    fn associated(&self) -> Vec<u8> {
        format!(
            "ark-keystore {VERSION} argon2id-v19 m={} t={} p={} salt={} xchacha20poly1305",
            self.cost.memory,
            self.cost.passes,
            self.cost.lanes,
            hex(&self.salt)
        )
        .into_bytes()
    }

    fn json(&self) -> Value {
        json!({
            "name": "argon2id",
            "version": 19,
            "memory": self.cost.memory,
            "passes": self.cost.passes,
            "lanes": self.cost.lanes,
            "salt": hex(&self.salt),
        })
    }
}

fn check(cost: Cost) -> Result<()> {
    let within = |v: u32, lo: u32, hi: u32| v >= lo && v <= hi;
    if !within(cost.memory, MINIMUM.memory, MAXIMUM.memory)
        || !within(cost.passes, MINIMUM.passes, MAXIMUM.passes)
        || !within(cost.lanes, MINIMUM.lanes, MAXIMUM.lanes)
    {
        return Err(format!(
            "the keystore asks Argon2id for {} KiB, {} passes and {} lanes, outside what Ark accepts",
            cost.memory, cost.passes, cost.lanes
        ));
    }
    Ok(())
}

/// The 256-bit key a password and a header give.
pub fn derive(password: &[u8], header: &Header) -> Result<Zeroizing<[u8; 32]>> {
    let Cost { memory, passes, lanes } = header.cost;
    let params = Params::new(memory, passes, lanes, Some(32)).map_err(|e| format!("Argon2id's parameters: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, &header.salt, key.as_mut())
        .map_err(|e| format!("Argon2id: {e}"))?;
    Ok(key)
}

/// Seals a plaintext under a derived key, with a fresh nonce from the caller.
pub fn seal(key: &[u8; 32], header: &Header, nonce: &[u8], plaintext: &[u8]) -> Result<String> {
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| format!("a nonce must be {NONCE_LEN} bytes"))?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let aad = header.associated();
    let ciphertext = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &aad })
        .map_err(|_| "sealing failed".to_string())?;
    Ok(json!({
        "ark": "keystore",
        "version": VERSION,
        "kdf": header.json(),
        "cipher": "xchacha20poly1305",
        "nonce": hex(&nonce),
        "ciphertext": hex(&ciphertext),
    })
    .to_string())
}

fn field<'v>(value: &'v Value, name: &str) -> Result<&'v Value> {
    value.get(name).ok_or_else(|| format!("this is not an Ark keystore: it has no {name}"))
}

fn number(value: &Value, name: &str) -> Result<u32> {
    field(value, name)?
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("the keystore's {name} is not a number"))
}

/// A sealed file's header, checked: its format, its KDF, and its cost within bounds.
pub fn header(sealed: &str) -> Result<Header> {
    let file: Value = serde_json::from_str(sealed).map_err(|_| "this is not an Ark keystore: it is not JSON")?;
    if field(&file, "ark")? != "keystore" || field(&file, "cipher")? != "xchacha20poly1305" {
        return Err("this is not an Ark keystore".into());
    }
    if field(&file, "version")?.as_u64() != Some(VERSION) {
        return Err("this keystore is of a version this Ark does not read".into());
    }
    let kdf = field(&file, "kdf")?;
    if field(kdf, "name")? != "argon2id" || field(kdf, "version")?.as_u64() != Some(19) {
        return Err("this keystore uses a KDF this Ark does not read".into());
    }
    let salt = unhex(field(kdf, "salt")?.as_str().unwrap_or_default())?;
    Header::new(
        Cost { memory: number(kdf, "memory")?, passes: number(kdf, "passes")?, lanes: number(kdf, "lanes")? },
        &salt,
    )
}

/// Opens a sealed file under a derived key. A wrong password and a changed byte fail alike.
pub fn open(key: &[u8; 32], sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
    let header = header(sealed)?;
    let file: Value = serde_json::from_str(sealed).map_err(|_| "this is not an Ark keystore")?;
    let nonce: [u8; NONCE_LEN] = unhex(field(&file, "nonce")?.as_str().unwrap_or_default())?
        .try_into()
        .map_err(|_| "the keystore's nonce is malformed".to_string())?;
    let ciphertext = unhex(field(&file, "ciphertext")?.as_str().unwrap_or_default())?;
    let aad = header.associated();
    XChaCha20Poly1305::new(key.into())
        .decrypt(&XNonce::from(nonce), Payload { msg: &ciphertext, aad: &aad })
        .map(Zeroizing::new)
        .map_err(|_| "the password is wrong, or the keystore was changed".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIGHT: Cost = MINIMUM;

    fn sealed(password: &[u8], cost: Cost, plaintext: &[u8]) -> String {
        let header = Header::new(cost, &[3; SALT_LEN]).unwrap();
        seal(&derive(password, &header).unwrap(), &header, &[9; NONCE_LEN], plaintext).unwrap()
    }

    fn unseal(password: &[u8], file: &str) -> Result<Vec<u8>> {
        let key = derive(password, &header(file)?)?;
        open(&key, file).map(|p| p.to_vec())
    }

    #[test]
    fn opens_with_its_password_only() {
        let file = sealed(b"correct horse", LIGHT, b"the secrets");
        assert_eq!(unseal(b"correct horse", &file).unwrap(), b"the secrets");
        assert!(unseal(b"correct horsf", &file).unwrap_err().contains("wrong"));
    }

    #[test]
    fn a_changed_byte_does_not_open() {
        let file = sealed(b"pw", LIGHT, b"the secrets");
        let value: Value = serde_json::from_str(&file).unwrap();
        for name in ["nonce", "ciphertext"] {
            let mut changed = value.clone();
            let text = changed[name].as_str().unwrap().to_string();
            let flipped = if text.ends_with('0') { "1" } else { "0" };
            changed[name] = Value::String(format!("{}{flipped}", &text[..text.len() - 1]));
            assert!(unseal(b"pw", &changed.to_string()).is_err(), "{name}");
        }
        let mut salted = value.clone();
        salted["kdf"]["salt"] = Value::String(hex(&[4; SALT_LEN]));
        assert!(unseal(b"pw", &salted.to_string()).unwrap_err().contains("wrong"));
    }

    #[test]
    fn its_parameters_are_bound_and_bounded() {
        // Stronger parameters open, read from the file.
        let stronger = Cost { memory: LIGHT.memory * 2, passes: 3, lanes: 2 };
        let file = sealed(b"pw", stronger, b"s");
        assert_eq!(header(&file).unwrap().cost, stronger);
        assert_eq!(unseal(b"pw", &file).unwrap(), b"s");
        // Lowering them in the file, even to what is still accepted, breaks the seal.
        let mut lowered: Value = serde_json::from_str(&file).unwrap();
        lowered["kdf"]["passes"] = json!(2);
        assert!(unseal(b"pw", &lowered.to_string()).unwrap_err().contains("wrong"));
        // Out of bounds, refused before any work.
        lowered["kdf"]["memory"] = json!(1024);
        assert!(unseal(b"pw", &lowered.to_string()).unwrap_err().contains("outside"));
        lowered["kdf"]["memory"] = json!(u32::MAX);
        assert!(unseal(b"pw", &lowered.to_string()).unwrap_err().contains("outside"));
        assert!(Header::new(DEFAULT, &[0; SALT_LEN]).is_ok());
    }

    #[test]
    fn other_files_are_refused() {
        assert!(header("{}").unwrap_err().contains("not an Ark keystore"));
        assert!(header("not json").is_err());
        let mut file: Value = serde_json::from_str(&sealed(b"pw", LIGHT, b"s")).unwrap();
        file["version"] = json!(2);
        assert!(header(&file.to_string()).unwrap_err().contains("version"));
    }
}
