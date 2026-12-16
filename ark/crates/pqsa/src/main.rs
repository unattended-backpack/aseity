//! `pqsa`: the signer of a post-quantum smart account.
//!
//! The account is driven by leanSPHINCS signatures over ERC-4337 user operation hashes. This binary holds the one
//! secret, a 32-byte leanSPHINCS `SK.seed`, in a file only its owner may read, and never takes it on the command
//! line nor prints it. A leanSPHINCS message is 40 bytes; the account signs a 32-byte digest followed by eight zero
//! bytes, and this binary signs whatever 40 bytes it is given.
//!
//! ```text
//! pqsa keygen  <key-file>                 make a secret, print its public key
//! pqsa pubkey  <key-file>                 print the public key of a secret
//! pqsa sign    <key-file> <0x40-bytes>    print the signature of a 40-byte message
//! pqsa verify  <0xpublic-key> <0xmessage> <0xsignature>
//! pqsa vectors <tests-dir> <out-file>     write the verifier's test vectors as JSON
//! ```

mod vectors;

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, Message, PUB_KEY_SIZE, SIG_SIZE, SecretKey};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["keygen", path] => keygen(Path::new(path)),
        ["pubkey", path] => read_secret(Path::new(path)).map(|sk| println!("{}", public_key_hex(&sk))),
        ["sign", path, message] => sign(Path::new(path), message),
        ["verify", pk, message, signature] => verify(pk, message, signature),
        ["vectors", tests, out] => vectors::write(Path::new(tests), Path::new(out)),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pqsa: {error}");
            ExitCode::FAILURE
        }
    }
}

const USAGE: &str = "usage:
  pqsa keygen  <key-file>
  pqsa pubkey  <key-file>
  pqsa sign    <key-file> <0x40-byte-message>
  pqsa verify  <0xpublic-key> <0xmessage> <0xsignature>
  pqsa vectors <tests-dir> <out-file>";

type Result<T> = std::result::Result<T, String>;

/// Draws a secret from the operating system, writes it to a new file only its owner may read, and prints the public
/// key. Refuses to replace a file that exists.
fn keygen(path: &Path) -> Result<()> {
    let mut secret: SecretKey = [0; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut secret))
        .map_err(|e| format!("reading /dev/urandom: {e}"))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("creating {}: {e}", path.display()))?;
    file.write_all(hex(&secret).as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    println!("{}", public_key_hex(&secret));
    Ok(())
}

/// Reads a secret, refusing a file that anyone but its owner may read.
fn read_secret(path: &Path) -> Result<SecretKey> {
    let meta = fs::metadata(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} is readable by others; chmod 600 it", path.display()));
    }
    let text = fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    unhex::<32>(text.trim()).map_err(|_| format!("{} does not hold a 32-byte hex secret", path.display()))
}

fn public_key_hex(secret: &SecretKey) -> String {
    hex(&lean_sphincs::key_gen(secret).to_bytes())
}

fn sign(path: &Path, message: &str) -> Result<()> {
    let secret = read_secret(path)?;
    let message: Message = unhex::<MESSAGE_LEN>(message)?;
    println!("{}", hex(&lean_sphincs::sign(&secret, &message).to_bytes()));
    Ok(())
}

fn verify(pk: &str, message: &str, signature: &str) -> Result<()> {
    let pk = LeanSphincsPublicKey::from_bytes(&unhex::<PUB_KEY_SIZE>(pk)?);
    let message: Message = unhex::<MESSAGE_LEN>(message)?;
    let signature = LeanSphincsSignature::from_bytes(&unhex::<SIG_SIZE>(signature)?);
    if lean_sphincs::verify(&pk, &message, &signature) {
        println!("valid");
        Ok(())
    } else {
        Err("invalid signature".into())
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn unhex_vec(text: &str) -> Result<Vec<u8>> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.len() % 2 != 0 {
        return Err(format!("odd-length hex: {text:.20}"));
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).map_err(|_| format!("not hex: {text:.20}")))
        .collect()
}

pub(crate) fn unhex<const L: usize>(text: &str) -> Result<[u8; L]> {
    let bytes = unhex_vec(text)?;
    let len = bytes.len();
    bytes.try_into().map_err(|_| format!("expected {L} bytes, got {len}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pqsa-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("pq.key")
    }

    #[test]
    fn hex_round_trip() {
        let bytes = [0x00, 0x01, 0xab, 0xff];
        assert_eq!(hex(&bytes), "0x0001abff");
        assert_eq!(unhex_vec("0x0001abff").unwrap(), bytes);
        assert_eq!(unhex::<4>("0001ABFF").unwrap(), bytes);
        assert!(unhex::<4>("0x0001ab").is_err());
        assert!(unhex_vec("0x123").is_err());
        assert!(unhex_vec("0xzz").is_err());
    }

    /// A new secret is readable by its owner alone, and never replaced.
    #[test]
    fn keygen_writes_private_file_once() {
        let path = scratch("keygen");
        keygen(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let first = fs::read_to_string(&path).unwrap();
        assert!(keygen(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), first);
        read_secret(&path).unwrap();
    }

    /// A secret anyone else may read is refused.
    #[test]
    fn read_secret_refuses_open_file() {
        let path = scratch("open");
        keygen(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_secret(&path).unwrap_err().contains("readable by others"));
    }

    /// What `sign` makes, the reference verifies, and only for its message.
    #[test]
    fn sign_verify_round_trip() {
        let path = scratch("round");
        keygen(&path).unwrap();
        let secret = read_secret(&path).unwrap();
        let pk = lean_sphincs::key_gen(&secret);
        let message = [7u8; MESSAGE_LEN];
        let signature = lean_sphincs::sign(&secret, &message);
        assert_eq!(signature.to_bytes().len(), SIG_SIZE);
        assert!(lean_sphincs::verify(&pk, &message, &signature));
        assert!(!lean_sphincs::verify(&pk, &[8u8; MESSAGE_LEN], &signature));
        let text = (hex(&pk.to_bytes()), hex(&message), hex(&signature.to_bytes()));
        verify(&text.0, &text.1, &text.2).unwrap();
        assert!(verify(&text.0, &hex(&[8u8; MESSAGE_LEN]), &text.2).is_err());
        assert!(verify(&text.0, &hex(&[7u8; 32]), &text.2).is_err());
    }
}
