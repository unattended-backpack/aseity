//! The relay chain's files: the seed, a file only its owner may read; the index hint beside it, where the search for
//! the head starts; and the pending record beside it, a line for each transaction sent and not yet known to have
//! landed: sender, nonce, price, tip, hash, kind, and when it was sent.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ark_core::Result;
use ark_core::chain::{Chain, Record, Store};
use ark_core::eth::{hex, unhex_fixed};

/// A relay seed's file and the files beside it.
pub struct Seed {
    pub chain: Chain,
    path: PathBuf,
}

impl Seed {
    /// Reads a seed, refusing a file anyone but its owner may read.
    pub fn read(path: &Path) -> Result<Seed> {
        let meta = fs::metadata(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!("others may read {}; chmod 600 it", path.display()));
        }
        let mut text = String::new();
        fs::File::open(path)
            .and_then(|mut file| file.read_to_string(&mut text))
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let secret = unhex_fixed::<32>(text.trim())
            .map_err(|_| format!("{} does not hold a 32-byte hex seed", path.display()))?;
        Ok(Seed { chain: Chain::new(secret), path: path.to_path_buf() })
    }

    /// Makes a seed from the operating system's randomness, in a new file only its owner may read. Refuses to
    /// replace a file, and forgets any index hint a former seed at the path left.
    pub fn create(path: &Path) -> Result<()> {
        let mut secret = [0u8; 32];
        fs::File::open("/dev/urandom")
            .and_then(|mut random| random.read_exact(&mut secret))
            .map_err(|e| format!("reading /dev/urandom: {e}"))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("creating {}: {e}", path.display()))?;
        file.write_all(format!("{}\n", hex(&secret)).as_bytes())
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        let _ = fs::remove_file(sibling(path, "index"));
        Ok(())
    }

    fn pending(&self) -> PathBuf {
        sibling(&self.path, "pending")
    }
}

fn sibling(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    file.write_all(text.as_bytes()).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// A record's line.
fn line(r: &Record) -> String {
    format!("{} {} {} {} {} {} {}\n", hex(&r.from), r.nonce, r.price, r.tip, hex(&r.hash), r.kind, r.sent)
}

/// A line's record; a line of six fields, written before the time was kept, was sent at time 0.
fn parse(line: &str) -> Option<Record> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (fields, sent) = match fields.as_slice() {
        [rest @ .., sent] if rest.len() == 6 => (rest, sent.parse().ok()?),
        rest if rest.len() == 6 => (rest, 0),
        _ => return None,
    };
    let [from, nonce, price, tip, hash, kind] = fields else { return None };
    Some(Record {
        from: unhex_fixed(from).ok()?,
        nonce: nonce.parse().ok()?,
        price: price.parse().ok()?,
        tip: tip.parse().ok()?,
        hash: unhex_fixed(hash).ok()?,
        kind: kind.to_string(),
        sent,
    })
}

impl Store for Seed {
    async fn records(&self) -> Result<Vec<Record>> {
        let path = self.pending();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("reading {}: {e}", path.display())),
        };
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| parse(line).ok_or_else(|| format!("{} holds a malformed line: {line}", path.display())))
            .collect()
    }

    /// Writes the record, or removes its file when it is empty.
    async fn set_records(&self, records: &[Record]) -> Result<()> {
        let path = self.pending();
        if records.is_empty() {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("removing {}: {e}", path.display())),
                _ => Ok(()),
            };
        }
        write_private(&path, &records.iter().map(line).collect::<String>())
    }

    async fn hint(&self) -> Result<u64> {
        Ok(fs::read_to_string(sibling(&self.path, "index"))
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0))
    }

    async fn set_hint(&self, index: u64) -> Result<()> {
        write_private(&sibling(&self.path, "index"), &format!("{index}\n"))
    }

    fn describe(&self) -> String {
        self.pending().display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pollster::block_on;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pqsa-relay-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("relay.seed")
    }

    #[test]
    fn seed_file() {
        let path = scratch("seed");
        Seed::create(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(Seed::create(&path).is_err());
        let seed = Seed::read(&path).unwrap();
        assert_eq!(block_on(seed.hint()).unwrap(), 0);
        block_on(seed.set_hint(7)).unwrap();
        assert_eq!(block_on(seed.hint()).unwrap(), 7);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Seed::read(&path).err().unwrap().contains("chmod 600"));
    }

    #[test]
    fn pending_file() {
        let path = scratch("pending");
        Seed::create(&path).unwrap();
        let seed = Seed::read(&path).unwrap();
        let record = |hash: u8, sent| Record {
            from: [1; 20], nonce: 0, price: 10, tip: 1, hash: [hash; 32], kind: "direct".into(), sent,
        };
        block_on(seed.add(record(1, 1_700_000_000))).unwrap();
        assert_eq!(block_on(seed.records()).unwrap(), vec![record(1, 1_700_000_000)]);
        assert_eq!(fs::metadata(seed.pending()).unwrap().permissions().mode() & 0o777, 0o600);
        // A line of an earlier version, with no time.
        let old = line(&record(2, 0));
        let old = old.trim_end().rsplit_once(' ').unwrap().0.to_string() + "\n";
        fs::write(seed.pending(), old).unwrap();
        assert_eq!(block_on(seed.records()).unwrap(), vec![record(2, 0)]);
        block_on(seed.forget_sender(&[1; 20])).unwrap();
        assert!(!seed.pending().exists());
        fs::write(seed.pending(), "0x01 2\n").unwrap();
        assert!(block_on(seed.records()).err().unwrap().contains("malformed"));
    }
}
