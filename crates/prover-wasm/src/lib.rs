//! The client's prover as a WebAssembly library: the loader in `web/prover` calls it by name with bytes and takes
//! bytes back. Built twice by `make prover`: for `wasm32-wasip1-threads` (a cross-origin-isolated host, the prover's
//! pool on workers over one shared memory) and for `wasm32-wasip1` (one thread, for a host without shared memory,
//! such as a Firefox extension).
//!
//! The interface, in the module's linear memory:
//!
//! - `pcs_alloc(len) -> ptr` and `pcs_free(ptr, len)`: buffers the host writes a call's name and input into;
//! - `pcs_call(name, name_len, input, input_len) -> status`: 0 when the call answered, 1 when it refused;
//! - `pcs_result_ptr()` and `pcs_result_len()`: the answer, or the refusal's reason in UTF-8, valid until the next
//!   call.
//!
//! A panic traps (the targets abort): the host discards the instance and starts another.
//!
//! The calls:
//!
//! - `identity`: JSON, `{"interface": 1, "apps": {"shielded": "0x.."}}`, the ids of the apps this module proves
//!   for. A proof is made for an app id, and an operator refuses a proof of another; the host compares these with
//!   the machines' before proving.
//! - `prepare`: builds every app this module proves for (once a module's life), so the first proof pays no setup.
//! - `selftest`: proves one fixed shielded transaction under fresh randomness and verifies it; answers the proof's
//!   bytes. It stands in for the calls a kind's client brings.
//! - `panic`: traps, for the loader's own test that a crashed instance is replaced.

use std::sync::Mutex;

/// The version of this interface, in `identity`.
const INTERFACE: u32 = 1;

/// The last call's answer or refusal.
static RESULT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// A buffer of `len` bytes for the host to write into, freed by [`pcs_free`].
#[unsafe(no_mangle)]
pub extern "C" fn pcs_alloc(len: usize) -> *mut u8 {
    let mut buffer = std::mem::ManuallyDrop::new(Vec::<u8>::with_capacity(len.max(1)));
    buffer.as_mut_ptr()
}

/// Frees a buffer [`pcs_alloc`] gave for `len` bytes.
///
/// # Safety
/// `ptr` and `len` must be a pair [`pcs_alloc`] returned and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pcs_free(ptr: *mut u8, len: usize) {
    // SAFETY: the caller hands back a buffer of capacity `len.max(1)` from `pcs_alloc`.
    drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
}

/// Runs the call `name` on `input`: 0 if it answered, 1 if it refused. Either way the result holds the bytes.
///
/// # Safety
/// The two pointers must address `name_len` and `input_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pcs_call(name: *const u8, name_len: usize, input: *const u8, input_len: usize) -> u32 {
    // SAFETY: the caller vouches for both ranges.
    let (name, input) = unsafe {
        (std::slice::from_raw_parts(name, name_len), std::slice::from_raw_parts(input, input_len))
    };
    let (status, bytes) = match call(name, input) {
        Ok(answer) => (0, answer),
        Err(reason) => (1, reason.into_bytes()),
    };
    *RESULT.lock().unwrap_or_else(|e| e.into_inner()) = bytes;
    status
}

/// Where the last call's bytes start.
#[unsafe(no_mangle)]
pub extern "C" fn pcs_result_ptr() -> *const u8 {
    RESULT.lock().unwrap_or_else(|e| e.into_inner()).as_ptr()
}

/// How many bytes the last call left.
#[unsafe(no_mangle)]
pub extern "C" fn pcs_result_len() -> usize {
    RESULT.lock().unwrap_or_else(|e| e.into_inner()).len()
}

/// The calls by name, natively callable for tests.
pub fn call(name: &[u8], input: &[u8]) -> Result<Vec<u8>, String> {
    match name {
        b"identity" => Ok(identity().into_bytes()),
        b"prepare" => {
            let _ = shieldedapp::app();
            Ok(Vec::new())
        }
        b"selftest" => selftest(input),
        b"panic" => panic!("asked to panic"),
        other => Err(format!("no call named {:?}", String::from_utf8_lossy(other))),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn identity() -> String {
    serde_json::json!({
        "interface": INTERFACE,
        "apps": { "shielded": format!("0x{}", hex(&shieldedapp::app().id())) },
    })
    .to_string()
}

/// One fixed transaction proven under fresh randomness: two dummy spends and two outputs of no value, the full
/// two-in, two-out statement a payment proves (the shielded machine mints nothing; wei comes in through its vault).
/// `input` is ignored.
fn selftest(_input: &[u8]) -> Result<Vec<u8>, String> {
    use shielded::{Ledger, Spend, Transaction};
    let word = |n: u8| [n; 32];
    let key = word(1);
    let tx = Transaction::new(
        Ledger::default().root(),
        [Spend::dummy(key, word(11)), Spend::dummy(key, word(12))],
        [shieldedapp::output_for(&key, 0, word(10)), shieldedapp::output_for(&key, 0, word(13))],
        shielded::Sealed { note: [10; shielded::NOTE_CIPHERTEXT], change: [10; shielded::CHANGE_CIPHERTEXT] },
    );
    let proof =
        shieldedapp::prove_transaction(&tx, &[7; 32], &mut rand::rng()).map_err(|e| format!("not provable: {e:?}"))?;
    if !proof.verify() {
        return Err("the proof made does not verify".into());
    }
    Ok(proof.proof.proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_names_the_shielded_app() {
        let id: serde_json::Value = serde_json::from_slice(&call(b"identity", &[]).unwrap()).unwrap();
        assert_eq!(id["interface"], INTERFACE);
        assert_eq!(id["apps"]["shielded"], format!("0x{}", hex(&shieldedapp::app().id())));
    }

    #[test]
    fn selftest_proves_and_unknown_calls_refuse() {
        assert!(call(b"selftest", &[]).unwrap().len() > 100_000);
        assert!(call(b"nothing", &[]).unwrap_err().contains("nothing"));
    }

    #[test]
    fn the_interface_round_trips_through_memory() {
        let (name, input) = (b"identity", b"");
        // SAFETY: both slices are live for the call.
        let status = unsafe { pcs_call(name.as_ptr(), name.len(), input.as_ptr(), 0) };
        assert_eq!(status, 0);
        // SAFETY: the result is valid until the next call, and none runs between.
        let answer = unsafe { std::slice::from_raw_parts(pcs_result_ptr(), pcs_result_len()) };
        assert_eq!(answer, identity().as_bytes());
        let p = pcs_alloc(16);
        // SAFETY: the pair pcs_alloc gave.
        unsafe { pcs_free(p, 16) };
    }
}
