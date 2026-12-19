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
//!
//! A shielded wallet's calls (`crates/shieldedwallet`), each a JSON object in and a JSON object out. Every one takes
//! `key`, the wallet's spending key (32 bytes, hex), which the host keeps and derives; those that change the wallet take
//! its `state` (`null` for a new wallet) and answer the new `state`, which the host keeps before it sends anything the
//! call made. Those that read the machine take `chain`, an operator's `/api/state`, and `machine`, the machine's number;
//! the machine is rebuilt from it and checked against the configuration it claims. Amounts are wei as decimal strings.
//! A spend or a reveal anchors to a root whose batches the hub has decided; with `optimistic: true` it anchors to the
//! newest root before any verdict, which a rejection can take back (decision 17 of `docs/posted-batches.md`).
//!
//! - `shielded.key` `{seed, domain}`: `{key}`, the spending key Ark derives for a machine from its first secret.
//! - `shielded.address` `{key}`: `{address}`, to give a payer.
//! - `shielded.balance` `{key, state, chain, machine}`: the notes found and their standing, the transactions kept and
//!   whether the run holds them, the private payments and whether the escrow holds them, `spendable`, `incoming` (what
//!   the wallet's own transactions not yet in the run give back to it), `ready` (how many notes can be spent now),
//!   `ready_value`, `most` (the most one payment moves now, the two largest notes ready), and `state`.
//! - `shielded.deposit` `{key, state, amount}`: `{state, to: "vault", calldata, value}`, a post to the machine's vault;
//!   the machine makes two notes of it, each about half.
//! - `shielded.send` `{key, state, chain, machine, to, amount}`: `{state, handover}`, the proof made here and the body an
//!   operator's `/api/entry` takes.
//! - `shielded.withdraw` `{key, state, chain, machine, to, amount}`: the same, paying `to`, an L1 account.
//! - `shielded.split` `{key, state, chain, machine, alone?}`: `{state, handover}`, the largest note ready paid to the
//!   wallet itself as two; `handover` null if no note is worth splitting (or, without `alone`, only one is ready).
//! - `shielded.private` `{key, state, chain, machine, to, amount}`: `{state, calldata, value, c}`, the commitment's post.
//! - `shielded.cancels` `{key, state, chain, machine, origin?}`: `{cancels}`, each `{what, index, origin, value,
//!   calldata}`: the escrow's entries under the wallet's private payments, and with `origin` every entry that L1
//!   account posted.
//! - `shielded.reveals` `{key, state, chain, machine}`: `{reveals}`, each `{c, what, body, proof_bytes}` (a reveal,
//!   proven here: the posted entry and its credential's proof, for an operator's pool of entries) or `{what, why}`.
//! - `shielded.revealed` `{key, state, c}`: `{state}`, the payment an operator took the reveal of forgotten. A host
//!   that cannot tell for itself that an operator took it leaves this alone: `shielded.balance` forgets a payment once
//!   a settled message reveals it.
//! - `shielded.forget` `{key, state, chain, machine, id}`: `{state, forgot}`, a kept transaction that can never apply
//!   (its anchor left the run) forgotten; refused for one that may still apply.
//! - `shielded.resubmit` `{key, state, chain, machine}`: `{state, made, again, failed}`: what was made again against
//!   the run, and the bodies of the rest to hand over again.

mod wallet;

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
        b"coins.entry" => coins_entry(input),
        b"coins.key" => coins_key(input),
        b"coins.send" => coins_send(input),
        name if name.starts_with(b"shielded.") => {
            let input: serde_json::Value = serde_json::from_slice(input).map_err(|e| format!("the input is no JSON: {e}"))?;
            wallet::call(&name[b"shielded.".len()..], &input).map(|answer| answer.to_string().into_bytes())
        }
        b"panic" => panic!("asked to panic"),
        other => Err(format!("no call named {:?}", String::from_utf8_lossy(other))),
    }
}

/// A coins transfer as a posted entry, proven here: `{chain, hub, machine, secret, payload}` (hub, secret and
/// payload in hex), answered with `{entry, proof}` as an operator's `entry` frame takes it. The secret is the coin
/// key's; the payload is the transfer's (`transferPayload`).
fn coins_entry(input: &[u8]) -> Result<Vec<u8>, String> {
    let v: serde_json::Value = serde_json::from_slice(input).map_err(|_| "the input is no JSON")?;
    let (place, secret) = coins_place(&v)?;
    coins_proven(&place, &secret, &unhex_field(&v, "payload")?)
}

/// The key of a coin secret on a machine: `{chain, hub, machine, secret}`, answered with `{key}` (hex). A wallet that
/// keeps the secret, such as Ark, gives the page its key so that it can be paid and its coins found.
fn coins_key(input: &[u8]) -> Result<Vec<u8>, String> {
    let v: serde_json::Value = serde_json::from_slice(input).map_err(|_| "the input is no JSON")?;
    let (place, secret) = coins_place(&v)?;
    Ok(serde_json::json!({ "key": format!("0x{}", hex(&coins::public_key(&place, &secret))) }).to_string().into_bytes())
}

/// A transfer or a withdrawal made and proven here from what the wallet approved: `{chain, hub, machine, secret,
/// coins: [a, b], to, amount, withdraw}`, the coins' ids hex (the same twice for one), `to` a key (32 bytes) or for a
/// withdrawal an L1 account (20 bytes), `amount` wei as a decimal string. Answered as `coins.entry` is.
fn coins_send(input: &[u8]) -> Result<Vec<u8>, String> {
    let v: serde_json::Value = serde_json::from_slice(input).map_err(|_| "the input is no JSON")?;
    let (place, secret) = coins_place(&v)?;
    let word = |text: &serde_json::Value, what: &str| -> Result<[u8; 32], String> {
        unhex_text(text.as_str().ok_or(format!("no {what}"))?, what)?.try_into().map_err(|_| format!("{what} is 32 bytes"))
    };
    let spent = [word(&v["coins"][0], "a coin")?, word(&v["coins"][1], "a coin")?];
    let amount = wei_word(v["amount"].as_str().ok_or("no amount")?)?;
    let to = unhex_field(&v, "to")?;
    let transfer = if v["withdraw"].as_bool() == Some(true) {
        coins::Transfer::withdraw(spent, &to.try_into().map_err(|_| "an account is 20 bytes")?, amount)
    } else {
        coins::Transfer::send(spent, to.try_into().map_err(|_| "a key is 32 bytes")?, amount)
    };
    coins_proven(&place, &secret, &transfer.payload())
}

/// Where a coins call is, and whose secret it holds.
fn coins_place(v: &serde_json::Value) -> Result<(coins::Place, [u8; 32]), String> {
    let place = coins::Place {
        chain: v["chain"].as_u64().ok_or("no chain")?,
        hub: unhex_field(v, "hub")?.try_into().map_err(|_| "a hub is 20 bytes")?,
        machine: v["machine"].as_u64().ok_or("no machine")?,
    };
    let secret: [u8; 32] = unhex_field(v, "secret")?.try_into().map_err(|_| "a secret is 32 bytes")?;
    Ok((place, secret))
}

fn unhex_field(v: &serde_json::Value, name: &str) -> Result<Vec<u8>, String> {
    unhex_text(v[name].as_str().ok_or(format!("no {name}"))?, name)
}

fn unhex_text(text: &str, name: &str) -> Result<Vec<u8>, String> {
    let text = text.trim_start_matches("0x");
    if text.len() % 2 == 1 {
        return Err(format!("{name} is no hex"));
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2).unwrap_or("x"), 16).map_err(|_| format!("{name} is no hex"))).collect()
}

/// Wei, a decimal string, as a big-endian `uint256`.
fn wei_word(text: &str) -> Result<[u8; 32], String> {
    if text.is_empty() || text.len() > 78 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("the amount is wei, a decimal number".into());
    }
    let mut word = [0u8; 32];
    for digit in text.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in word.iter_mut().rev() {
            let at = u32::from(*byte) * 10 + carry;
            *byte = at as u8;
            carry = at >> 8;
        }
        if carry != 0 {
            return Err("the amount is more than a uint256".into());
        }
    }
    Ok(word)
}

/// A coins payload proven under `secret`, as an operator's `entry` frame takes it.
fn coins_proven(place: &coins::Place, secret: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, String> {
    let (entry, proof) = coinsapp::entry_of(place, secret, payload, &mut rand::rng())?;
    Ok(serde_json::json!({
        "entry": {
            "machine": entry.machine, "kind": entry.kind, "pid": format!("0x{}", hex(&entry.pid)),
            "outputs": format!("0x{}", hex(&entry.outputs)), "payload": format!("0x{}", hex(&entry.payload)),
        },
        "proof": format!("0x{}", hex(&proof.proof)),
    })
    .to_string()
    .into_bytes())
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

/// One fixed spend proven under fresh randomness: two dummy spends and two outputs of no value, the full two-in,
/// two-out credential a payment proves (the shielded machine mints nothing; wei comes in through its vault).
/// `input` is ignored.
fn selftest(_input: &[u8]) -> Result<Vec<u8>, String> {
    use shielded::{Place, Spend, Transaction};
    let word = |n: u8| [n; 32];
    let key = word(1);
    let place = Place { chain: 1, hub: [7; 20], machine: 0 };
    let tx = Transaction::new(
        place,
        (word(9), 0),
        [Spend::dummy(key, word(11)), Spend::dummy(key, word(12))],
        [shieldedapp::output_for(&key, 0, word(10)), shieldedapp::output_for(&key, 0, word(13))],
        &[0; 20],
        0,
        shielded::Sealed { note: [10; shielded::NOTE_CIPHERTEXT], change: [10; shielded::CHANGE_CIPHERTEXT] },
    );
    let proof = shieldedapp::prove_spend(&tx, &mut rand::rng()).map_err(|e| format!("not provable: {e:?}"))?;
    if !proof.verify() {
        return Err("the proof made does not verify".into());
    }
    Ok(proof.proof.proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A coins transfer proven here is an entry whose credential's proof verifies, of the spend program, over the
    /// entry's outputs.
    #[test]
    fn a_coins_entry_proves_its_credential() {
        let payload = vec![7u8; 144];
        let input = serde_json::json!({
            "chain": 1337, "hub": format!("0x{}", "11".repeat(20)), "machine": 1,
            "secret": format!("0x{}", "a1".repeat(32)), "payload": format!("0x{}", hex(&payload)),
        });
        let answer: serde_json::Value = serde_json::from_slice(&call(b"coins.entry", input.to_string().as_bytes()).unwrap()).unwrap();
        let unhex = |text: &str| -> Vec<u8> {
            let text = text.trim_start_matches("0x");
            (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
        };
        let outputs = unhex(answer["entry"]["outputs"].as_str().unwrap());
        assert_eq!(unhex(answer["entry"]["payload"].as_str().unwrap()), payload);
        assert_eq!(unhex(answer["entry"]["pid"].as_str().unwrap()), coinsapp::spend_program().id().to_vec());
        let proof = hub::CredentialProof {
            program: coinsapp::spend_program().id(),
            outputs: keccak256::hash(&outputs),
            proof: unhex(answer["proof"].as_str().unwrap()),
        };
        assert!(proof.verify(coinsapp::spend_program()), "the credential verifies");
        let read = aseity::posted::Outputs::read(&outputs).expect("the outputs read");
        assert_eq!((read.machine, read.tags.len(), read.key.is_some()), (1, 1, true));
    }

    /// A wallet's key is the coins crate's, and a transfer or a withdrawal it approves is made and proven here as the
    /// coins crate writes its payload, the amount exact.
    #[test]
    fn coins_key_and_send_are_the_coins_crates() {
        let place = coins::Place { chain: 1337, hub: [0x11; 20], machine: 1 };
        let base = serde_json::json!({ "chain": 1337, "hub": format!("0x{}", "11".repeat(20)), "machine": 1, "secret": format!("0x{}", "a1".repeat(32)) });
        let key: serde_json::Value = serde_json::from_slice(&call(b"coins.key", base.to_string().as_bytes()).unwrap()).unwrap();
        assert_eq!(key["key"], format!("0x{}", hex(&coins::public_key(&place, &[0xa1; 32]))));
        let (a, b) = ([3u8; 32], [4u8; 32]);
        let ask = |to: String, withdraw: bool| {
            let mut v = base.clone();
            v["coins"] = serde_json::json!([format!("0x{}", hex(&a)), format!("0x{}", hex(&b))]);
            v["to"] = serde_json::Value::String(to);
            v["amount"] = serde_json::Value::String("100000000000000001".into());
            v["withdraw"] = serde_json::Value::Bool(withdraw);
            let answer: serde_json::Value = serde_json::from_slice(&call(b"coins.send", v.to_string().as_bytes()).unwrap()).unwrap();
            answer["entry"]["payload"].as_str().unwrap().to_string()
        };
        let amount = wei_word("100000000000000001").unwrap();
        assert_eq!(u64::from_be_bytes(amount[24..].try_into().unwrap()), 100_000_000_000_000_001);
        assert_eq!(ask(format!("0x{}", "22".repeat(20)), true), format!("0x{}", hex(&coins::Transfer::withdraw([a, b], &[0x22; 20], amount).payload())));
        assert_eq!(ask(format!("0x{}", "33".repeat(32)), false), format!("0x{}", hex(&coins::Transfer::send([a, b], [0x33; 32], amount).payload())));
        assert!(wei_word("1e18").is_err() && wei_word("").is_err());
    }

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
