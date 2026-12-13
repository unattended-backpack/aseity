//! Every case of Ark's verification vectors (ark/contracts/test/vectors/verify.json) through the coins leaf's
//! signature verifier, `cs_verify`, in the VM: upstream's known answer and its 21 tampers, each of which breaks one
//! check, and Ark's fresh signatures with another message.
//!
//! The program is the coins library and the leaf's signature functions, under a `main` that verifies one case and
//! publishes the answer. The key's id, the message's three cells and the stream (`coins::pad` of the key and the
//! signature) are its hints. It must run when told upstream's answer, with no unconstrained read, and must not run
//! when told the other: so the guest's answer is upstream's, and no case stops the guest.

use coins::{key_id, pad};
use coinsapp::{library, witness};
use hub::{upstream_constants, upstream_replacements};
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE, SIG_SIZE, verify};
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use verifier::E;
use zkdsl_compiler::parse_with_replacements;

const LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/coins.py"));

/// The stream's cells as the leaf reads a signature's: 21 chunks of 17 cells.
const SIG_CELLS: usize = 21 * 17;

const MAIN: &str = "def main():
    tabs = HeapBuf(BYTE_VALUES)
    sig = HeapBuf(GEN ** VEC_SIG_CELLS)
    for v in unroll(0, BYTE_VALUES):
        tabs[GEN ** v] = v
    k = StackBuf(5)
    hint_witness(k, \"vec_in\")
    hint_witness(sig[0:VEC_SIG_CELLS], \"vec_sig\")
    ok = cs_verify(k[0], k[1], k[2], k[3], k[4], sig, tabs)
    p = GEN ** 0
    p[1] = ok
    p[GEN] = 0
    return
";

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let text = text.strip_prefix("0x").unwrap();
    assert_eq!(text.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn cell(bytes: &[u8]) -> E {
    let mut b = [0u8; 16];
    b[..bytes.len()].copy_from_slice(bytes);
    E::new(u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..].try_into().unwrap()))
}

/// The harness: upstream's constants, the leaf's signature constants, the library, the leaf's signature functions
/// (`cs_at` to `cs_sibs`), and the main above.
fn program() -> isa::Program {
    let constants: String = LEAF
        .lines()
        .filter(|line| {
            ["CS_H_", "CS_FORS_VALUES ", "CS_LAYER_VALUES ", "CS_VALUES ", "CS_T_"]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        })
        .map(|line| format!("{line}\n"))
        .collect();
    let first = LEAF.find("@inline\ndef cs_at(").expect("the leaf defines cs_at");
    let end = LEAF.find("\ndef cs_deposit(").expect("the leaf defines cs_deposit after its signature functions");
    let source = format!(
        "{}\n{constants}VEC_SIG_CELLS = {SIG_CELLS}\n\n{}\n\n{}\n\n{MAIN}",
        upstream_constants(),
        library(),
        &LEAF[first..end]
    );
    let mut replacements = upstream_replacements();
    replacements.insert("DIGIT_GROUP_PLACEHOLDER".to_string(), "1".to_string());
    let ast = parse_with_replacements(&source, &replacements).expect("the harness parses");
    zkdsl_compiler::compile(&ast).into()
}

#[test]
fn arks_vectors_verify_in_the_guest_as_upstream_judges_them() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ark/contracts/test/vectors/verify.json");
    let vectors: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 34);
    let program = program();
    let (mut accepted, mut refused, mut tails) = (0, 0, 0);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let key = LeanSphincsPublicKey::from_bytes(&unhex::<PUB_KEY_SIZE>(case["publicKey"].as_str().unwrap()));
        let message = unhex::<MESSAGE_LEN>(case["message"].as_str().unwrap());
        let signature = LeanSphincsSignature::from_bytes(&unhex::<SIG_SIZE>(case["signature"].as_str().unwrap()));
        let expected = case["expected"].as_bool().unwrap();
        assert_eq!(verify(&key, &message, &signature), expected, "{name}: upstream's verifier");

        let owner = key_id(&key);
        let stream = pad(&key, &signature);
        let (mut streams, good) = witness::signature_hints(&owner, &message, &stream);
        assert_eq!(good, expected, "{name}: the witness's verifier");
        let inputs = vec![cell(&owner[..16]), cell(&owner[16..]), cell(&message[..16]), cell(&message[16..32]), cell(&message[32..])];
        let mut sig: Vec<E> = stream.chunks(16).map(cell).collect();
        sig.resize(SIG_CELLS, E::new(0, 0));
        streams.push(("vec_in".to_string(), vec![inputs]));
        streams.push(("vec_sig".to_string(), vec![sig]));

        // The prover's field holds the same cells.
        let streams: Vec<(String, Vec<Vec<F128>>)> = streams
            .into_iter()
            .map(|(name, entries)| (name, entries.into_iter().map(|cells| cells.into_iter().map(F128::from).collect()).collect()))
            .collect();
        let answer = |ok: bool| [F128::from(E::new(u64::from(ok), 0)), F128::from(E::new(0, 0))];
        let run = execute(&program, &streams, answer(expected))
            .unwrap_or_else(|error| panic!("{name}: the guest does not answer {expected}: {error}"));
        assert!(run.unconstrained_reads.is_empty(), "{name}: unconstrained reads");
        assert!(execute(&program, &streams, answer(!expected)).is_err(), "{name}: the guest also answers {}", !expected);
        println!("{name}: {expected}, {} cycles", run.cycles);
        if expected {
            accepted += 1
        } else {
            refused += 1
        }
        tails += usize::from(message[32..] != [0; 4]);
    }
    assert_eq!((accepted, refused), (7, 27));
    // The cases the guest could not be told before it took the message's last four bytes.
    assert_eq!(tails, 25);
}
