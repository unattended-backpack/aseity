//! The coins app as programs the hub takes: the leaf (`guests/coins.py`) under the hub's app wrapper, a transfer's
//! credential (`guests/coins_spend.py`) under its credential wrapper, and a holding fact program.
//!
//! A transfer is proven once, in zero knowledge, by the holder of the secret whose key owns its coins
//! ([`prove_transfer`]): the credential's proof, publishing the standard's outputs (the payload's hash, the place,
//! the expiry, one tag and the key). It travels as an entry of a posted batch; the hub's message node verifies the
//! proof. [`witness`] turns the reference machine's run over some messages into what the leaf is told.

pub mod witness;

use coins::{Ledger, Place, Secret, Transfer, Word};
use hub::{App, CredentialProof};
use std::sync::OnceLock;

const LEAF: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/coins.py"));

/// A transfer's credential.
const SPEND: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/coins_spend.py"));

/// The rate the leaves and the credentials are proven at.
pub const LOG_INV_RATE: usize = 1;

/// A fact program about a coins machine: a coin is held at a configuration (`guests/holding.py`).
const HOLDING: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/guests/holding.py"));

/// The holding program, compiled as a fact program of the hub.
pub fn holding() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::fact(HOLDING).expect("the holding program compiles as a fact program"))
}

/// What the holding program states of the coin at `id`: `H(id, H(key, value))`.
pub fn holding_statement(id: &coins::Id, coin: &coins::Coin) -> Word {
    coins::hash(id, &coin.leaf())
}

/// The fact the holding program states of `ledger`'s configuration and its coin at `id`, and the program's own
/// witness for it; `None` if the ledger holds no coin there.
pub fn holding_fact(ledger: &Ledger, id: &coins::Id) -> Option<(Word, hub::Witness)> {
    let coin = ledger.coins.get(id)?;
    let fact = aseity::fact(&ledger.configuration(), &holding_statement(id, coin));
    let words = |words: &[Word]| -> Vec<verifier::E> { words.iter().flat_map(aseity::cells).collect() };
    let witness = vec![
        ("as_ledger".to_string(), vec![ledger.standard.cells()]),
        ("hd_coin".to_string(), vec![words(&[*id, coin.owner, coin.value])]),
        ("hd_path".to_string(), vec![words(&ledger.tree.path(id))]),
    ];
    Some((fact, witness))
}

/// The coins app: the program, and the id a machine of it is created with.
pub fn app() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::new(LEAF).expect("the coins app compiles"))
}

/// The transfer's credential program (`guests/coins_spend.py`): the program a coins machine fixes for kind
/// [`coins::SPEND`].
pub fn spend_program() -> &'static App {
    static APP: OnceLock<App> = OnceLock::new();
    APP.get_or_init(|| App::credential(SPEND).expect("the transfer's credential compiles"))
}

/// What the credential is told: the place, the secret, the nonce, the expiry and the payload's hash.
pub fn spend_streams(place: &Place, secret: &Secret, x: &Word, expiry: u64, msg_hash: &Word) -> witness::Streams {
    let words = |words: &[Word]| -> Vec<verifier::E> { words.iter().flat_map(aseity::cells).collect() };
    let place = [aseity::posted::number(place.chain), aseity::posted::address(&place.hub), aseity::posted::number(place.machine)];
    vec![
        ("cs_place".to_string(), vec![words(&place)]),
        ("cs_secret".to_string(), vec![words(&[*secret])]),
        ("cs_nonce".to_string(), vec![words(&[*x])]),
        ("cs_expiry".to_string(), vec![words(&[aseity::posted::number(expiry)])]),
        ("cs_msg".to_string(), vec![words(&[*msg_hash])]),
    ]
}

/// A transfer proven by the holder of `secret` on the machine at `place`, under the nonce `x`, good until `expiry`:
/// the entry it travels as, and its credential's proof, in zero knowledge, with randomness from `rng` (a fresh
/// generator from the operating system for any proof that leaves the machine).
pub fn prove_transfer(
    transfer: &Transfer,
    place: &Place,
    secret: &Secret,
    x: &Word,
    expiry: u64,
    rng: &mut impl rand::CryptoRng,
) -> (aseity::posted::Entry, CredentialProof) {
    let entry = transfer.entry(place, secret, x, expiry, &spend_program().id());
    let streams = spend_streams(place, secret, x, expiry, &keccak256::hash(&transfer.payload()));
    let proof = prove_credential(&keccak256::hash(&entry.outputs), streams, rng).expect("a transfer's credential proves");
    (entry, proof)
}

/// A transfer or a withdrawal of `payload` (`coins::Transfer::payload`, as a page makes it) by the holder of `secret` on
/// the machine at `place`, good until the epoch `expiry`, under a fresh nonce: the entry it travels as, and its
/// credential's proof, in zero knowledge.
pub fn entry_of(
    place: &Place,
    secret: &Secret,
    payload: &[u8],
    expiry: u64,
    rng: &mut impl rand::CryptoRng,
) -> Result<(aseity::posted::Entry, CredentialProof), String> {
    let x: Word = rand::Rng::random(rng);
    let outputs = aseity::posted::Outputs {
        msg_hash: keccak256::hash(payload),
        chain: place.chain,
        hub: place.hub,
        machine: place.machine,
        expiry,
        tags: vec![place.tag(secret, &x)],
        key: Some(place.key(secret)),
    };
    let entry = aseity::posted::Entry {
        machine: place.machine,
        kind: coins::SPEND,
        pid: spend_program().id(),
        outputs: outputs.bytes(),
        payload: payload.to_vec(),
    };
    let streams = spend_streams(place, secret, &x, expiry, &outputs.msg_hash);
    let proof = prove_credential(&keccak256::hash(&entry.outputs), streams, rng).map_err(|e| format!("the credential does not prove: {e:?}"))?;
    Ok((entry, proof))
}

/// The zero-knowledge proof of the credential program told `streams`, publishing outputs whose hash is `outputs`; the
/// prover's refusal if the program fails. For tests that hand it what an honest owner would not.
#[doc(hidden)]
pub fn prove_credential(
    outputs: &Word,
    streams: witness::Streams,
    rng: &mut impl rand::CryptoRng,
) -> Result<CredentialProof, lean_vm_core::cpu::ProveError> {
    let made = CredentialProof { program: spend_program().id(), outputs: *outputs, proof: Vec::new() };
    let mut witness = spend_program().fact_head();
    let field = |cells: Vec<verifier::E>| cells.into_iter().map(|x| primitives::field::F128::new(x.c0, x.c1)).collect();
    witness.extend(streams.into_iter().map(|(name, entries)| (name, entries.into_iter().map(field).collect())));
    let (proof, _) =
        lean_vm_core::cpu::prove_zk(spend_program().program(), &witness, made.public_input_scalars(), LOG_INV_RATE, rng)?;
    Ok(CredentialProof { proof, ..made })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The leaf's constants are the reference's.
    #[test]
    fn the_guest_agrees_on_the_constants() {
        let constant = |name: &str| -> u128 {
            let line = LEAF
                .lines()
                .find(|line| line.starts_with(&format!("{name} = ")))
                .unwrap_or_else(|| panic!("the leaf defines {name}"));
            line.split(" = ").nth(1).unwrap().trim().parse().unwrap_or_else(|_| panic!("{name} is a literal"))
        };
        let n = |n: usize| n as u128;
        assert_eq!(constant("CS_DEPTH"), n(coins::DEPTH));
        assert_eq!(constant("CS_CHUNK") * 16, n(coins::CHUNK));
        assert_eq!(constant("CS_CHUNKS"), n(coins::MAX_BYTES.div_ceil(coins::CHUNK) + 1));
        assert_eq!(constant("CS_MINT_BYTES"), n(coins::MINT_BYTES));
        assert_eq!(constant("CS_PAYLOAD_BYTES"), n(coins::PAYLOAD_BYTES));
        assert_eq!(constant("CS_KEYED_BYTES"), n(aseity::posted::OUTPUT_HEAD + 2 * 32));
        assert_eq!(constant("CS_KIND_SPEND"), u128::from(coins::SPEND) << 120);
        assert_eq!(constant("CS_EPOCH_LOG"), u128::from(coins::RULES.epoch_log));
        assert_eq!(constant("CS_LIFE"), u128::from(coins::RULES.life));
        const { assert!(!coins::RULES.anchored) };
        assert_eq!(constant("CS_TAG_SPEND"), u128::from(coins::TAG_SPEND));
        assert_eq!(constant("CS_TAG_MINT"), u128::from(coins::TAG_MINT));
        assert_eq!(constant("CS_TAG_OUT"), u128::from(coins::TAG_OUT));
        assert_eq!(constant("CS_MESSAGES"), n(witness::MAX_MESSAGES + 1));
    }

    #[test]
    fn the_app_compiles_within_a_lift() {
        let app = app();
        println!("coins app: {} pages, id {:02x?}", app.pages(), &app.id()[..4]);
        assert!(app.pages() <= hub::MAX_PAGES);
        let spend = spend_program();
        println!("transfer credential: {} pages, id {:02x?}", spend.pages(), &spend.id()[..4]);
        assert!(spend.is_credential());
    }
}
