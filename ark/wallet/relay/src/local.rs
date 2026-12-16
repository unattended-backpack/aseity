//! The wallet of `ark-core`, on a local chain: the vault created through the EntryPoint, a direct call, a rotation, a
//! call under the new key, and a stall the holder resolves by signing again at a higher fee. Ignored by default: it
//! needs the chain `make up` deploys, at `ARK_LOCAL_RPC` (http://127.0.0.1:18545 when unset), whose development
//! balances it sets itself.
//!
//!   cargo test --release -p pqsa-relay -- --ignored --nocapture

use std::io::Read;

use ark_core::Result;
use ark_core::account::{self, Call, PublicKey, VERIFIER};
use ark_core::chain::{Chain, MemoryStore};
use ark_core::eth::{Address, hex};
use ark_core::node::{Host, Node, Rpc};
use ark_core::relay::{Echo, Relay, Replace};
use ark_core::wallet::{Outcome, RELAY_FUND, Refreshed, Wallet, answers_to, rotation_call};
use pollster::block_on;

use crate::http::Http;

const ETHER: u128 = 1_000_000_000_000_000_000;

fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut bytes).unwrap();
    bytes
}

struct Key {
    secret: [u8; 32],
    public: PublicKey,
}

impl Key {
    fn new() -> Key {
        let secret = random();
        Key { secret, public: lean_sphincs::key_gen(&secret).to_bytes() }
    }

    fn sign(&self, message: &[u8; 40]) -> Result<Vec<u8>> {
        Ok(lean_sphincs::sign(&self.secret, message).to_bytes().to_vec())
    }
}

async fn raw(node: &Rpc<Http>, method: &str, params: &str) {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (status, text) = node.host.post(body).await.unwrap();
    assert!(status == 200 && !text.contains("\"error\""), "{method}: {text}");
}

/// Refreshes until nothing is pending, gathering what landed.
async fn settle<N: Node, S: ark_core::chain::Store>(wallet: &Wallet<'_, N, S>) -> Refreshed {
    let mut all = Refreshed::default();
    for _ in 0..20 {
        let refreshed = wallet.refresh().await.unwrap();
        all.landed.extend(refreshed.landed);
        if refreshed.waiting.is_empty() && refreshed.sweep.is_none() {
            return all;
        }
        wallet.relay.node.pause(1).await;
    }
    panic!("still pending after 20 refreshes");
}

fn sent_hash(outcome: &Outcome) -> [u8; 32] {
    match outcome {
        Outcome::Sent { call, .. } => call.sent.hash,
        Outcome::Moving { .. } | Outcome::Funding { .. } => panic!("expected the holder's call, not a move"),
    }
}

#[test]
#[ignore]
fn the_wallet_on_a_local_chain() {
    // SAFETY of the URL: a local development chain, never a key.
    let url = std::env::var("ARK_LOCAL_RPC").unwrap_or("http://127.0.0.1:18545".into());
    unsafe { std::env::set_var("ETH_RPC_URL", url) };
    let node = crate::http::from_env().unwrap();
    block_on(async {
        assert_eq!(node.chain_id().await.unwrap(), 1337, "the local chain is chain 1337");
        assert!(node.code_size(&account::FACTORY).await.unwrap() > 0, "run make up first");
        let chain = Chain::new(random());
        let store = MemoryStore::default();
        let relay = Relay::new(&node, &chain, &store, 100_000_000, 0, Echo::Capture, Replace::Never).await.unwrap();
        let first = Key::new();
        let vault: Address = account::account_address(&VERIFIER, &first.public);
        let wallet = Wallet::new(relay, 1337, vault).unwrap();
        assert!(Wallet::new(Relay::new(&node, &chain, &store, 0, 0, Echo::Capture, Replace::Never).await.unwrap(), 1, vault).is_err());
        let to = [0x42; 20];
        raw(&node, "anvil_setBalance", &format!(r#"["{}","0x{:x}"]"#, hex(&to), 0)).await;
        raw(&node, "anvil_setBalance", &format!(r#"["{}","0x{:x}"]"#, hex(&chain.address(0)), RELAY_FUND)).await;
        raw(&node, "anvil_setBalance", &format!(r#"["{}","0x{:x}"]"#, hex(&vault), ETHER)).await;
        let pay = |value| vec![Call { target: to, value, data: Vec::new() }];

        // Created through the EntryPoint.
        let outcome = wallet.send(&first.public, pay(ETHER / 1000), &|m| first.sign(m)).await.unwrap();
        let hash = sent_hash(&outcome);
        let landed = settle(&wallet).await;
        assert!(landed.landed.iter().any(|(r, receipt)| r.hash == hash && receipt.success));
        let status = wallet.status().await.unwrap();
        assert!(status.deployed && answers_to(&status.key_words.unwrap(), &first.public));
        assert_eq!(node.balance(&to).await.unwrap(), ETHER / 1000);
        assert_eq!(status.head_index, 1);
        assert_eq!(status.head_balance, RELAY_FUND);
        assert_eq!(status.prior_balance, 0, "the head's leftover went back to the vault");
        println!("created {} through the EntryPoint, {}", hex(&vault), hex(&hash));

        // Directly.
        let outcome = wallet.send(&first.public, pay(ETHER / 1000), &|m| first.sign(m)).await.unwrap();
        settle(&wallet).await;
        assert_eq!(node.balance(&to).await.unwrap(), 2 * ETHER / 1000);
        assert_eq!(wallet.status().await.unwrap().head_balance, RELAY_FUND);
        println!("a direct call, {}", hex(&sent_hash(&outcome)));

        // Rotated; the old key no longer signs for the vault, the new one does.
        let second = Key::new();
        let digest = account::rotation_digest(1337, &vault, &VERIFIER, &second.public);
        let adoption = second.sign(&account::message(&digest)).unwrap();
        wallet.send(&first.public, vec![rotation_call(&vault, &second.public, &adoption)], &|m| first.sign(m)).await.unwrap();
        settle(&wallet).await;
        assert!(answers_to(&wallet.key_words().await.unwrap().unwrap(), &second.public));
        assert!(wallet.send(&first.public, pay(1), &|m| first.sign(m)).await.unwrap_err().contains("would fail"));
        wallet.send(&second.public, pay(ETHER / 1000), &|m| second.sign(m)).await.unwrap();
        settle(&wallet).await;
        assert_eq!(node.balance(&to).await.unwrap(), 3 * ETHER / 1000);
        println!("rotated, and called under the new key");

        // A stall: nothing else is sent until the holder signs it again, at a fee high enough to replace it.
        raw(&node, "evm_setAutomine", "[false]").await;
        let outcome = wallet.send(&second.public, pay(ETHER / 1000), &|m| second.sign(m)).await.unwrap();
        let Outcome::Sent { call, .. } = outcome else { panic!() };
        let refreshed = wallet.refresh().await.unwrap();
        assert_eq!(refreshed.waiting.len(), 1);
        let refused = wallet.send(&second.public, pay(1), &|m| second.sign(m)).await.unwrap_err();
        assert!(refused.contains("has not landed yet"), "{refused}");
        let (least, paid) = wallet.least_fee(&call.plan).await.unwrap();
        assert_eq!(least, paid * 9 / 8 + 1);
        assert!(wallet.resign(call.plan.clone(), least - 1).await.unwrap_err().contains("at least"));
        let again = wallet.resign(call.plan.clone(), least).await.unwrap();
        assert_ne!(again.sent.hash, call.sent.hash);
        raw(&node, "evm_mine", "[]").await;
        raw(&node, "evm_setAutomine", "[true]").await;
        let landed = settle(&wallet).await;
        assert!(landed.landed.iter().any(|(r, receipt)| r.hash == again.sent.hash && receipt.success));
        assert_eq!(node.balance(&to).await.unwrap(), 4 * ETHER / 1000);
        println!("a stall, resolved by signing again at {least} wei per gas");
    });
}

#[test]
#[ignore]
fn a_vault_with_less_than_the_fund() {
    // SAFETY of the URL: a local development chain, never a key.
    let url = std::env::var("ARK_LOCAL_RPC").unwrap_or("http://127.0.0.1:18545".into());
    unsafe { std::env::set_var("ETH_RPC_URL", url) };
    let node = crate::http::from_env().unwrap();
    block_on(async {
        let chain = Chain::new(random());
        let store = MemoryStore::default();
        let relay = Relay::new(&node, &chain, &store, 100_000_000, 0, Echo::Capture, Replace::Never).await.unwrap();
        let key = Key::new();
        let vault: Address = account::account_address(&VERIFIER, &key.public);
        let wallet = Wallet::new(relay, 1337, vault).unwrap();
        let to = [0x43; 20];
        let set = |who: Address, wei: u128| {
            let node = &node;
            async move { raw(node, "anvil_setBalance", &format!(r#"["{}","0x{:x}"]"#, hex(&who), wei)).await }
        };
        set(to, 0).await;
        set(chain.address(0), RELAY_FUND).await;
        set(vault, ETHER / 10).await;
        let pay = |value| vec![Call { target: to, value, data: Vec::new() }];
        wallet.send(&key.public, pay(1), &|m| key.sign(m)).await.unwrap();
        settle(&wallet).await;
        assert!(wallet.status().await.unwrap().deployed);

        // The vault holds less than the fund: it funds the next address with all it has left.
        let little = RELAY_FUND / 4;
        set(vault, little).await;
        let outcome = wallet.send(&key.public, pay(1), &|m| key.sign(m)).await.unwrap();
        let Outcome::Sent { call, .. } = outcome else { panic!() };
        settle(&wallet).await;
        let status = wallet.status().await.unwrap();
        assert_eq!(status.head_index, 2);
        assert_eq!(status.head_balance, little - 1, "the next address has all the vault had left");
        println!("a vault with {little} wei funded its next address with {}", status.head_balance);

        // The head holds less than its bid needs: it bids what it holds, above the base fee, and lands.
        let base = node.base_fee().await.unwrap();
        let short = u128::from(call.plan.gas) * (base + base / 2);
        set(chain.address(2), short).await;
        set(vault, ETHER / 10).await;
        let outcome = wallet.send(&key.public, pay(1), &|m| key.sign(m)).await.unwrap();
        let Outcome::Sent { call, .. } = outcome else { panic!() };
        assert!(u128::from(call.sent.gas) * call.sent.fee.ceiling() <= short, "the bid fits what the head holds");
        let landed = settle(&wallet).await;
        assert!(landed.landed.iter().any(|(r, receipt)| r.hash == call.sent.hash && receipt.success));
        println!("a head with {short} wei bid {} wei per gas, and landed", call.sent.fee.ceiling());
    });
}

#[test]
#[ignore]
fn a_vault_created_with_nothing_in_it() {
    // SAFETY of the URL: a local development chain, never a key.
    let url = std::env::var("ARK_LOCAL_RPC").unwrap_or("http://127.0.0.1:18545".into());
    unsafe { std::env::set_var("ETH_RPC_URL", url) };
    let node = crate::http::from_env().unwrap();
    block_on(async {
        let chain = Chain::new(random());
        let store = MemoryStore::default();
        let relay = Relay::new(&node, &chain, &store, 100_000_000, 0, Echo::Capture, Replace::Never).await.unwrap();
        let key = Key::new();
        let vault: Address = account::account_address(&VERIFIER, &key.public);
        let wallet = Wallet::new(relay, 1337, vault).unwrap();
        let to = [0x44; 20];
        for (who, wei) in [(to, 0), (vault, 0), (chain.address(0), ETHER)] {
            raw(&node, "anvil_setBalance", &format!(r#"["{}","0x{:x}"]"#, hex(&who), wei)).await;
        }
        let pay = vec![Call { target: to, value: 7, data: Vec::new() }];

        // The vault holds nothing: the head funds it first.
        let Outcome::Funding { transfer } = wallet.send(&key.public, pay.clone(), &|m| key.sign(m)).await.unwrap() else { panic!("expected the head to fund the vault") };
        settle(&wallet).await;
        assert!(node.balance(&vault).await.unwrap() >= transfer.sent.value);
        // The head's balance moves on to the next address (a refresh moves it, or the next send does), and that
        // address creates the vault and makes the call.
        let mut outcome = wallet.send(&key.public, pay.clone(), &|m| key.sign(m)).await.unwrap();
        if let Outcome::Moving { .. } = outcome {
            settle(&wallet).await;
            outcome = wallet.send(&key.public, pay, &|m| key.sign(m)).await.unwrap();
        }
        let hash = sent_hash(&outcome);
        let landed = settle(&wallet).await;
        assert!(landed.landed.iter().any(|(r, receipt)| r.hash == hash && receipt.success));
        assert!(wallet.status().await.unwrap().deployed);
        assert_eq!(node.balance(&to).await.unwrap(), 7);
        println!("a vault with nothing in it was funded by its head ({} wei) and created", transfer.sent.value);
    });
}
