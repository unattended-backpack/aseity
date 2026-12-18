//! Ark's wallet: a vault's calls, built, signed and sent through its relay chain, without waiting for them.
//!
//! The command line waits for each transaction and replaces one that stalls. A wallet with a holder in front of it
//! does neither: it sends, and finds what landed when it next looks (`refresh`). Nothing is ever sent at a nonce
//! whose transaction has not landed, unless the holder signs it again at a fee they chose (`resign`); the plan that
//! was sent is kept with it for that, so a new fee needs no new leanSPHINCS signature.
//!
//! The chain id is pinned: every digest the key signs names it, so a node that answers with another chain is refused
//! before anything is built.

use serde_json::json;

use crate::Result;
use crate::account::{self, Call, ENTRY_POINT, PublicKey, UserOperation, VERIFIER};
use crate::abi::{uint_at, word_at};
use crate::chain::{Record, Store};
use crate::eth::{Address, Fee, Hash, checksum, ether, hex, quantity};
use crate::node::{Block, Node, Receipt};
use crate::relay::{Plan, Relay, Sending, Sent, Settlement, Value, replacement_fee};

/// What each relay pays the next address of the chain, as `pqsa-relay` does: 0.01 ether.
pub const RELAY_FUND: u128 = 10_000_000_000_000_000;

/// The leanSPHINCS key's signature of a 40-byte message.
pub type Signer<'s> = &'s dyn Fn(&crate::account::Message) -> Result<Vec<u8>>;

/// A vault and its relay chain on one chain.
pub struct Wallet<'a, N: Node, S: Store> {
    pub relay: Relay<'a, N, S>,
    /// The vault's address: fixed at creation, by its first key, and kept through every rotation.
    pub account: Address,
    pub fund: u128,
}

/// What a vault and its chain hold now.
#[derive(Clone, Debug)]
pub struct Status {
    pub chain_id: u64,
    pub account: Address,
    pub balance: u128,
    pub deployed: bool,
    /// The key the vault answers to, its two words; none before it is created.
    pub key_words: Option<(Hash, Hash)>,
    pub head_index: u64,
    pub head: Address,
    pub head_balance: u128,
    pub next: Address,
    /// What the address before the head still holds.
    pub prior_balance: u128,
    pub pending: Vec<Record>,
}

/// A call sent: the transaction, the plan that a new fee re-signs, and the calls it makes, for the holder's history.
#[derive(Clone, Debug)]
pub struct Submitted {
    pub sent: Sent,
    pub plan: Plan,
    pub calls: Vec<Call>,
}

/// What `send` did.
#[derive(Debug)]
pub enum Outcome {
    /// The holder's calls are on their way.
    Sent { call: Submitted, sweep: Option<Submitted> },
    /// Nothing of the holder's was sent: the address before the head never funded it, and its balance is on its way to
    /// the head first.
    Moving { sweep: Submitted },
    /// Nothing of the holder's was sent: the vault, not yet created, could not pay its creation up front, and the head
    /// sends it what it lacks first. The head's balance then moves on to the next address, which creates the vault.
    Funding { transfer: Submitted },
}

/// What `refresh` found and did.
#[derive(Debug, Default)]
pub struct Refreshed {
    pub landed: Vec<(Record, Receipt)>,
    pub waiting: Vec<Record>,
    pub sweep: Option<Submitted>,
}

/// The calls a batch makes, paying the chain's next address last: one call alone is an `execute`, several an
/// `executeBatch`.
fn batch(calls: &[Call]) -> Vec<u8> {
    match calls {
        [one] => account::execute(one),
        many => account::execute_batch(many),
    }
}

/// A word an `eth_call` answered.
fn answer_word(answer: Result<Vec<u8>>, what: &str) -> Result<Hash> {
    let data = answer.map_err(|e| format!("reading the vault's {what}: {e}"))?;
    word_at(&data, 0)
}

impl<'a, N: Node, S: Store> Wallet<'a, N, S> {
    /// A wallet over a relay, refusing a node on any chain but `chain_id`.
    pub fn new(relay: Relay<'a, N, S>, chain_id: u64, account: Address) -> Result<Self> {
        if relay.chain_id != chain_id {
            return Err(format!(
                "the node answers for chain {}, and this vault is set to chain {chain_id}; nothing was read or sent.",
                relay.chain_id
            ));
        }
        Ok(Wallet { relay, account, fund: RELAY_FUND })
    }

    fn node(&self) -> &N {
        self.relay.node
    }

    /// The key the vault answers to, or none if it holds no code.
    pub async fn key_words(&self) -> Result<Option<(Hash, Hash)>> {
        if self.node().code_size(&self.account).await? == 0 {
            return Ok(None);
        }
        let seed = answer_word(self.node().call(&self.account, &account::public_key_seed_call()).await?, "key")?;
        let root = answer_word(self.node().call(&self.account, &account::public_key_root_call()).await?, "key")?;
        Ok(Some((seed, root)))
    }

    pub async fn status(&self) -> Result<Status> {
        let head_index = self.relay.head_index().await?;
        let chain = self.relay.chain;
        let prior_balance =
            if head_index > 0 { self.node().balance(&chain.address(head_index - 1)).await? } else { 0 };
        let key_words = self.key_words().await?;
        Ok(Status {
            chain_id: self.relay.chain_id,
            account: self.account,
            balance: self.node().balance(&self.account).await?,
            deployed: key_words.is_some(),
            key_words,
            head_index,
            head: chain.address(head_index),
            head_balance: self.node().balance(&chain.address(head_index)).await?,
            next: chain.address(head_index + 1),
            prior_balance,
            pending: self.relay.store.records().await?,
        })
    }

    /// Settles what was sent, and starts moving on what the address before the head still holds, if nothing of its
    /// own is pending.
    pub async fn refresh(&self) -> Result<Refreshed> {
        let Settlement { landed, waiting, .. } = self.relay.settle().await?;
        let mut refreshed = Refreshed { landed, waiting, sweep: None };
        if refreshed.waiting.is_empty() {
            let index = self.relay.head_index().await?;
            let balance = self.node().balance(&self.relay.chain.address(index)).await?;
            if let Some(to) = self.relay.prior_move(index, balance, &self.account).await? {
                refreshed.sweep = self.sweep(index - 1, &to).await?;
            }
        }
        Ok(refreshed)
    }

    async fn sweep(&self, index: u64, to: &Address) -> Result<Option<Submitted>> {
        let plan = self.relay.sweep_plan(index, to).await?;
        match self.relay.send(plan.clone()).await? {
            Sending::Sent(sent) => Ok(Some(Submitted { sent, plan, calls: Vec::new() })),
            Sending::Underfunded { .. } => Ok(None),
        }
    }

    /// Sends the vault's calls through the head of its chain: directly (`executeSigned`) once the vault exists, and
    /// through the EntryPoint, creating it, before. Either way the vault also pays the chain's next address its fund.
    /// The key signs once, here; the transaction is sent and not waited for.
    ///
    /// Refused while the head's own transaction has not landed: the holder waits for it, or signs it again at a
    /// higher fee. A transfer still pending from an address behind the head blocks nothing, unless it is the head's
    /// funding.
    pub async fn send(&self, public_key: &PublicKey, calls: Vec<Call>, sign: Signer<'_>) -> Result<Outcome> {
        let waiting = self.relay.settle().await?.waiting;
        let relay = &self.relay;
        let index = relay.head_index().await?;
        let head = relay.chain.address(index);
        let next = relay.chain.address(index + 1);
        if let Some(record) = waiting.iter().find(|r| r.from == head) {
            return Err(format!(
                "the {} transaction {} has not landed yet. Wait for it, or sign it again at a higher fee.",
                record.kind,
                crate::eth::hex(&record.hash)
            ));
        }
        let prior_waiting = index > 0 && waiting.iter().any(|r| r.from == relay.chain.address(index - 1));
        let head_balance = self.node().balance(&head).await?;
        if prior_waiting && head_balance == 0 {
            return Err(format!(
                "relay address {}'s move of its balance to the head has not landed yet. Wait for it, or sign it again \
                 at a higher fee.",
                index - 1
            ));
        }
        let mut sweep = None;
        let prior = if prior_waiting { None } else { relay.prior_move(index, head_balance, &self.account).await? };
        match prior {
            Some(to) if to == head => {
                return match self.sweep(index - 1, &head).await? {
                    Some(sweep) => Ok(Outcome::Moving { sweep }),
                    None => Err(format!("relay address {} holds too little to move to the head.", index - 1)),
                };
            }
            Some(to) => sweep = self.sweep(index - 1, &to).await?,
            None => {}
        }
        if head_balance == 0 {
            return Err("the relay account cannot afford gas.".into());
        }
        let sent: u128 = calls.iter().map(|c| c.value).sum();
        let held = self.node().balance(&self.account).await?;
        let created = self.node().code_size(&self.account).await? != 0;
        // The next address is funded with the relay's fund, or, when the vault holds less, with all it has left, so
        // that a vault can be tried with less: its next relay then does what it can on that.
        let fund_from = |reserved: u128| self.fund.min(held.saturating_sub(reserved));
        let mut all = calls.clone();
        let (plan, need_note) = if !created {
            if account::account_address(&VERIFIER, public_key) != self.account {
                return Err("this key's vault is at another address: the vault has no code, so its key cannot have \
                            rotated."
                    .into());
            }
            let nonce = answer_word(
                self.node().call(&ENTRY_POINT, &account::entry_point_nonce_call(&self.account, 0)).await?,
                "EntryPoint nonce",
            )?;
            let tip = relay.tip;
            let max_fee = relay.base_cap(|base| 2 * base).await? + tip;
            // The prefund is the operation's gas at its price, which a fund of any size leaves the same: it is read
            // with the full fund, and the fund is then what the vault can spare.
            let with = |fund: u128| {
                let mut all = calls.clone();
                all.push(Call { target: next, value: fund, data: Vec::new() });
                UserOperation::new(self.account, nonce, account::init_code(&VERIFIER, public_key), batch(&all), tip, max_fee)
            };
            let prefund = with(self.fund).prefund();
            if held < prefund + sent {
                if let Some(transfer) = self.fund_creation(index, head_balance, held, prefund + sent).await? {
                    return Ok(Outcome::Funding { transfer });
                }
                return Err(format!(
                    "creating the vault and making these calls needs {} Ether in it up front, and it holds {}. Send it \
                     {} more.",
                    ether(prefund + sent),
                    ether(held),
                    ether(prefund + sent - held)
                ));
            }
            let fund = fund_from(prefund + sent);
            all.push(Call { target: next, value: fund, data: Vec::new() });
            let mut op = with(fund);
            op.signature = sign(&account::message(&op.hash(relay.chain_id)))?;
            let data = account::handle_ops(&[op], &self.account);
            (relay.entry_point_plan(index, &ENTRY_POINT, data).await?, false)
        } else {
            if held < sent {
                return Err(format!("these calls send {} Ether, and the vault holds {}.", ether(sent), ether(held)));
            }
            all.push(Call { target: next, value: fund_from(sent), data: Vec::new() });
            let nonce = uint_at(
                &self.node().call(&self.account, &account::direct_nonce_call()).await?.map_err(|e| {
                    format!("reading the vault's direct nonce: {e}")
                })?,
                0,
            )?;
            let digest = account::direct_digest(relay.chain_id, &self.account, &all, nonce, &head);
            let signature = sign(&account::message(&digest))?;
            let data = account::execute_signed(&all, &head, &signature);
            (relay.direct_plan(index, &self.account, data).await?, true)
        };
        let gas = plan.gas;
        match relay.send(plan.clone()).await? {
            Sending::Sent(sent) => Ok(Outcome::Sent { call: Submitted { sent, plan, calls }, sweep }),
            Sending::Underfunded { need } if need_note => Err(relay.direct_shortfall(index, gas, need).await?),
            Sending::Underfunded { need } => Err(relay.entry_point_shortfall(index, need).await?),
        }
    }

    /// When the vault cannot pay its creation up front and the head can: the head sends the vault what it lacks, with
    /// the next address's fund if it can spare it. That is the head's one transaction; its balance then moves on to
    /// the next address (`prior_move`), which still holds enough to pay for the creation's own transaction.
    async fn fund_creation(&self, index: u64, head_balance: u128, held: u128, need: u128) -> Result<Option<Submitted>> {
        let relay = &self.relay;
        let price = relay.chain_price().await?;
        let lacks = need - held;
        // A transfer's gas is the node's to say: a chain that has repriced creating state charges far more than
        // 21000 to send to an account not yet there, as the vault and the next address are (Sepolia: 204600).
        let head = relay.chain.address(index);
        let estimate = |to: Address, value: u128| async move {
            match relay.node.estimate(&head, &to, value, &[]).await? {
                Ok(gas) => Ok(u128::from(gas) * 11 / 10),
                Err(message) => Err(format!("relay address {index} cannot send to {}: {message}", checksum(&to))),
            }
        };
        let fund_gas = estimate(self.account, lacks).await?;
        let move_gas = estimate(relay.chain.address(index + 1), 1).await?;
        // The transfer, the move on, and the creation, which costs the next address about what its prefund is.
        let keep = (fund_gas + move_gas) * price + need;
        if head_balance < lacks + keep {
            return Ok(None);
        }
        let value = lacks + self.fund.min(head_balance - lacks - keep);
        let gas = u64::try_from(fund_gas).map_err(|_| "a transfer's gas out of range".to_string())?;
        let plan = Plan { index, to: self.account, value: Value::Wei(value), data: Vec::new(), gas, fee: Fee::Legacy { price }, kind: "fund".into() };
        match relay.send(plan.clone()).await? {
            Sending::Sent(sent) => Ok(Some(Submitted { sent, plan, calls: Vec::new() })),
            Sending::Underfunded { .. } => Ok(None),
        }
    }

    /// The gas the holder's transaction for these calls would take, read before the holder signs anything: the same
    /// transaction as `send` makes, signed instead by `stand_in`, a key made for no vault, which the node is told, for
    /// this one estimate, is the vault's own. With the room `send` leaves: a twentieth on the direct path, for a
    /// signature of other bytes; three tenths on the EntryPoint path. Before the vault exists, the vault the stand-in
    /// would make is estimated in its place, holding what the vault holds.
    pub async fn estimate_send(&self, calls: Vec<Call>, stand_in: &PublicKey, sign: Signer<'_>) -> Result<u64> {
        let relay = &self.relay;
        let index = relay.head_index().await?;
        let head = relay.chain.address(index);
        let next = relay.chain.address(index + 1);
        let sent: u128 = calls.iter().map(|c| c.value).sum();
        let held = self.node().balance(&self.account).await?;
        let slot = |n: u8| {
            let mut word = [0u8; 32];
            word[31] = n;
            hex(&word)
        };
        let failed = |message: String| {
            relay.warn(format!("  {message}"));
            Err::<u64, String>("these calls would fail; nothing could be estimated.".into())
        };
        let mut all = calls.clone();
        if self.node().code_size(&self.account).await? != 0 {
            all.push(Call { target: next, value: self.fund.min(held.saturating_sub(sent)), data: Vec::new() });
            let nonce = uint_at(
                &self.node().call(&self.account, &account::direct_nonce_call()).await?.map_err(|e| {
                    format!("reading the vault's direct nonce: {e}")
                })?,
                0,
            )?;
            let digest = account::direct_digest(relay.chain_id, &self.account, &all, nonce, &head);
            let data = account::execute_signed(&all, &head, &sign(&account::message(&digest))?);
            let (seed, root) = account::key_words(stand_in);
            let mut verifier = [0u8; 32];
            verifier[12..].copy_from_slice(&VERIFIER);
            let state = json!({ hex(&self.account): { "stateDiff": {
                slot(0): hex(&verifier), slot(1): hex(&seed), slot(2): hex(&root),
            } } });
            return match self.node().estimate_over(&head, &self.account, 1, &data, &state).await? {
                Ok(gas) => Ok(gas + gas / 20),
                Err(message) => failed(message),
            };
        }
        let vault = account::account_address(&VERIFIER, stand_in);
        let tip = relay.tip;
        let max_fee = relay.base_cap(|base| 2 * base).await? + tip;
        let with = |fund: u128| {
            let mut all = calls.clone();
            all.push(Call { target: next, value: fund, data: Vec::new() });
            UserOperation::new(vault, [0u8; 32], account::init_code(&VERIFIER, stand_in), batch(&all), tip, max_fee)
        };
        let prefund = with(self.fund).prefund();
        let mut op = with(self.fund.min(held.saturating_sub(prefund + sent)));
        op.signature = sign(&account::message(&op.hash(relay.chain_id)))?;
        let data = account::handle_ops(&[op], &vault);
        let state = json!({ hex(&vault): { "balance": quantity(held.max(prefund + sent)) } });
        match self.node().estimate_over(&head, &ENTRY_POINT, 0, &data, &state).await? {
            Ok(gas) => Ok(gas * 13 / 10),
            Err(message) => failed(message),
        }
    }

    /// The least fee per gas that replaces the transaction pending for a plan's sender, and the fee it last paid.
    pub async fn least_fee(&self, plan: &Plan) -> Result<(u128, u128)> {
        let last = self.pending_for(plan).await?;
        Ok((replacement_fee(plan.fee, &last).ceiling(), last.price))
    }

    async fn pending_for(&self, plan: &Plan) -> Result<Record> {
        let from = self.relay.chain.address(plan.index);
        let nonce = self.node().nonce(&from, Block::Latest).await?;
        self.relay
            .store
            .at(&from, nonce)
            .await?
            .pop()
            .ok_or_else(|| "this transaction has landed, or was never sent: nothing is pending to replace.".into())
    }

    /// Signs a pending transaction again at the fee per gas the holder chose, the same calls and the same leanSPHINCS
    /// signature, to replace it. Refuses a fee too low to replace it.
    pub async fn resign(&self, plan: Plan, ceiling: u128) -> Result<Submitted> {
        let last = self.pending_for(&plan).await?;
        let least = replacement_fee(plan.fee, &last);
        if ceiling < least.ceiling() {
            return Err(format!(
                "a replacement must pay at least an eighth more than the transaction it replaces: at least {} wei per \
                 gas.",
                least.ceiling()
            ));
        }
        let fee = match least {
            Fee::Legacy { .. } => Fee::Legacy { price: ceiling },
            Fee::Dynamic { tip, .. } => Fee::Dynamic { max_fee: ceiling, tip: tip.max(self.relay.tip).min(ceiling) },
        };
        let plan = Plan { fee, ..plan };
        match self.relay.resend(plan.clone()).await? {
            Sending::Sent(sent) => Ok(Submitted { sent, plan, calls: Vec::new() }),
            Sending::Underfunded { need } => Err(format!(
                "at that fee the relay address must hold {} Ether, more than it does.",
                ether(need)
            )),
        }
    }
}

/// The call that rotates the vault to a new key, which signed its own adoption (`rotation_digest`).
pub fn rotation_call(account: &Address, new_key: &PublicKey, new_signature: &[u8]) -> Call {
    Call { target: *account, value: 0, data: account::rotate(&VERIFIER, new_key, new_signature) }
}

/// Whether the key words the vault answers to are this public key's.
pub fn answers_to(words: &(Hash, Hash), public_key: &PublicKey) -> bool {
    account::key_words(public_key) == *words
}


#[cfg(test)]
mod tests {
    use pollster::block_on;

    use super::*;
    use crate::chain::{Chain, MemoryStore};
    use crate::node::SendError;
    use crate::relay::tests::{ETHER, Mock, holder, setup};

    const VAULT: Address = [7; 20];

    fn sign(_: &crate::account::Message) -> Result<Vec<u8>> {
        Ok(vec![0; account::SIGNATURE_LENGTH])
    }

    fn pay() -> Vec<Call> {
        vec![Call { target: [9; 20], value: ETHER / 1000, data: Vec::new() }]
    }

    fn vault<'a>(node: &'a Mock, chain: &'a Chain, store: &'a MemoryStore) -> Wallet<'a, Mock, MemoryStore> {
        node.0.borrow_mut().balance.insert(VAULT, ETHER);
        Wallet::new(holder(node, chain, store), 1337, VAULT).unwrap()
    }

    /// A send whose answer the node lost is recorded with its plan, blocks the next, and is signed again from it.
    #[test]
    fn an_uncertain_send_can_be_signed_again() {
        let (node, chain, store) = setup();
        let wallet = vault(&node, &chain, &store);
        node.0.borrow_mut().next_send = Some(SendError::Unknown("the node did not answer: a timeout".into()));
        let error = block_on(wallet.send(&[0; 40], pay(), &sign)).unwrap_err();
        assert!(error.contains("may or may not have been sent") && error.contains("signed again"), "{error}");
        let (hash, plan) = store.plans.borrow().last().cloned().unwrap();
        assert_eq!(block_on(store.records()).unwrap()[0].hash, hash);
        assert_eq!(plan.kind, "direct");
        let refused = block_on(wallet.send(&[0; 40], pay(), &sign)).unwrap_err();
        assert!(refused.contains("has not landed yet"), "{refused}");
        let (least, _) = block_on(wallet.least_fee(&plan)).unwrap();
        let again = block_on(wallet.resign(plan, least)).unwrap();
        let refreshed = block_on(wallet.refresh()).unwrap();
        assert_eq!(refreshed.landed[0].0.hash, again.sent.hash);
        // Forgotten once landed; what is recorded now is only the return of what address 0 kept.
        let records = block_on(store.records()).unwrap();
        assert!(records.iter().all(|r| r.hash != again.sent.hash && r.kind == "sweep"));
    }

    /// A transfer stalled behind the head does not stop the head; one that funds the head does.
    #[test]
    fn a_stalled_transfer_behind_the_head_blocks_nothing() {
        let (node, chain, store) = setup();
        let wallet = vault(&node, &chain, &store);
        let (behind, head) = (chain.address(0), chain.address(1));
        {
            let mut s = node.0.borrow_mut();
            s.latest.insert(behind, 1);
            s.pool.insert((behind, 1), [5; 32]);
            s.balance.insert(behind, ETHER / 10);
            s.balance.insert(head, RELAY_FUND);
            s.sender = head;
        }
        let stalled = Record { from: behind, nonce: 1, price: 1, tip: 0, hash: [5; 32], kind: "sweep".into(), sent: 1 };
        block_on(store.add(stalled)).unwrap();
        let outcome = block_on(wallet.send(&[0; 40], pay(), &sign)).unwrap();
        let Outcome::Sent { call, sweep } = outcome else { panic!("expected the holder's call") };
        assert_eq!(call.sent.from, head);
        assert!(sweep.is_none(), "the stalled transfer is not sent again");
        // Had the head no balance, the stalled transfer would be its funding: then the send waits.
        let (node, chain, store) = setup();
        let wallet = vault(&node, &chain, &store);
        node.0.borrow_mut().latest.insert(chain.address(0), 1);
        node.0.borrow_mut().pool.insert((chain.address(0), 1), [5; 32]);
        let stalled = Record { from: chain.address(0), nonce: 1, price: 1, tip: 0, hash: [5; 32], kind: "sweep".into(), sent: 1 };
        block_on(store.add(stalled)).unwrap();
        let error = block_on(wallet.send(&[0; 40], pay(), &sign)).unwrap_err();
        assert!(error.contains("move of its balance to the head"), "{error}");
    }
}
