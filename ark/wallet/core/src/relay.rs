//! The relay chain's transactions, start to finish.
//!
//! Every transaction is signed here at its sender's confirmed nonce and recorded, with the time it was sent, before it
//! is sent. The next run settles the record first: a transaction that has landed is reported from its receipt, and a
//! run whose own relay landed sends nothing more, so that running a command again never makes its call twice.
//!
//! What happens to a transaction still unlanded is the shell's choice (`Replace`). `pqsa-relay` waits a fixed time and
//! then stops; its next run replaces the transaction at the same nonce, at least an eighth higher on each fee, whether
//! or not this node still holds it. Ark never raises a fee by itself: it shows the transaction as pending, refuses to
//! send another at its nonce, and replaces it only when the holder signs it again at a fee of the holder's choosing
//! (`resend`).

use std::cell::RefCell;

use crate::Result;
use crate::chain::{Chain, Record, Store};
use crate::eth::{Address, Fee, Hash, Transaction, checksum, ether, ether_short, hex, keccak};
use crate::node::{Block, Node, Receipt, SendError};

/// Where a run's report goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    Stdout,
    Stderr,
    /// Kept only in `said`: for tests, and for a shell that shows it itself.
    Capture,
}

/// What to do with a transaction an earlier run left unlanded.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Replace {
    /// Replace it, an eighth higher on each fee: `pqsa-relay`.
    Automatically,
    /// Leave it, and send nothing else at its nonce, until the holder signs it again: Ark.
    Never,
}

pub struct Relay<'a, N: Node, S: Store> {
    pub node: &'a N,
    pub chain: &'a Chain,
    pub store: &'a S,
    pub chain_id: u64,
    /// What the chain's transactions pay over the base fee, in wei.
    pub tip: u128,
    /// The most the chain's transactions pay per gas toward the base fee, in wei, if the holder chose it (`base_cap`):
    /// none, the node's base fee with room for it to rise.
    pub base: Option<u128>,
    /// The gas the holder's own transaction may use, if the holder chose it: none, the node's estimate (with room, on
    /// the EntryPoint path). Only the holder's calls go at it, never the chain's own moves.
    pub gas: Option<u64>,
    /// The most the holder's own transaction pays per gas toward the base fee, as its Sign and Send view showed it
    /// (`own_cap`): the chain's other transactions, a funding or a move on, go at `base_cap` still.
    pub own_base: Option<u128>,
    /// How long `publish` waits for its transaction, in seconds.
    pub wait: u64,
    pub echo: Echo,
    pub replace: Replace,
    pub said: RefCell<Vec<String>>,
}

/// The value a transaction sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// Everything the sender holds beyond the transaction's gas at its fee ceiling.
    All,
    Wei(u128),
}

/// One transaction of the chain, before its nonce and final fee are known.
#[derive(Clone, Debug)]
pub struct Plan {
    pub index: u64,
    pub to: Address,
    pub value: Value,
    pub data: Vec<u8>,
    pub gas: u64,
    pub fee: Fee,
    pub kind: String,
}

/// A transaction sent and recorded, not yet known to have landed.
#[derive(Clone, Debug)]
pub struct Sent {
    pub hash: Hash,
    pub from: Address,
    pub nonce: u64,
    pub gas: u64,
    pub fee: Fee,
    /// The value it sends.
    pub value: u128,
}

pub enum Sending {
    Sent(Sent),
    /// The sender holds too little: it must hold `need`. Nothing was sent.
    Underfunded { need: u128 },
}

pub enum Published {
    Landed { hash: Hash, receipt: Receipt, moved: u128 },
    /// The sender holds too little: it must hold `need`. Nothing was sent.
    Underfunded { need: u128 },
}

/// What `settle` found.
#[derive(Default)]
pub struct Settlement {
    /// Whether a relay of an earlier run has landed: this run must then send nothing more of its own.
    pub stop: bool,
    /// What landed, with its receipt.
    pub landed: Vec<(Record, Receipt)>,
    /// The last transaction of each sender still unlanded.
    pub waiting: Vec<Record>,
}

/// The chain's head after `prepare`, and the vault's code size.
pub struct Head {
    pub index: u64,
    pub head: Address,
    pub balance: u128,
    pub next: Address,
    pub vault_code: usize,
}

/// How many times `settle` asks for a receipt, three seconds apart, before giving up on it.
const RECEIPT_TRIES: u32 = 10;

/// Node errors meaning the transaction, or one at its nonce, is already in hand.
const ALREADY: [&str; 5] = ["nonce too low", "already known", "already imported", "known transaction", "nonce too small"];

fn outcome(success: bool) -> &'static str {
    if success { "succeeded" } else { "reverted" }
}

/// The least fee that replaces a transaction recorded as `last`, raised from `fee`: an eighth and one wei above each
/// of its fees, as nodes require of a replacement.
pub fn replacement_fee(fee: Fee, last: &Record) -> Fee {
    let bump = |old: u128| old * 9 / 8 + 1;
    match fee {
        Fee::Legacy { price } => Fee::Legacy { price: price.max(bump(last.price)) },
        Fee::Dynamic { max_fee, tip } => {
            let tip = tip.max(bump(last.tip));
            Fee::Dynamic { max_fee: max_fee.max(bump(last.price)).max(tip), tip }
        }
    }
}

impl<'a, N: Node, S: Store> Relay<'a, N, S> {
    pub async fn new(
        node: &'a N,
        chain: &'a Chain,
        store: &'a S,
        tip: u128,
        wait: u64,
        echo: Echo,
        replace: Replace,
    ) -> Result<Self> {
        let chain_id = node.chain_id().await?;
        Ok(Relay { node, chain, store, chain_id, tip, base: None, gas: None, own_base: None, wait, echo, replace, said: RefCell::new(Vec::new()) })
    }

    /// What a transaction may pay per gas toward the base fee: the holder's choice, or the node's base fee raised by
    /// `rise`, room for it to go up before the transaction lands.
    pub async fn base_cap(&self, rise: impl Fn(u128) -> u128) -> Result<u128> {
        match self.base {
            Some(base) => Ok(base),
            None => Ok(rise(self.node.base_fee().await?)),
        }
    }

    /// What the holder's own transaction pays per gas toward the base fee: as its view showed it, else `base_cap`.
    pub async fn own_cap(&self, rise: impl Fn(u128) -> u128) -> Result<u128> {
        match self.own_base {
            Some(base) => Ok(base),
            None => self.base_cap(rise).await,
        }
    }

    /// The gas the holder chose, refused below what the node estimates the signed transaction needs: one that ran out
    /// would still spend the head's one transaction, and the vault would not fund the next head.
    fn chosen_gas(&self, needed: u64) -> Result<Option<u64>> {
        match self.gas {
            Some(gas) if gas < needed => {
                Err(format!("a gas limit of {gas} is below the {needed} this transaction needs; nothing was sent."))
            }
            chosen => Ok(chosen),
        }
    }

    fn say(&self, line: String) {
        match self.echo {
            Echo::Stdout => println!("{line}"),
            Echo::Stderr => eprintln!("{line}"),
            Echo::Capture => {}
        }
        self.said.borrow_mut().push(line);
    }

    pub fn warn(&self, line: String) {
        if self.echo != Echo::Capture {
            eprintln!("{line}");
        }
        self.said.borrow_mut().push(line);
    }

    /// The legacy gas price of the chain's own transactions: the base fee with room for one block's rise (or the base
    /// fee the holder chose), and the tip.
    pub async fn chain_price(&self) -> Result<u128> {
        Ok(self.base_cap(|base| base * 9 / 8).await? + self.tip)
    }

    /// The first address of the chain that has never sent, searched from the index hint.
    pub async fn head_index(&self) -> Result<u64> {
        let mut index = self.store.hint().await?;
        while self.node.nonce(&self.chain.address(index), Block::Latest).await? > 0 {
            index += 1;
        }
        Ok(index)
    }

    /// Signs, records and sends one transaction, without waiting for it. An earlier transaction unlanded at the same
    /// nonce is replaced, or refused, as `replace` says.
    pub async fn send(&self, plan: Plan) -> Result<Sending> {
        let from = self.chain.address(plan.index);
        let nonce = self.node.nonce(&from, Block::Latest).await?;
        let earlier = self.store.at(&from, nonce).await?;
        let fee = match (earlier.last(), self.replace) {
            (None, _) => {
                if self.node.nonce(&from, Block::Pending).await? != nonce {
                    return Err(format!(
                        "{} has a transaction pending at nonce {nonce} that this tool did not send; wait for it to land.",
                        hex(&from)
                    ));
                }
                return self.sign_and_send(plan.clone(), nonce, plan.fee, true).await;
            }
            (Some(last), Replace::Automatically) => {
                let fee = replacement_fee(plan.fee, last);
                self.say(format!(
                    "  replacing {}'s earlier transaction at nonce {nonce}, at {} wei per gas ...",
                    hex(&from),
                    fee.ceiling()
                ));
                fee
            }
            (Some(last), Replace::Never) => {
                return Err(format!(
                    "{}'s {} transaction at nonce {nonce}, {}, has not landed yet. Wait for it, or sign it again at a \
                     higher fee.",
                    hex(&from),
                    last.kind,
                    hex(&last.hash)
                ));
            }
        };
        self.sign_and_send(plan, nonce, fee, false).await
    }

    /// Signs a transaction again, at the fee the holder chose, to replace the one unlanded at its nonce. Refuses a fee
    /// too low for a node to take it as a replacement, naming the least that would be.
    pub async fn resend(&self, plan: Plan) -> Result<Sending> {
        let from = self.chain.address(plan.index);
        let nonce = self.node.nonce(&from, Block::Latest).await?;
        let earlier = self.store.at(&from, nonce).await?;
        let Some(last) = earlier.last() else {
            return Err(format!("{} has nothing recorded as pending at nonce {nonce}.", hex(&from)));
        };
        let least = replacement_fee(plan.fee, last);
        if least != plan.fee {
            return Err(format!(
                "a replacement must pay at least an eighth more than {}: at least {} wei per gas.",
                hex(&last.hash),
                least.ceiling()
            ));
        }
        self.say(format!(
            "  replacing {}'s earlier transaction at nonce {nonce}, at {} wei per gas ...",
            hex(&from),
            plan.fee.ceiling()
        ));
        let fee = plan.fee;
        self.sign_and_send(plan, nonce, fee, false).await
    }

    /// The highest fee an address holding `available` for gas can bid, below `fee`, if it still clears the base fee:
    /// a relay holding less than its fund does what it can, at the risk of waiting longer for a block. A replacement
    /// never bids lower: it must pay more than what it replaces.
    async fn affordable(&self, fee: Fee, gas: u64, available: u128) -> Result<Option<Fee>> {
        let per_gas = available / u128::from(gas.max(1));
        let base = self.node.base_fee().await?;
        if per_gas <= base || per_gas >= fee.ceiling() {
            return Ok(None);
        }
        Ok(Some(match fee {
            Fee::Legacy { .. } => Fee::Legacy { price: per_gas },
            Fee::Dynamic { tip, .. } => Fee::Dynamic { max_fee: per_gas, tip: tip.min(per_gas - base) },
        }))
    }

    async fn sign_and_send(&self, plan: Plan, nonce: u64, fee: Fee, best_effort: bool) -> Result<Sending> {
        let key = self.chain.key(plan.index);
        let from = key.address();
        let balance = self.node.balance(&from).await?;
        let wanted = match plan.value {
            Value::All => 0,
            Value::Wei(v) => v,
        };
        let mut fee = fee;
        if best_effort && balance < u128::from(plan.gas) * fee.ceiling() + wanted {
            if let Some(lower) = self.affordable(fee, plan.gas, balance.saturating_sub(wanted)).await? {
                fee = lower;
            }
        }
        let cost = u128::from(plan.gas) * fee.ceiling();
        let value = match plan.value {
            Value::All if balance < cost => return Ok(Sending::Underfunded { need: cost }),
            Value::All => balance - cost,
            Value::Wei(v) if balance < cost + v => return Ok(Sending::Underfunded { need: cost + v }),
            Value::Wei(v) => v,
        };
        let kept = Plan { fee, ..plan.clone() };
        let tx = Transaction { chain_id: self.chain_id, nonce, fee, gas: plan.gas, to: plan.to, value, data: plan.data };
        let signed = tx.sign(&key)?;
        let (price, tip) = match fee {
            Fee::Legacy { price } => (price, 0),
            Fee::Dynamic { max_fee, tip } => (max_fee, tip),
        };
        let record =
            Record { from, nonce, price, tip, hash: signed.hash, kind: plan.kind.clone(), sent: self.node.now() };
        self.store.keep_plan(&signed.hash, &kept).await?;
        self.store.add(record).await?;
        match self.node.send(&signed.raw).await {
            Ok(()) => {}
            Err(SendError::Refused(message)) if ALREADY.iter().any(|a| message.to_lowercase().contains(a)) => {}
            Err(SendError::Refused(message)) => {
                self.store.forget_hash(&signed.hash).await?;
                return Err(format!("the node refused the transaction ({message}); nothing was sent."));
            }
            Err(SendError::Unknown(message)) => {
                let next = match self.replace {
                    Replace::Automatically => {
                        "Run the same command again: it reports the transaction if it has landed, and otherwise \
                         replaces it at a higher price."
                    }
                    Replace::Never => "It stays pending until it lands, or until it is signed again at a higher fee.",
                };
                return Err(format!("{message}, so {} may or may not have been sent. {next}", hex(&signed.hash)));
            }
        }
        Ok(Sending::Sent(Sent { hash: signed.hash, from, nonce, gas: plan.gas, fee, value }))
    }

    /// Sends one transaction and waits for it, up to `wait` seconds.
    pub async fn publish(&self, plan: Plan) -> Result<Published> {
        match self.send(plan).await? {
            Sending::Underfunded { need } => Ok(Published::Underfunded { need }),
            Sending::Sent(sent) => {
                self.say(format!("  sent {}, waiting for it to land ...", hex(&sent.hash)));
                let (hash, receipt) = self.finish(&sent).await?;
                Ok(Published::Landed { hash, receipt, moved: sent.value })
            }
        }
    }

    /// Looks once for a receipt of any transaction recorded for `from` at `nonce`. Once one is found, the sender's
    /// records are forgotten.
    pub async fn landed(&self, from: &Address, nonce: u64) -> Result<Option<(Hash, Receipt)>> {
        for record in self.store.at(from, nonce).await? {
            if let Some(receipt) = self.node.receipt(&record.hash).await? {
                self.store.forget_sender(from).await?;
                return Ok(Some((record.hash, receipt)));
            }
        }
        Ok(None)
    }

    /// Waits, up to `wait` seconds, until a transaction recorded at a sent transaction's nonce has a receipt: the one
    /// sent, or one an earlier run sent.
    pub async fn finish(&self, sent: &Sent) -> Result<(Hash, Receipt)> {
        let mut waited = 0;
        loop {
            if let Some((hash, receipt)) = self.landed(&sent.from, sent.nonce).await? {
                if hash != sent.hash {
                    return Err(format!(
                        "{}'s earlier transaction at nonce {}, {}, landed instead of this one, and {}. This run's call \
                         was not made.",
                        hex(&sent.from),
                        sent.nonce,
                        hex(&hash),
                        outcome(receipt.success)
                    ));
                }
                return Ok((hash, receipt));
            }
            if waited >= self.wait {
                return Err(format!(
                    "{} has not landed after {} seconds, and still may. Run the same command again: it reports the \
                     transaction if it has landed, and otherwise replaces it at a higher price.",
                    hex(&sent.hash),
                    self.wait
                ));
            }
            self.node.pause(3).await;
            waited += 3;
        }
    }

    /// Settles what earlier runs left in the pending record: reports what has landed, and forgets it.
    pub async fn settle(&self) -> Result<Settlement> {
        let records = self.store.records().await?;
        let mut senders: Vec<Address> = Vec::new();
        for record in &records {
            if !senders.contains(&record.from) {
                senders.push(record.from);
            }
        }
        let mut settlement = Settlement::default();
        for from in senders {
            let mine: Vec<&Record> = records.iter().filter(|r| r.from == from).collect();
            let last = (*mine.last().expect("a sender has a record")).clone();
            let (nonce, kind) = (last.nonce, last.kind.clone());
            if self.node.nonce(&from, Block::Latest).await? > nonce {
                // A node behind a load balancer can show the spent nonce before it has the receipt: ask again,
                // and keep the record until a receipt is found, so that no later run takes the call as unmade.
                let mut found = None;
                for attempt in 0..RECEIPT_TRIES {
                    if attempt > 0 {
                        self.node.pause(3).await;
                    }
                    for record in &mine {
                        if let Some(receipt) = self.node.receipt(&record.hash).await? {
                            found = Some(((*record).clone(), receipt));
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
                let Some((record, receipt)) = found else {
                    let hashes: Vec<String> = mine.iter().map(|r| hex(&r.hash)).collect();
                    return Err(format!(
                        "{} has spent nonce {nonce}, but none of the transactions an earlier run recorded for it ({}) \
                         has a receipt here. Look them up on an explorer before running anything again; they stay \
                         recorded in {}.",
                        hex(&from),
                        hashes.join(", "),
                        self.store.describe()
                    ));
                };
                self.store.forget_sender(&from).await?;
                if kind == "sweep" {
                    self.say(format!(
                        "  the transfer an earlier run left waiting, {}, has landed and {}",
                        hex(&record.hash),
                        outcome(receipt.success)
                    ));
                } else {
                    self.warn(format!(
                        "The {kind} relay an earlier run left waiting, {}, has landed and {}.",
                        hex(&record.hash),
                        outcome(receipt.success)
                    ));
                    self.report_operations(&receipt);
                    settlement.stop = true;
                }
                settlement.landed.push((record, receipt));
                continue;
            }
            let pooled = self.node.nonce(&from, Block::Pending).await? > nonce;
            match (pooled, self.replace) {
                (true, Replace::Automatically) => self.say(format!(
                    "  the {kind} transaction an earlier run left waiting, from {}, is still pending; this run \
                     replaces it",
                    hex(&from)
                )),
                (false, Replace::Automatically) => self.say(format!(
                    "  the {kind} transaction an earlier run left waiting, from {}, is not pending here; this run \
                     sends afresh, priced to replace it wherever it is still pooled",
                    hex(&from)
                )),
                (true, Replace::Never) => self.say(format!(
                    "  the {kind} transaction {} is still pending; it stays until it lands or is signed again at a \
                     higher fee",
                    hex(&last.hash)
                )),
                (false, Replace::Never) => self.say(format!(
                    "  the {kind} transaction {} is not pending at this node; sign it again to send it afresh",
                    hex(&last.hash)
                )),
            }
            settlement.waiting.push(last);
        }
        Ok(settlement)
    }

    /// Reports each user operation the EntryPoint logged in a receipt; returns their hashes and whether each call
    /// succeeded.
    pub fn report_operations(&self, receipt: &Receipt) -> Vec<(Hash, bool)> {
        operations(receipt)
            .into_iter()
            .map(|op| {
                self.say(op.line());
                (op.hash, op.success)
            })
            .collect()
    }

    /// The plan that moves the whole balance of chain address `index` to `to`, at exactly the gas the node estimates.
    pub async fn sweep_plan(&self, index: u64, to: &Address) -> Result<Plan> {
        let from = self.chain.address(index);
        let gas = match self.node.estimate(&from, to, 1, &[]).await? {
            Ok(gas) => gas,
            Err(message) => {
                self.warn(format!("  {message}"));
                return Err(format!(
                    "relay address {index}'s balance cannot be moved to {}; make relay-sweep retries it.",
                    checksum(to)
                ));
            }
        };
        let fee = Fee::Legacy { price: self.chain_price().await? };
        Ok(Plan { index, to: *to, value: Value::All, data: Vec::new(), gas, fee, kind: "sweep".into() })
    }

    /// Moves the whole balance of chain address `index` to `to`, and waits for it.
    pub async fn sweep(&self, index: u64, to: &Address) -> Result<()> {
        let plan = self.sweep_plan(index, to).await?;
        match self.publish(plan).await? {
            Published::Landed { hash, receipt, moved } => {
                if !receipt.success {
                    return Err(format!("moving relay address {index}'s balance reverted; see cast run {}.", hex(&hash)));
                }
                self.say(format!("  swept {moved} wei to {}", checksum(to)));
            }
            Published::Underfunded { .. } => {
                self.say(format!("  swept nothing: relay address {index} holds less than the transfer's gas"));
            }
        }
        Ok(())
    }

    /// What the address before the head should do with its balance before the next relay: move it to the head, if
    /// its relay reverted and so never funded the head; otherwise, if it is worth a transfer, to the vault.
    pub async fn prior_move(&self, index: u64, head_balance: u128, vault: &Address) -> Result<Option<Address>> {
        if index == 0 {
            return Ok(None);
        }
        let prior_balance = self.node.balance(&self.chain.address(index - 1)).await?;
        if prior_balance != 0 && head_balance == 0 {
            return Ok(Some(self.chain.address(index)));
        }
        if prior_balance > 30_000 * self.chain_price().await? {
            return Ok(Some(*vault));
        }
        Ok(None)
    }

    /// Readies a relay: settles the pending record, finds the head, and moves on what the address before it holds
    /// (`prior_move`). Refuses to go on when an earlier run's relay has landed.
    pub async fn prepare(&self, vault: &Address) -> Result<Head> {
        let stop = self.settle().await?.stop;
        let index = self.head_index().await?;
        let head = self.chain.address(index);
        let mut balance = self.node.balance(&head).await?;
        match self.prior_move(index, balance, vault).await? {
            Some(to) if to == head => {
                self.say(format!(
                    "  relay address {} never funded the head; moving its balance to the head ...",
                    index - 1
                ));
                self.sweep(index - 1, &head).await?;
                balance = self.node.balance(&head).await?;
            }
            Some(to) => {
                self.say(format!("  returning what relay address {} kept to the vault ...", index - 1));
                self.sweep(index - 1, &to).await?;
            }
            None => {}
        }
        if stop {
            return Err("This run sends nothing more; run it again for another operation.".into());
        }
        let next = self.chain.address(index + 1);
        Ok(Head { index, head, balance, next, vault_code: self.node.code_size(vault).await? })
    }

    async fn unmoved_head(&self, index: u64) -> Result<Address> {
        let head = self.chain.address(index);
        if self.node.nonce(&head, Block::Latest).await? != 0 {
            return Err(format!("relay address {index} has sent since this run began; run it again."));
        }
        Ok(head)
    }

    /// The direct path's transaction: the head sends the vault a signed direct execution, and everything it holds
    /// beyond the transaction's gas, at the gas the holder chose, else exactly the gas the node estimates.
    pub async fn direct_plan(&self, index: u64, vault: &Address, data: Vec<u8>) -> Result<Plan> {
        let head = self.unmoved_head(index).await?;
        let gas = match self.node.estimate(&head, vault, 1, &data).await? {
            Ok(gas) => gas,
            Err(message) => {
                self.warn(format!("  {message}"));
                return Err("the direct execution would fail; nothing was sent.".into());
            }
        };
        let gas = self.chosen_gas(gas)?.unwrap_or(gas);
        let fee = Fee::Legacy { price: self.own_cap(|base| base * 9 / 8).await? + self.tip };
        Ok(Plan { index, to: *vault, value: Value::All, data, gas, fee, kind: "direct".into() })
    }

    /// What a direct path's shortfall says.
    pub async fn direct_shortfall(&self, index: u64, gas: u64, need: u128) -> Result<String> {
        let head = self.chain.address(index);
        let held = self.node.balance(&head).await?;
        Ok(format!(
            "at today's fees this call needs {} Ether up front ({gas} gas), and the head {} holds {}. Send it {} more, \
             from any wallet, and run this again; what it does not spend goes to the vault.",
            ether(need),
            checksum(&head),
            ether(held),
            ether(need.saturating_sub(held))
        ))
    }

    /// The direct path, start to finish: `direct_plan`, sent and waited for.
    pub async fn direct(&self, index: u64, vault: &Address, data: Vec<u8>, fund: u128) -> Result<()> {
        let plan = self.direct_plan(index, vault, data).await?;
        let gas = plan.gas;
        let next = self.chain.address(index + 1);
        self.say("Submitting directly to the vault ...".into());
        match self.publish(plan).await? {
            Published::Underfunded { need } => Err(self.direct_shortfall(index, gas, need).await?),
            Published::Landed { hash, receipt, .. } => {
                self.store.set_hint(index + 1).await?;
                let left = self.node.balance(&self.chain.address(index)).await?;
                let next_balance = self.node.balance(&next).await?;
                self.say(format!("  transaction {}, {} of {gas} gas", hex(&hash), receipt.gas_used));
                self.say(format!(
                    "  relay address {index} keeps {left} wei, its unused gas; the next, {}, holds {} Ether",
                    checksum(&next),
                    ether(next_balance)
                ));
                if !receipt.success {
                    return Err(format!(
                        "the direct execution reverted; see cast run {}. The next relay moves the head's balance on.",
                        hex(&hash)
                    ));
                }
                if next_balance != fund {
                    self.warn("  WARNING: the next head does not hold RELAY_FUND.".into());
                }
                self.say("  the call succeeded".into());
                Ok(())
            }
        }
    }

    /// The EntryPoint path's transaction: the head submits `handleOps`, with the gas the holder chose, else three tenths
    /// more than the node estimates, at twice the base fee (or the base fee the holder chose) and the tip.
    pub async fn entry_point_plan(&self, index: u64, entry_point: &Address, data: Vec<u8>) -> Result<Plan> {
        let head = self.unmoved_head(index).await?;
        let estimate = match self.node.estimate(&head, entry_point, 0, &data).await? {
            Ok(gas) => gas,
            Err(message) => {
                self.warn(format!("  {message}"));
                return Err("the relay would fail; nothing was sent.".into());
            }
        };
        let gas = self.chosen_gas(estimate)?.unwrap_or(estimate * 13 / 10);
        let fee = Fee::Dynamic { max_fee: self.own_cap(|base| 2 * base).await? + self.tip, tip: self.tip };
        Ok(Plan { index, to: *entry_point, value: Value::Wei(0), data, gas, fee, kind: "EntryPoint".into() })
    }

    /// What an EntryPoint relay's shortfall says.
    pub async fn entry_point_shortfall(&self, index: u64, need: u128) -> Result<String> {
        let head = self.chain.address(index);
        let held = self.node.balance(&head).await?;
        Ok(format!(
            "at today's fees this relay needs {} Ether up front, and the head {} holds {}. Send it {} more, from any \
             wallet, and run this again; the vault gets back what it does not spend.",
            ether(need),
            checksum(&head),
            ether(held),
            ether(need.saturating_sub(held))
        ))
    }

    /// The EntryPoint path, start to finish: the head submits `handleOps` with the vault as beneficiary, then returns
    /// what it has left to the vault. `require` names operations that must have succeeded.
    pub async fn entry_point(&self, relay: EntryPointRelay) -> Result<()> {
        let EntryPointRelay { index, vault, entry_point, data, fund, require, strict } = relay;
        let plan = self.entry_point_plan(index, &entry_point, data).await?;
        let head = self.chain.address(index);
        let next = self.chain.address(index + 1);
        let (hash, receipt) = match self.publish(plan).await? {
            Published::Underfunded { need } => return Err(self.entry_point_shortfall(index, need).await?),
            Published::Landed { hash, receipt, .. } => (hash, receipt),
        };
        self.say(format!("  transaction {}, {} gas", hex(&hash), receipt.gas_used));
        let results = self.report_operations(&receipt);
        self.sweep(index, &vault).await?;
        self.store.set_hint(index + 1).await?;
        let left = self.node.balance(&head).await?;
        let next_balance = self.node.balance(&next).await?;
        self.say(format!(
            "  relay address {index} holds {left} wei; the next, {}, holds {} Ether",
            checksum(&next),
            ether(next_balance)
        ));
        if left != 0 {
            self.warn(format!("  WARNING: relay address {index} kept {left} wei"));
        }
        if next_balance != fund {
            self.warn(format!(
                "  WARNING: the next head does not hold RELAY_FUND; the vault's operation may have reverted. Send {} {} \
                 Ether.",
                checksum(&next),
                ether_short(fund)
            ));
        }
        if strict && (left != 0 || next_balance != fund) {
            return Err("the relay left the chain other than it should (strict).".into());
        }
        check_relay(&hash, &receipt, &results, &require)
    }

    /// `relay-address`: the head, its balance, the address after it, and what the address before it kept.
    pub async fn address(&self, fund: u128) -> Result<()> {
        let index = self.head_index().await?;
        let head = self.chain.address(index);
        let balance = self.node.balance(&head).await?;
        let prior_balance = if index > 0 { self.node.balance(&self.chain.address(index - 1)).await? } else { 0 };
        let fund = ether_short(fund);
        self.say(format!("  head {} (address {index} of the chain): it submits the next relay", checksum(&head)));
        self.say(format!("  balance {} Ether", ether(balance)));
        self.say(format!(
            "  after it {} (address {}): the next relay funds it with {fund} Ether",
            checksum(&self.chain.address(index + 1)),
            index + 1
        ));
        if balance == 0 && prior_balance != 0 {
            self.say(format!(
                "  The head holds nothing because address {}'s relay never funded it: the next relay, or",
                index - 1
            ));
            self.say(format!("  make relay-sweep, moves address {}'s {prior_balance} wei to the head.", index - 1));
        } else if balance == 0 {
            self.say(format!("  Send the head {fund} Ether once; the vault funds every head after it."));
        }
        self.say("  A call that costs more than the head holds is refused with how much more to send the head; on the".into());
        self.say("  direct path, whatever the head does not spend on gas goes to the vault.".into());
        if prior_balance != 0 && balance != 0 {
            self.say(format!("  address {} kept {prior_balance} wei, its unused gas", index - 1));
        }
        for record in self.store.records().await? {
            self.say(format!(
                "  recorded, not yet settled: the {} transaction {} from {} at nonce {}; the next command settles it",
                record.kind,
                hex(&record.hash),
                hex(&record.from),
                record.nonce
            ));
        }
        Ok(())
    }

    /// `relay-sweep`: moves what the address before the head holds, to the head if the head holds nothing, else to
    /// the vault.
    pub async fn relay_sweep(&self, vault: &Address) -> Result<()> {
        self.settle().await?;
        let index = self.head_index().await?;
        if index == 0 {
            self.say("Nothing to move.".into());
            return Ok(());
        }
        let head = self.chain.address(index);
        if self.node.balance(&self.chain.address(index - 1)).await? == 0 {
            self.say("Nothing to move.".into());
            return Ok(());
        }
        let to = if self.node.balance(&head).await? == 0 { head } else { *vault };
        self.sweep(index - 1, &to).await
    }
}

/// A user operation a relay carried, from its `UserOperationEvent`.
pub struct Operation {
    pub hash: Hash,
    pub sender: Address,
    pub success: bool,
}

impl Operation {
    pub fn line(&self) -> String {
        format!(
            "  {} of {} {}",
            hex(&self.hash),
            hex(&self.sender),
            if self.success { "succeeded" } else { "was paid for, but its call reverted" }
        )
    }
}

/// The user operations a relay's receipt holds: the `UserOperationEvent`s emitted by the contract the transaction
/// called, the EntryPoint. An operation's own call can emit a log of the same shape from any other address, so no
/// other is believed.
pub fn operations(receipt: &Receipt) -> Vec<Operation> {
    let event = keccak(b"UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    receipt
        .logs
        .iter()
        .filter(|log| {
            Some(log.address) == receipt.to && log.topics.len() >= 3 && log.topics[0] == event && log.data.len() >= 64
        })
        .map(|log| Operation {
            hash: log.topics[1],
            sender: log.topics[2][12..].try_into().expect("20 bytes"),
            success: log.data[32..64].iter().any(|&b| b != 0),
        })
        .collect()
}

/// What `entry_point` relays.
pub struct EntryPointRelay {
    pub index: u64,
    pub vault: Address,
    pub entry_point: Address,
    pub data: Vec<u8>,
    pub fund: u128,
    pub require: Vec<Hash>,
    pub strict: bool,
}

/// Fails when a relay's transaction failed, or an operation it had to carry did not succeed.
pub fn check_relay(hash: &Hash, receipt: &Receipt, results: &[(Hash, bool)], require: &[Hash]) -> Result<()> {
    if !receipt.success {
        return Err(format!("the transaction failed; see cast run {}.", hex(hash)));
    }
    for required in require {
        if !results.contains(&(*required, true)) {
            return Err(format!("the operation {} did not succeed.", hex(required)));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;
    use std::collections::HashMap;

    use pollster::block_on;

    use super::*;
    use crate::chain::MemoryStore;

    /// A scripted node. Transactions go to a pool, one per sender and nonce, until mined; `automine` mines on send.
    #[derive(Default)]
    pub(crate) struct State {
        pub(crate) latest: HashMap<Address, u64>,
        pub(crate) pool: HashMap<(Address, u64), Hash>,
        pub(crate) balance: HashMap<Address, u128>,
        pub(crate) receipts: HashMap<Hash, Receipt>,
        pub(crate) automine: bool,
        /// What the next send answers, once.
        pub(crate) next_send: Option<SendError>,
        /// Run at each pause, once each, in order.
        pub(crate) on_pause: Vec<Box<dyn FnOnce(&mut State)>>,
        pub(crate) sent: Vec<Hash>,
        pub(crate) sender: Address,
    }

    impl State {
        fn land(&mut self, hash: Hash, success: bool) {
            let from = self.sender;
            let nonce = self.latest.entry(from).or_default();
            self.pool.remove(&(from, *nonce));
            *nonce += 1;
            self.receipts.insert(hash, Receipt { success, gas_used: 21000, to: None, logs: Vec::new() });
        }
    }

    pub(crate) struct Mock(pub(crate) RefCell<State>, pub(crate) Cell<u64>);

    impl Node for Mock {
        async fn chain_id(&self) -> Result<u64> {
            Ok(1337)
        }
        async fn nonce(&self, address: &Address, block: Block) -> Result<u64> {
            let s = self.0.borrow();
            let latest = s.latest.get(address).copied().unwrap_or(0);
            Ok(match block {
                Block::Latest => latest,
                Block::Pending => latest + u64::from(s.pool.contains_key(&(*address, latest))),
            })
        }
        async fn balance(&self, address: &Address) -> Result<u128> {
            Ok(self.0.borrow().balance.get(address).copied().unwrap_or(0))
        }
        async fn code_size(&self, _: &Address) -> Result<usize> {
            Ok(44)
        }
        async fn base_fee(&self) -> Result<u128> {
            Ok(1_000_000_000)
        }
        async fn estimate(&self, _: &Address, _: &Address, _: u128, _: &[u8]) -> Result<Result<u64>> {
            Ok(Ok(21000))
        }
        async fn estimate_over(&self, _: &Address, _: &Address, _: u128, _: &[u8], _: &serde_json::Value) -> Result<Result<u64>> {
            Ok(Ok(21000))
        }
        async fn send(&self, raw: &[u8]) -> std::result::Result<(), SendError> {
            let mut s = self.0.borrow_mut();
            if let Some(answer) = s.next_send.take() {
                return Err(answer);
            }
            let hash = keccak(raw);
            s.sent.push(hash);
            if s.automine {
                s.land(hash, true);
            } else {
                let from = s.sender;
                let nonce = s.latest.get(&from).copied().unwrap_or(0);
                s.pool.insert((from, nonce), hash);
            }
            Ok(())
        }
        async fn receipt(&self, hash: &Hash) -> Result<Option<Receipt>> {
            Ok(self.0.borrow().receipts.get(hash).cloned())
        }
        async fn call(&self, _: &Address, _: &[u8]) -> Result<Result<Vec<u8>>> {
            // One zero word: a direct nonce, or an EntryPoint nonce, of 0.
            Ok(Ok(vec![0; 32]))
        }
        async fn pause(&self, seconds: u64) {
            self.1.set(self.1.get() + seconds);
            let mut s = self.0.borrow_mut();
            if !s.on_pause.is_empty() {
                let step = s.on_pause.remove(0);
                step(&mut s);
            }
        }
        fn now(&self) -> u64 {
            self.1.get()
        }
    }

    pub(crate) const ETHER: u128 = 1_000_000_000_000_000_000;

    pub(crate) fn setup() -> (Mock, Chain, MemoryStore) {
        let chain = Chain::new([0x5e; 32]);
        let mut state = State { automine: true, sender: chain.address(0), ..State::default() };
        state.balance.insert(chain.address(0), ETHER / 100);
        (Mock(RefCell::new(state), Cell::new(1_000)), chain, MemoryStore::default())
    }

    fn relay<'a>(node: &'a Mock, chain: &'a Chain, store: &'a MemoryStore) -> Relay<'a, Mock, MemoryStore> {
        block_on(Relay::new(node, chain, store, 100_000_000, 6, Echo::Capture, Replace::Automatically)).unwrap()
    }

    pub(crate) fn holder<'a>(node: &'a Mock, chain: &'a Chain, store: &'a MemoryStore) -> Relay<'a, Mock, MemoryStore> {
        block_on(Relay::new(node, chain, store, 100_000_000, 6, Echo::Capture, Replace::Never)).unwrap()
    }

    fn plan() -> Plan {
        Plan {
            index: 0,
            to: [9; 20],
            value: Value::All,
            data: vec![1, 2, 3],
            gas: 21000,
            fee: Fee::Legacy { price: 1_000_000_000 },
            kind: "direct".into(),
        }
    }

    fn said(relay: &Relay<Mock, MemoryStore>, text: &str) -> bool {
        relay.said.borrow().iter().any(|line| line.contains(text))
    }

    fn records(store: &MemoryStore) -> Vec<Record> {
        store.records.borrow().clone()
    }

    /// Stalls a first run: the transaction waits in the pool, and the run stops with it recorded.
    fn stall(node: &Mock, chain: &Chain, store: &MemoryStore) -> Hash {
        node.0.borrow_mut().automine = false;
        let error = block_on(relay(node, chain, store).publish(plan())).err().unwrap();
        assert!(error.contains("has not landed after 6 seconds"), "{error}");
        assert_eq!(records(store).len(), 1);
        *node.0.borrow().sent.last().unwrap()
    }

    #[test]
    fn lands_and_forgets() {
        let (node, chain, store) = setup();
        let Published::Landed { moved, .. } = block_on(relay(&node, &chain, &store).publish(plan())).unwrap() else {
            panic!()
        };
        assert_eq!(moved, ETHER / 100 - 21000 * 1_000_000_000);
        assert!(records(&store).is_empty());
    }

    #[test]
    fn a_record_carries_when_it_was_sent() {
        let (node, chain, store) = setup();
        stall(&node, &chain, &store);
        assert_eq!(records(&store)[0].sent, 1_000);
    }

    #[test]
    fn rerun_replaces_a_stalled_transaction() {
        let (node, chain, store) = setup();
        let old = stall(&node, &chain, &store);
        node.0.borrow_mut().on_pause.push(Box::new(|s| {
            let current = s.pool[&(s.sender, 0)];
            s.land(current, true);
        }));
        let r = relay(&node, &chain, &store);
        assert!(!block_on(r.settle()).unwrap().stop);
        assert!(said(&r, "is still pending; this run replaces it"));
        let Published::Landed { hash, .. } = block_on(r.publish(plan())).unwrap() else { panic!() };
        assert_ne!(hash, old);
        assert!(said(&r, "replacing"));
        assert_eq!(node.0.borrow().sent.len(), 2);
        assert!(records(&store).is_empty());
        assert!(node.0.borrow().receipts.get(&old).is_none());
    }

    #[test]
    fn replacement_bumps_each_fee() {
        let (node, chain, store) = setup();
        node.0.borrow_mut().automine = false;
        let mut dynamic = plan();
        dynamic.fee = Fee::Dynamic { max_fee: 3_000_000_000, tip: 100_000_000 };
        dynamic.value = Value::Wei(0);
        dynamic.kind = "EntryPoint".into();
        let _ = block_on(relay(&node, &chain, &store).publish(dynamic.clone())).err().unwrap();
        let first = records(&store)[0].clone();
        let _ = block_on(relay(&node, &chain, &store).publish(dynamic)).err().unwrap();
        let second = records(&store)[1].clone();
        assert_eq!(second.nonce, first.nonce);
        assert!(second.price > first.price * 9 / 8, "{} after {}", second.price, first.price);
        assert!(second.tip > first.tip * 9 / 8, "{} after {}", second.tip, first.tip);
    }

    #[test]
    fn landed_before_the_rerun_stops_it() {
        let (node, chain, store) = setup();
        let old = stall(&node, &chain, &store);
        node.0.borrow_mut().land(old, true);
        let r = relay(&node, &chain, &store);
        let settlement = block_on(r.settle()).unwrap();
        assert!(settlement.stop);
        assert_eq!(settlement.landed.len(), 1);
        assert!(said(&r, "has landed and succeeded"));
        assert!(records(&store).is_empty());
        assert_eq!(node.0.borrow().sent.len(), 1);
    }

    #[test]
    fn a_landed_sweep_does_not_stop_the_run() {
        let (node, chain, store) = setup();
        node.0.borrow_mut().automine = false;
        let mut sweep = plan();
        sweep.kind = "sweep".into();
        let _ = block_on(relay(&node, &chain, &store).publish(sweep)).err().unwrap();
        let old = *node.0.borrow().sent.last().unwrap();
        node.0.borrow_mut().land(old, true);
        let r = relay(&node, &chain, &store);
        assert!(!block_on(r.settle()).unwrap().stop);
        assert!(said(&r, "the transfer an earlier run left waiting"));
    }

    #[test]
    fn the_original_landing_over_its_replacement_is_reported() {
        let (node, chain, store) = setup();
        let old = stall(&node, &chain, &store);
        node.0.borrow_mut().on_pause.push(Box::new(move |s| s.land(old, true)));
        let error = block_on(relay(&node, &chain, &store).publish(plan())).err().unwrap();
        assert!(error.contains("landed instead of this one, and succeeded"), "{error}");
        assert!(records(&store).is_empty());
    }

    #[test]
    fn a_dropped_transaction_is_still_outbid() {
        let (node, chain, store) = setup();
        stall(&node, &chain, &store);
        node.0.borrow_mut().pool.clear();
        let r = relay(&node, &chain, &store);
        assert!(!block_on(r.settle()).unwrap().stop);
        assert!(said(&r, "is not pending here; this run sends afresh"));
        assert_eq!(records(&store).len(), 1);
        node.0.borrow_mut().automine = true;
        block_on(r.publish(plan())).unwrap();
        assert!(said(&r, "replacing"));
    }

    #[test]
    fn a_refusal_is_forgotten_and_silence_is_kept() {
        let (node, chain, store) = setup();
        node.0.borrow_mut().next_send = Some(SendError::Refused("insufficient funds".into()));
        let error = block_on(relay(&node, &chain, &store).publish(plan())).err().unwrap();
        assert!(error.contains("refused"), "{error}");
        assert!(records(&store).is_empty());
        node.0.borrow_mut().next_send = Some(SendError::Unknown("the node did not answer: a timeout".into()));
        let error = block_on(relay(&node, &chain, &store).publish(plan())).err().unwrap();
        assert!(error.contains("may or may not have been sent"), "{error}");
        assert_eq!(records(&store).len(), 1);
        // Its plan was kept before it was sent, at the fee it was signed at.
        let plans = store.plans.borrow();
        let (hash, kept) = plans.last().unwrap();
        assert_eq!(*hash, records(&store)[0].hash);
        assert_eq!(kept.fee.ceiling(), records(&store)[0].price);
        assert_eq!(kept.data, plan().data);
    }

    #[test]
    fn already_known_is_waited_on() {
        let (node, chain, store) = setup();
        node.0.borrow_mut().next_send = Some(SendError::Refused("already known".into()));
        node.0.borrow_mut().automine = false;
        let error = block_on(relay(&node, &chain, &store).publish(plan())).err().unwrap();
        assert!(error.contains("has not landed"), "{error}");
        assert_eq!(records(&store).len(), 1);
    }

    #[test]
    fn a_transaction_this_tool_did_not_send_is_left_alone() {
        let (node, chain, store) = setup();
        let sender = chain.address(0);
        node.0.borrow_mut().pool.insert((sender, 0), [7; 32]);
        let error = block_on(relay(&node, &chain, &store).publish(plan())).err().unwrap();
        assert!(error.contains("that this tool did not send"), "{error}");
        assert!(node.0.borrow().sent.is_empty());
    }

    #[test]
    fn a_spent_nonce_without_a_receipt_is_not_guessed_at() {
        let (node, chain, store) = setup();
        stall(&node, &chain, &store);
        node.0.borrow_mut().latest.insert(chain.address(0), 1);
        let error = block_on(relay(&node, &chain, &store).settle()).err().unwrap();
        assert!(error.contains("Look them up"), "{error}");
        assert_eq!(records(&store).len(), 1, "the record survives");
        let error = block_on(relay(&node, &chain, &store).settle()).err().unwrap();
        assert!(error.contains("Look them up"), "{error}");
    }

    /// A receipt that turns up late, as from a load-balanced node, is waited for.
    #[test]
    fn a_late_receipt_is_waited_for() {
        let (node, chain, store) = setup();
        let old = stall(&node, &chain, &store);
        node.0.borrow_mut().latest.insert(chain.address(0), 1);
        node.0.borrow_mut().on_pause.push(Box::new(|_| {}));
        node.0.borrow_mut().on_pause.push(Box::new(move |s| {
            s.receipts.insert(old, Receipt { success: true, gas_used: 21000, to: None, logs: Vec::new() });
        }));
        let r = relay(&node, &chain, &store);
        assert!(block_on(r.settle()).unwrap().stop);
        assert!(said(&r, "has landed and succeeded"));
        assert!(records(&store).is_empty());
    }

    #[test]
    fn too_little_sends_nothing() {
        let (node, chain, store) = setup();
        node.0.borrow_mut().balance.insert(chain.address(0), 1000);
        let Published::Underfunded { need } = block_on(relay(&node, &chain, &store).publish(plan())).unwrap() else {
            panic!()
        };
        assert_eq!(need, 21000 * 1_000_000_000);
        assert!(node.0.borrow().sent.is_empty());
        assert!(records(&store).is_empty());
    }

    /// Ark's way: a stalled transaction is reported and left; nothing else is sent at its nonce, however long it waits.
    #[test]
    fn the_holder_is_never_bid_up_by_waking() {
        let (node, chain, store) = setup();
        node.0.borrow_mut().automine = false;
        let r = holder(&node, &chain, &store);
        let Sending::Sent(sent) = block_on(r.send(plan())).unwrap() else { panic!() };
        // Wakes, long after RELAY_WAIT.
        for _ in 0..5 {
            node.1.set(node.1.get() + 3_600);
            let w = holder(&node, &chain, &store);
            let settlement = block_on(w.settle()).unwrap();
            assert!(!settlement.stop);
            assert_eq!(settlement.waiting.len(), 1);
            assert!(said(&w, "is still pending; it stays until it lands or is signed again"));
            let error = block_on(w.send(plan())).err().unwrap();
            assert!(error.contains("has not landed yet"), "{error}");
        }
        assert_eq!(node.0.borrow().sent, vec![sent.hash]);
        assert_eq!(records(&store).len(), 1);
        assert_eq!(records(&store)[0].price, 1_000_000_000);
        // Once it lands, the wake reports it.
        node.0.borrow_mut().land(sent.hash, true);
        let w = holder(&node, &chain, &store);
        let settlement = block_on(w.settle()).unwrap();
        assert_eq!(settlement.landed.len(), 1);
        assert!(records(&store).is_empty());
    }

    /// The holder signs a stalled transaction again at a fee of their choosing; one too low to replace it is refused
    /// with the least that would.
    #[test]
    fn the_holder_replaces_at_a_chosen_fee() {
        let (node, chain, store) = setup();
        node.0.borrow_mut().automine = false;
        let r = holder(&node, &chain, &store);
        let Sending::Sent(first) = block_on(r.send(plan())).unwrap() else { panic!() };
        let mut low = plan();
        low.fee = Fee::Legacy { price: 1_100_000_000 };
        let error = block_on(r.resend(low)).err().unwrap();
        assert!(error.contains("at least 1125000001 wei per gas"), "{error}");
        let mut chosen = plan();
        chosen.fee = Fee::Legacy { price: 2_000_000_000 };
        let Sending::Sent(second) = block_on(r.resend(chosen)).unwrap() else { panic!() };
        assert_eq!(second.nonce, first.nonce);
        assert_eq!(records(&store).len(), 2);
        assert_eq!(records(&store)[1].price, 2_000_000_000);
        node.0.borrow_mut().land(second.hash, true);
        assert_eq!(block_on(r.landed(&first.from, first.nonce)).unwrap().unwrap().0, second.hash);
        assert!(records(&store).is_empty());
        let error = block_on(r.resend(plan())).err().unwrap();
        assert!(error.contains("nothing recorded as pending"), "{error}");
    }

    /// Only the EntryPoint's own events count: an operation's call can forge one from anywhere else.
    #[test]
    fn operations_come_only_from_the_called_contract() {
        use crate::node::Log;
        let event = keccak(b"UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
        let log = |address: Address, op: u8, success: bool| {
            let mut data = vec![0u8; 128];
            data[63] = u8::from(success);
            let mut sender = [0u8; 32];
            sender[12..].copy_from_slice(&[0xaa; 20]);
            Log { address, topics: vec![event, [op; 32], sender, [0; 32]], data }
        };
        let entry_point = [0x43; 20];
        let receipt = Receipt {
            success: true,
            gas_used: 1,
            to: Some(entry_point),
            logs: vec![log(entry_point, 1, true), log([0x66; 20], 2, true), log(entry_point, 3, false)],
        };
        let found: Vec<(Hash, bool)> = operations(&receipt).iter().map(|op| (op.hash, op.success)).collect();
        assert_eq!(found, vec![([1; 32], true), ([3; 32], false)]);
        assert!(check_relay(&[0; 32], &receipt, &found, &[[1; 32]]).is_ok());
        assert!(check_relay(&[0; 32], &receipt, &found, &[[2; 32]]).is_err());
        assert!(check_relay(&[0; 32], &receipt, &found, &[[3; 32]]).is_err());
    }

    #[test]
    fn the_head_is_the_first_address_never_sent_from() {
        let (node, chain, store) = setup();
        for i in 0..3 {
            node.0.borrow_mut().latest.insert(chain.address(i), 1);
        }
        assert_eq!(block_on(relay(&node, &chain, &store).head_index()).unwrap(), 3);
        store.hint.set(2);
        node.0.borrow_mut().latest.insert(chain.address(3), 1);
        assert_eq!(block_on(relay(&node, &chain, &store).head_index()).unwrap(), 4);
    }
}
