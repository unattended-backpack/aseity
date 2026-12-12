//! `pqsa-relay`: the relay chain of a post-quantum smart account.
//!
//! A chain of ordinary addresses, derived from a seed, submits the holder's operations: each address once, directly
//! to the vault (`executeSigned`), or through the EntryPoint (`handleOps`). This tool holds the seed, finds the head,
//! signs the chain's transactions at their confirmed nonces, sends them, waits for them, replaces those that stall,
//! and moves what each address has left on. It never holds a leanSPHINCS key: the signer, `pqsa`, signs operations.
//! The node is `ETH_RPC_URL`'s, read from the environment so that it never meets a command line.
//!
//! ```text
//! pqsa-relay seed       <seed>                          make a seed, readable only by its owner
//! pqsa-relay address    <seed> --fund WEI               print the head and the address after it
//! pqsa-relay prepare    <seed> --vault A --tip WEI --wait S
//!                                                       settle, move what the address before the head holds,
//!                                                       and print: index head balance next vault-code-size
//! pqsa-relay direct     <seed> --index N --vault A --data FILE --fund WEI --tip WEI --wait S
//! pqsa-relay entrypoint <seed> --index N --vault A --entrypoint A --data FILE --fund WEI --tip WEI --wait S
//!                                                       [--require OPHASH]... [--strict]
//! pqsa-relay sweep      <seed> --vault A --tip WEI --wait S
//! pqsa-relay report     --tx HASH [--require OPHASH]...  a relay's operations, from its receipt
//! ```

mod files;
mod http;
#[cfg(test)]
mod local;

use std::collections::HashMap;
use std::path::Path;
use std::process::ExitCode;

use ark_core::Result;
use ark_core::eth::{Address, Hash, checksum, hex, unhex, unhex_fixed};
use ark_core::node::{Host, Node, Rpc};
use ark_core::relay::{self, Echo, EntryPointRelay, Relay, Replace, check_relay};
use files::Seed;
use pollster::block_on;

const USAGE: &str = "usage:
  pqsa-relay seed       <seed>
  pqsa-relay address    <seed> --fund WEI
  pqsa-relay prepare    <seed> --vault ADDRESS --tip WEI --wait SECONDS
  pqsa-relay direct     <seed> --index N --vault ADDRESS --data FILE --fund WEI --tip WEI --wait SECONDS
  pqsa-relay entrypoint <seed> --index N --vault ADDRESS --entrypoint ADDRESS --data FILE --fund WEI --tip WEI
                        --wait SECONDS [--require OPHASH]... [--strict]
  pqsa-relay sweep      <seed> --vault ADDRESS --tip WEI --wait SECONDS
  pqsa-relay report     --tx HASH [--require OPHASH]...";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// A command's options: `--name value`, repeatable, and `--strict`.
struct Options {
    values: HashMap<String, Vec<String>>,
    strict: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Options> {
        let mut values: HashMap<String, Vec<String>> = HashMap::new();
        let mut strict = false;
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            let name = arg.strip_prefix("--").ok_or_else(|| format!("unexpected argument {arg}\n{USAGE}"))?;
            if name == "strict" {
                strict = true;
                continue;
            }
            let value = rest.next().ok_or_else(|| format!("--{name} needs a value"))?;
            values.entry(name.to_string()).or_default().push(value.clone());
        }
        Ok(Options { values, strict })
    }

    fn text(&self, name: &str) -> Result<&str> {
        match self.values.get(name).map(Vec::as_slice) {
            Some([value]) => Ok(value),
            Some(_) => Err(format!("--{name} given more than once")),
            None => Err(format!("--{name} is missing\n{USAGE}")),
        }
    }

    fn number<T: std::str::FromStr>(&self, name: &str) -> Result<T> {
        self.text(name)?.parse().map_err(|_| format!("--{name} is not a number"))
    }

    fn address(&self, name: &str) -> Result<Address> {
        unhex_fixed(self.text(name)?).map_err(|_| format!("--{name} is not an address"))
    }

    fn hashes(&self, name: &str) -> Result<Vec<Hash>> {
        self.values
            .get(name)
            .map(|all| all.iter().map(|h| unhex_fixed(h).map_err(|_| format!("--{name} {h} is not a hash"))).collect())
            .unwrap_or(Ok(Vec::new()))
    }

    fn data(&self) -> Result<Vec<u8>> {
        let path = self.text("data")?;
        let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
        unhex(&text).map_err(|_| format!("{path} does not hold hex calldata"))
    }
}

fn run(args: &[String]) -> Result<()> {
    let (command, rest) = args.split_first().ok_or(USAGE)?;
    if command == "report" {
        let options = Options::parse(rest)?;
        return block_on(report(&http::from_env()?, &options));
    }
    let (seed_path, rest) = rest.split_first().ok_or(USAGE)?;
    let seed_path = Path::new(seed_path);
    if command == "seed" {
        if !rest.is_empty() {
            return Err(USAGE.into());
        }
        return Seed::create(seed_path);
    }
    let options = Options::parse(rest)?;
    let seed = Seed::read(seed_path)?;
    let node = http::from_env()?;
    block_on(command_with(command, &options, &seed, &node))
}

/// A command that reads the seed. The command line replaces a stalled transaction by itself: it has no one to ask.
async fn command_with<H: Host>(command: &str, options: &Options, seed: &Seed, node: &Rpc<H>) -> Result<()> {
    let tip = || options.number::<u128>("tip");
    let wait = || options.number::<u64>("wait");
    let relay = |tip: u128, wait: u64, echo: Echo| {
        Relay::new(node, &seed.chain, seed, tip, wait, echo, Replace::Automatically)
    };
    match command {
        "address" => relay(0, 0, Echo::Stdout).await?.address(options.number("fund")?).await,
        "prepare" => {
            // The report goes to stderr: stdout carries the one line the caller reads.
            let head = relay(tip()?, wait()?, Echo::Stderr).await?.prepare(&options.address("vault")?).await?;
            println!(
                "{} {} {} {} {}",
                head.index,
                checksum(&head.head),
                head.balance,
                checksum(&head.next),
                head.vault_code
            );
            Ok(())
        }
        "direct" => {
            let relay = relay(tip()?, wait()?, Echo::Stdout).await?;
            let (index, vault, fund) = (options.number("index")?, options.address("vault")?, options.number("fund")?);
            relay.direct(index, &vault, options.data()?, fund).await
        }
        "entrypoint" => {
            let relay = relay(tip()?, wait()?, Echo::Stdout).await?;
            relay
                .entry_point(EntryPointRelay {
                    index: options.number("index")?,
                    vault: options.address("vault")?,
                    entry_point: options.address("entrypoint")?,
                    data: options.data()?,
                    fund: options.number("fund")?,
                    require: options.hashes("require")?,
                    strict: options.strict,
                })
                .await
        }
        "sweep" => relay(tip()?, wait()?, Echo::Stdout).await?.relay_sweep(&options.address("vault")?).await,
        _ => Err(USAGE.into()),
    }
}

/// A relay's transaction and operations, from its receipt: for relays from outside the chain.
async fn report<H: Host>(node: &Rpc<H>, options: &Options) -> Result<()> {
    let hash: Hash = unhex_fixed(options.text("tx")?).map_err(|_| "--tx is not a hash".to_string())?;
    let receipt = node.receipt(&hash).await?.ok_or_else(|| format!("{} has no receipt", hex(&hash)))?;
    println!("  transaction {}, {} gas", hex(&hash), receipt.gas_used);
    let results: Vec<(Hash, bool)> = relay::operations(&receipt)
        .into_iter()
        .map(|op| {
            println!("{}", op.line());
            (op.hash, op.success)
        })
        .collect();
    check_relay(&hash, &receipt, &results, &options.hashes("require")?)
}
