# Parity with dependencies: facts, width and consumption

Branch `parity`. This note says what the hub gained on this branch, how it works, what it costs, and what it still
lacks against EIP-8288 dependencies and leanPCS claims. Decisions made without Tim are in `docs/parity-decisions.md`,
numbered D1 onward; this note points to them.

## Where we stood

The hub settled machines: state transitions, each starting where the hub held its machine, at most sixteen in a
settlement (`MAX_STEPS = 16`). A contract that wanted a proven result had to be a machine, or read one. Against 8288 and
leanPCS that left five gaps. Tim asked for 1, 2 and 4 closed and for the sixteen-machine limit lifted:

1. **Facts versus transitions.** A dependency in 8288 is a fact: it holds whatever else happened in the block, and the
   builder merges any set of them in any order. Our steps were ordered transitions only.
2. **Who can take part.** A program with no machine had no way in.
3. **Width.** Sixteen machines a settlement.
4. **Consumption.** An L1 contract could act on a result only as a hub member (D1 says why gap 4 means this here, and
   why the cost floor and synchrony stay open).

## What we built

### Facts in the join

A fact program is any program under the fact wrapper (`crates/hub/guests/app_fact_main.py`): it takes inputs as hints,
computes, and publishes one 32-byte fact. Its proof's public input is `keccak(id | fact | "hub/fact")`, the fact's
**word**. Any program qualifies that fits the wrapper, padded, within 64 pages; it needs no machine, no domain and no
chain (D6).

The join has a fifth node kind, the **fact node** (`g^4`): it verifies a fact program's proof, plain or in zero knowledge
(D5), and outputs the fact's word as its own. A bundle takes a fact node as a child like any other, so a root states
facts beside machines, or alone. The node costs 135 instructions in the join (430,847 to 430,982, inside the same 2^19
padding), so verifying a root costs what it did.

| | cycles | proof | time |
|---|---|---|---|
| plain fact node | 268k | 268 KB | 0.21 s |
| zero-knowledge fact node | 834k | 289 KB | 0.65 s |
| zero-knowledge lock proof (the program itself) | | 282 KB | 0.11 s |

Tests: `crates/hub/tests/fact.rs` roots plain and zero-knowledge facts beside a lift, and refuses another program,
another fact, a leaf posing as a fact and a fact posing as a leaf.

### Any width: a settlement is a tree

The join always nested: a bundle takes bundles. The sixteen were the contract's and the prover's, and both are gone.
`Hub.settleTree(steps, facts, shape, claim, link)` reads the tree's shape, one byte a node (`0` step, `1` fact, `b ≥ 2`
a list of `b - 1`), rebuilds the root's word and settles it (D7; `settle` is gone, D16). The prover builds any tree
(`hubsettle::Tree`), and reuses a subtree already proven.

Applying a settlement writes every machine's state, about 65,000 gas a step with its calldata, and one transaction
takes at most 2^24 gas. A tree too wide for one transaction lands and then applies in parts (D17). A root's public
input depends only on its tree's top word, so `Hub.land(top, claim, link)` checks the verification and keeps the word;
`Hub.applyPart(top, steps, facts, shape, levels)` then applies any run of neighbouring subtrees, with the lists that
lead from it to the top. Each step applies or is skipped on its own, as it always did, so a tree applied in part is a
tree some of whose steps were skipped, and parts apply in any order (save for a machine listed twice in one root, which
the operator never does). The prover splits a tree into parts of at most 8M gas
by its estimate (`Tree::parts`): up to 112 machines a part in the canonical tree. Nothing on L1 bounds a settlement's
width; the operator no longer caps it.

The root's verification is flat in width: about 144M gas in 16 transactions for 20 machines and two facts, as for 4.
Fixtures (`artifacts/parity`, `contracts/test/Parity.t.sol`, forge):

| root | calls | gas |
|---|---|---|
| 20 machines and 2 facts, two bundles proven apart (`wide`) | `settleTree` | 1,184,152 |
| the same, landed and applied in its two halves | `land`; `applyPart` of 10 machines and a fact | 42,723; 599,627 |
| 17 machines (`canonical`) | `settleTree` | 982,153 |
| 1 fact alone (`facts`) | `settleTree` | 52,932 |

On reth (`make test-facts`), as a page sends them:

| root | asked to ready | transactions | settle call | in all |
|---|---|---|---|---|
| 1 fact alone | 40 s | 18 | `settleTree` | 108.8M gas |
| 17 machines and 1 fact in zero knowledge | 47 s | 35 | `settleTree`, 1,135,054 gas | 110.9M gas |

The second carries seventeen staging calls, one a machine; the root's own verification is the rest, and is the same
for both.

Wider than one transaction, on reth (`make test-facts FACT_MACHINES=130`):

| root | asked to ready | transactions | land and parts | in all |
|---|---|---|---|---|
| 130 machines and 2 facts | 83.4 s | 150 | `land` 74,533; 112 machines 6,984,512; 18 machines and 2 facts 1,189,980 | 124.5M gas |

130 of the transactions stage the machines' runs; the verification is the same sixteen.

### Facts on chain, and a consumer that is no member

A settlement keeps its facts as one Merkle root of their words (`factSets[root] = count`) and logs each
(`Stated(program, fact, root, index)`). A contract checks a fact with a path (`Hub.isFact`), or anyone records it for good
once (`Hub.record`) and every contract then reads it with no path (`Hub.holds`) (D8).

`contracts/src/hub/FactVault.sol` is the example consumer: a vault that pays once on a fact of a lock program. The lock
program (`crates/hubsettle/guests/lock.py`) proves `keccak(keccak(secret, secret), payload)`: that the holder of the
secret behind a lock directs a payload. The vault's payload binds its chain, its own address, the recipient, the amount
and a nonce, so a fact pays out once, here, to whom it names. The vault is not a hub member; it needs only the hub's
address. In zero knowledge, the secret stays with whoever proved the fact.

### The operator's facts lane

An operator takes a fact as a fact node over its WebSocket (`fact {node}`), checks it under the join, keeps it on disk,
and passes it to its peers on the hub's facts topic (D9, D11). Every settlement it is asked for states every fact it
holds, beside whatever machines move, and a root of facts alone is a settlement of its own (D10). A fact the hub
states, by whichever operator, leaves every pool. The landing script and the page send roots that state facts like any
other (D13). Asked `path {program, fact}`, any operator reads the chain for where the hub stated the fact and answers
with the set's root, the fact's place and its path, which is what `isFact`, `record` and the vault take (D18).

A client makes a fact node with `hub::prove_fact` from its fact proof; `hubsettle lock-fact` does it for the lock
program, and `hubsettle::node_bytes` gives the bytes the operator takes.

## Which gaps are closed

**Gap 2, who can take part: closed.** Any program under the fact wrapper reaches L1 with no machine, settled by any
operator, alone or beside machines.

**Gap 3, width: closed.** Any number of machines and facts in one settlement. A tree wider than one transaction lands
and applies in parts; proving time is the only bound.

**Gap 1, order-free merging: closed for facts, and for proving.** Facts depend on nothing: proven by anyone, pooled by
every operator, stated in any order. Bundles proven apart join under one root with neither proven again. Machines stay
ordered, as an account's nonce is in 8288; and operators do not yet trade proven bundles to split one settlement's
proving (D12).

**Gap 4, consumption: closed.** Any contract acts on a stated fact with the hub's address alone (`FactVault`).

## What stays open

- **The cost floor and synchrony** (D1). A root still costs about 144M gas to verify, in sixteen transactions, before
  it settles. leanPCS and `MULFIELD` close this in the protocol; on Fusaka our path is a protocol change Tim has held
  back for his word.
- **Who pays for a fact, and what keeps junk out of the pools** (D10). The settlement's sender pays, as for messages,
  and admission is free. Set aside for now.
- **The page** shows nothing of facts yet beyond sending their roots; it has no intake of its own for them.

## How to check it

- `cargo test --release -p hub --test fact --test wide` and `-p hubsettle -p huboperator`: the join, the parts and
  paths, and the operator.
- `forge test --match-contract Parity` in `contracts`: the hub and the vault, on the fixtures, whole and in parts.
- `make test-facts`: two operators and a vault on a throwaway chain (ports 18579 and up), as a page drives them.
  `make test-facts FACT_MACHINES=130` settles a root too wide for one transaction, in parts.
