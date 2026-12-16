# PQ Smart Account

An Ethereum account that a quantum computer cannot take. It runs on Ethereum today: no hard fork, no precompile.

Every externally owned account is an ECDSA key, and every ECDSA key falls to Shor's algorithm. An account that has sent one transaction has published its public key; the day a large enough quantum computer exists, whoever runs it takes everything that account holds. That day is not here. The assets that will be exposed on it are here now, and moving them takes time.

This account has no ECDSA key. Its sole authority is a leanSPHINCS signature: a stateless hash-based signature whose security rests on Keccak-256 alone. The account's verifier checks that signature in EVM code, with the `KECCAK256` opcode. A holder can create one now, move assets into it, and use it for everything an account does: send ether, call contracts, approve tokens, sign messages for applications.

## How It Works

### leanSPHINCS

We follow the canonical leanSPHINCS of [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs), whose Lean 4 specification is normative and proves the scheme's security. It is SLH-DSA (FIPS 205) over Keccak-256 truncated to 18 bytes, with FIPS 205's compressed addresses, FORS of 16 trees of height 10, and WOTS+C one-time signatures (36 chains of length 16, target sum 340) in a hypertree of three layers of heights 5, 5, and 18. A public key is 36 bytes. A message is 36 bytes. A signature is 5,646 bytes. Verifying one takes 812 Keccak-256 calls.

It is stateless. A signer keeps no counter and reserves no leaf; the same key may sign on many machines without coordination, and signing the same message twice gives the same signature. A key keeps the first 2^10 leaves of its top tree, and each signature searches a randomizer that lands among them; signing takes a fraction of a second. A key should sign no more than 340,000 messages, the limit at which the proof holds 143 bits of security. That bounds nobody who signs by hand.

It hashes with Keccak-256, the EVM's own hash. This is what makes the account deployable today: every hash the verifier computes is one opcode, and one verification costs about 83,000 gas.

The scheme is under audit and may still change. We track it at pinned pre-audit commits, so that we test the same source as everyone else.

### The Verifier

The verifier is `ethereum/lean-sphincs`'s reference EVM verifier, [`LeanSphincs.sol`](./contracts/src/vendor/lean-sphincs/LeanSphincs.sol), vendored unmodified and built with upstream's compiler settings. It holds no state and no owner. Its tests pin its runtime code to upstream's own build, instruction for instruction, and check it case by case against leanVM's Rust signer: upstream's known answer; upstream's rejected cases, among them forgeries of WOTS+C's target sum on every layer, which only the target-sum check rejects; and fresh signatures. A malformed input, a signature of the wrong length or a word with stray bytes, gets `false`, never a revert.

### The Account

[`PQAccount`](./contracts/src/PQAccount.sol) is an ERC-4337 account for the EntryPoint v0.9. The EntryPoint calls `validateUserOp`, and the account asks its verifier whether the operation's hash carries a valid signature under its public key. The operation's hash commits to the EntryPoint, the chain, the account, and its nonce.

- The public key is two words, `publicKeySeed` and `publicKeyRoot`, as the verifier takes them. The key signs a 36-byte message: a 32-byte digest and four zero bytes.
- `execute` and `executeBatch` make the account's calls; only the EntryPoint or the account itself may call them.
- `rotate` replaces the verifier and the public key. Only the account may call it, so only an operation the current key signs reaches it, and the new key must sign its own adoption, which rules out a rotation to a key nobody holds.
- `executeSigned` runs calls the key signed, with no EntryPoint. The key signs `directDigest`: the calls, the account's own counter `directNonce`, and the only address allowed to submit (or none). It is payable, and it repays nobody: it is the holder's own path, for a holder who submits for themselves.
- `isValidSignature` answers ERC-1271. The key signs `messageDigest(hash)`, an EIP-712 digest under the account's own domain, never an application's hash itself, so a signature binds to one account on one chain.
- The account receives ether and safe-transferred ERC-721 and ERC-1155 tokens.

Every digest the key signs is bound to its purpose: an operation's hash is the EntryPoint's, and a direct execution, an application's message and a rotation's adoption are three EIP-712 types under the account's own domain. No signature made for one serves another.

The account holds no ECDSA owner, no guardian, no recovery key, and no upgrade path. Rotation is its algorithm agility: a definitive parameter set, or another scheme, arrives as a new verifier without a new address.

### The Factory

[`PQAccountFactory`](./contracts/src/PQAccountFactory.sol) creates accounts as minimal clones at addresses fixed by their first verifier and public key. A holder learns the account's address from the key alone, receives assets there before the account exists, and creates it with the first operation it signs. Anyone may create any account; creating someone else's gives the creator nothing.

### The Signer

[`pqsa`](./crates/pqsa) holds the secret: a 32-byte leanSPHINCS seed in a file only its owner may read. It makes keys and signs 36-byte messages with them; the signing code is leanVM's `crates/lean_sphincs`, which implements the canonical scheme. It refuses a key file anyone else can read, never takes the secret on its command line, and never prints it. It needs no network; its Docker image runs with none.

### The Relay Tool

[`pqsa-relay`](./wallet/relay) holds the relay chain's seed, and does everything the chain does on chain. It finds the head, signs the chain's transactions at their confirmed nonces, sends them to `ETH_RPC_URL`, and waits for them. It replaces one that stalls and settles what an earlier run left pending. It never holds a leanSPHINCS key, and no other program ever sees the relay seed: forge builds the operations and the calldata, and the signer signs them. It lives in Ark's workspace, [`wallet`](./wallet), apart from the signer and its image, with its own lockfile; its decisions are [`ark-core`](./wallet/core)'s, which the Ark extension shares. It uses Keccak-256 from the vendored leanVM crate, `k256` for ECDSA, and `ureq` over `rustls` and `ring` to reach the node. It never prints the node's URL, which may carry a key. `make test` runs its unit tests, which drive every stall against a scripted node; `make test-relay` runs every path of the chain, and every stall, against a local chain of its own.

### Submission

An account takes two paths. A holder who submits for themselves uses the direct path, `executeSigned`: one call to the account, no EntryPoint, nothing repaid. Everything else uses the EntryPoint: the account's first operation, which creates it through `initCode`, and every operation a holder hands to someone else. There is no public ERC-4337 mempool that carries these operations, so handing them on is our own affair: a file, passed to a relayer.

An operation reaches the chain through `handleOps`. Its signature binds the operation: the account, its nonce, its call, its gas limits and fees. It binds nobody who submits it and nobody who is repaid. A signed operation is therefore a bearer instrument for one action: whoever holds the file may put it on chain, and whoever puts it on chain is repaid by the account.

`make send` and `make op` sign an operation into a file under `artifacts/ops/<chain>/` and relay it: by the direct path once the account exists and the relay chain is set, and otherwise through the EntryPoint. With `SUBMIT=0` they sign an EntryPoint operation and stop; the holder passes the file to anyone. `make relay OPS="a.json b.json ..."` relays any number of signed operations, the holder's own and other holders', in one transaction. A relayer that carries other people's operations is repaid by their accounts, into its own vault; this is how the accounts help themselves: each holder's relayer advances other holders' accounts, and those accounts pay its way. A bundler could carry these operations too, but a 5,646-byte signature and its verification cost are larger than they usually take.

The EntryPoint takes `handleOps` only from an address with no code that is the transaction's origin. No contract can relay, and no delegated account can relay: a relayer is a plain ECDSA address.

### The Relay

A relayer risks money on operations it did not sign. One operation that fails on chain reverts the whole batch, and the relayer pays for the revert. So `relay` drops, before it sends anything, every operation that:

- names another chain, or carries no leanSPHINCS signature;
- belongs to an account that is not a genuine clone of this factory answering to the canonical verifier, or creates an account other than exactly such a clone at its sender (an account may rotate to any verifier, and a verifier of someone else's choosing can pass here and fail on chain);
- pays less per unit of gas than the relayer will, with room for one block's rise in the base fee;
- declares a `preVerificationGas` below its own calldata, which the relayer would pay for;
- fails `handleOps` when run here, alone and after the operations kept before it.

What remains is a race: another relayer can land the same nonce first, and then this relay reverts and its relayer pays for the revert.

### The Relay Chain

Every transaction starts at an ordinary ECDSA address, so the holder's own relayer is the one key in this design that a quantum computer could break. It has no authority over any account, so breaking it yields gas money, and the calls it carries cannot be altered. The relay chain caps that gas money at a fixed sum, `RELAY_FUND`, and keeps everything behind it in the holder's own account, the vault, under leanSPHINCS.

`RELAY_SEED` is a file of 32 random bytes. Key `i` of its chain is Keccak-256 of a tag, the seed and `i`; the chain's head is the first address that has never sent a transaction, whose public key nobody has seen. The head holds `RELAY_FUND`. A self-relay is one transaction:

1. The key signs a direct execution of the holder's call and of one more call that pays the next address `RELAY_FUND`, with the head as the only address allowed to submit it.
2. The node estimates the transaction's gas, and the head sends it to the vault at exactly that gas and a fixed price, with everything it holds beyond that cost as `msg.value`.
3. The vault keeps the value, runs the holder's call, and pays the next address `RELAY_FUND`, all in the same transaction.

The head keeps only the gas its transaction did not use: the protocol reserves the gas limit up front and refunds the unused part to the sender after execution, and no design gets around that. The estimate is the least gas the call succeeds with, so the remainder is small: about 4,500 gas at the transaction's price for a send on our local chain, some 0.0000045 ether at 1 gwei. A transaction with two signatures, such as a rotation, costs less to run than EIP-7623's calldata floor for its 12,004 bytes, so it pays exactly the floor (482,770 gas in the measurement below; it moves with the signatures' bytes), the estimate is exactly that, and the head keeps nothing. A send's 6,148 bytes floor at 253,780, below what it uses, so a send keeps its remainder.

An operation through the EntryPoint takes two transactions instead. The head submits `handleOps` with the vault as the beneficiary, one operation of the vault in the batch pays the next address `RELAY_FUND`, and once the relay lands the head returns what it has left to the vault in a plain transfer. `handleOps` takes no ether and its gas limit must cover every operation's declared limits, so the head cannot empty itself in the relay. This path serves the account's first operation and relays of other holders' operations; for those, the vault signs a funding operation of its own, under its own nonce key so that it never collides with the holder's.

No address of the chain ever holds more than `RELAY_FUND` beyond what the holder sends it, and an address whose public key is shown holds only its unused gas once its transactions land. The window is the time a relay is in flight. In it the head's public key is known and the head holds `RELAY_FUND`. A quantum attacker who recovers that key inside the window can take that much and no more. That is a race against the block, far harder than reading old public keys at leisure, and a private transaction relay narrows it further. Removing the window entirely needs a protocol change, such as native account abstraction, where the account itself originates the transaction.

`RELAY_FUND` must cover a relay's gas at its price. A call that costs more is refused before anything is sent, with the shortfall: send the head that much more from any wallet and run it again. `make relay-address` prints the head and the address after it. On the direct path, whatever the head does not spend on gas goes to the vault, so an oversized top-up costs nothing.

The holder sends the first head `RELAY_FUND` once; the vault funds every head after it. A vault that holds less than `RELAY_FUND` beyond its calls funds the next head with all it has left, and a head that holds less than its transaction's gas at the usual price bids what it holds, as long as that is above the base fee: it may wait longer for a block, and a stall is signed again as below. So a vault can be tried with less than `RELAY_FUND`. A vault not yet created that cannot pay for its creation up front is funded by the head: the head sends it what it lacks (its prefund, what the calls send, and the next head's fund if the head can spare it), the head's balance moves on to the next address, and that address creates the vault. So a holder who funded only the head can still create the vault; the wallet waits through those steps on one approval. A relay that reverts on chain never funds the next head; the next relay moves the reverted head's balance to the new head first, and `make relay-sweep` does it alone.

A relay can also stall: the base fee climbs past its price and no block takes it. `pqsa-relay` signs every transaction of the chain itself, at the address's confirmed nonce, and records it beside the seed in `RELAY_SEED.pending`. It waits `RELAY_WAIT` seconds (300 unless set) for the transaction to land, and then stops with the transaction still recorded. The holder runs the same command again. If the stalled transaction has landed, the run reports it and sends nothing, so a call is never made twice. If the transaction is still pending, the run signs the call afresh at the same nonce, at today's price and at least an eighth above the stalled one, which replaces it in the pool. If the pool has dropped the transaction, the run sends afresh. Either transaction may land, never both: they share the address's nonce, and on the direct path the vault's counter as well.

## What It Protects

The account protects what it holds from the loss of ECDSA. A quantum computer that recovers every ECDSA key on Ethereum learns nothing that moves this account's assets.

It does not protect everything around it. These are its limits:

- The relayer is an ordinary ECDSA address, as every transaction's origin is. With the relay chain it holds `RELAY_FUND` and nothing else, on an address whose public key is unknown until it relays; an attacker who breaks its key while a relay is in flight takes at most `RELAY_FUND`, and afterwards the address holds only its unused gas.
- A token is only as safe as its contract. A token whose admin keys are ECDSA keys can be frozen or seized by whoever takes them, whatever account holds it.
- The secret file is the account. There is no recovery; a lost key is a lost account, and a stolen key is a stolen account. Keep backups of the file, offline.
- A key should sign no more than 340,000 messages. Past that, rotate to a new key.
- The scheme is under audit, and the verifier and signer here are pre-audit builds. If the audited scheme differs, an account rotates to a verifier of the audited scheme and a key of it, by an operation the current key signs.
- ERC-1271 needs the account's code, so a signature for an application works only once the account is deployed. Its check costs about 89,000 gas; an application that caps a signature check below that will refuse it.
- None of our own code has been audited.

## Cost

Measured whole transactions on a local chain under current rules, the 5,646-byte signature's calldata included:

| Operation | Gas |
| --- | --- |
| Create the account and send ether, through the EntryPoint | 420,652 |
| Send ether from a deployed account, through the EntryPoint | 267,971 |
| Rotate the key (two signatures), through the EntryPoint | 485,340 |
| `isValidSignature`, its execution | 89,090 |
| Send ether by the direct path from the relay chain, funding its next address | 266,385 |
| The same, the account's first direct execution | 283,456 |
| Rotate the key by the direct path from the relay chain, funding its next address | 482,770 |
| Relay two accounts' operations and the vault's funding operation in one transaction | 744,880 |
| The relay chain's return transfer to the vault, after an EntryPoint relay | 23,708 |

The direct path costs no more than the EntryPoint's, though it also funds the next address: it skips the EntryPoint's accounting. A first direct execution writes the account's counter from zero, which costs some 17,000 more. A batch of other holders' operations carries the vault's funding operation, which costs about as much as a send, and the return transfer after it. The vault pays the chain's gas, and is repaid every relayed operation's gas.

Of a later operation's cost, roughly 90,000 gas is the signature's calldata and 85,000 its verification; the EntryPoint's accounting and the call itself make the rest. Calldata repricing under Glamsterdam will raise the calldata share; `ethereum/lean-sphincs` puts a signature's calldata floor at 390,040 gas under those rules.

## Aggregation

This version needs none. Every operation carries its own signature and pays for its own verification, and nothing waits on anyone else.

Aggregation is the question that follows. leanVM proves hundreds of leanSPHINCS signatures a second into one STARK, and [`../pcs`](../pcs) verifies such a proof on Ethereum, though `pcs` still proves leanVM's earlier parameter set, not the canonical one this account uses. Settling that proof costs some 110 to 130 million gas today. At about 270,000 gas an operation, a batch pays for itself only once it holds some 400 to 480 operations. ERC-4337's aggregator interface is the place it would plug in.

## Prerequisites

- [Rust](https://rustup.rs/), at the version [`rust-toolchain.toml`](./rust-toolchain.toml) pins.
- [Foundry](https://getfoundry.sh/), for `forge` and `cast`.
- [Docker](https://docs.docker.com/get-docker/), for the local chain and the signer's image.
- `jq`.

Mining new contract addresses needs [`createxcrunch`](https://github.com/HrikB/createXcrunch).

## Quick Start

The project runs with `make` goals in the [Makefile](./Makefile); `make help` lists them all.

Run `make demo` to see the whole path on a local chain: a chain with CreateX and the EntryPoint v0.9, the verifier and the factory deployed at their addresses, a new key, its account's address, ether sent there before the account exists, and one operation that creates the account and sends some of the ether on. Then two holders each sign an operation and submit nothing, one relay transaction moves both accounts, the first holder's next operation takes the direct path, and the relay refuses an operation already spent, one that pays too little, and one that would create an account of another verifier. Every holder's goal runs against the same chain with `LOCAL=1`. Run `make down` to stop it and `make test` to run the signer's and the contracts' tests.

## Holding an Account

Run `make init` to create `.env`, then set the node, the key's path, and the relay seed's path as [`.env.example`](./.env.example) describes.

1. `make key` makes a leanSPHINCS secret at `PQ_KEY` and prints its public key. Back the file up.
2. `make relay-seed` makes the relay chain's seed at `RELAY_SEED`, and `make relay-address` prints the chain's head and the address after it. Send the head `RELAY_FUND` (0.01 ether unless set) once, from any wallet; the account funds every address after it.
3. `make address` prints the account's address and checks the contracts it depends on. Once it reports them verified, send the account ether from any wallet; it need not exist yet.
4. `make send TO=0x... VALUE=0.1` signs and relays an operation. The first one creates the account through the EntryPoint; every one after it takes the direct path. With `SUBMIT=0` it signs an EntryPoint operation into a file and stops, for anyone to relay. A call that costs more than the head holds is refused with how much more to send the head.
5. `make op CALL_DATA=0x...` makes any call on the account, such as `executeBatch`.
6. `make relay OPS="a.json b.json"` relays signed operations, the holder's own or anyone's, in one transaction.
7. `make sign-message HASH=0x...` prints an ERC-1271 signature of an application's hash.
8. `make rotate NEW_PQ_KEY=path` moves the account to a new key. Then set `PQ_KEY` to the new key and `PQ_ACCOUNT` to the account: a rotated key no longer gives the account's address.

Without `RELAY_SEED`, operations are relayed from the fixed address `SUBMITTER_PRIVATE_KEY`, or `SUBMIT_WALLET` and `SUBMITTER`, which is repaid itself.

With `SIGNER=docker`, operations and messages are signed by the signer's image (`make image`), which runs with no network and the key's folder mounted read-only. `rotate` signs the new key's adoption with the local binary.

## Ark

[Ark](./packages/ark) is the account's wallet, a browser extension for Chrome and Firefox: the vault made and sealed under a password in the browser, sends through the relay chain with every call shown in words before it is signed, rotation, and a provider for web pages. It never raises a fee by itself; a stalled transaction waits for the holder to sign it again at a fee they choose. Its README says how to build, install and use it.

## Deploying

The verifier and the factory are deployed through [CreateX](https://github.com/pcaversaccio/createx), each at the address its salt in [`Addresses.sol`](./contracts/script/Addresses.sol) gives, the same on every chain:

- `LeanSphincs`: `0x0000000037C0099ec03Cb4C16968170062c90ad2`
- `PQAccountFactory`: `0x000000000679e95F81F4a492806BE8A5877D2878`

Neither is deployed on any public chain yet. Deploying both costs about 5.2 million gas; the verifier is upstream's fully unrolled code.

1. `make salts` mines a new salt for each contract whose creation code changed. A change to either contract, or a new upstream verifier, changes its address.
2. `make deploy-plan` works out what the deployment costs and sends nothing.
3. `make deploy` deploys the verifier and the factory, and verifies their source on Etherscan.

The salts are open: anyone may deploy to these addresses on any chain, and on a chain where the factory is not deployed, whoever deploys first decides what every predicted account address holds. So `make deploy`, `make info`, `make address`, and every operation check the verifier, the factory, the account implementation, and the account against the code each should hold, and refuse to go on otherwise. Fund an account only on a chain where `make address` reports the contracts verified.

## Configuration

The Makefile reads [`.env.maintainer`](./.env.maintainer), which pins the images, and then `.env`, which holds this machine's settings and secrets. Any variable can be overridden on the command line. No goal prints a secret or puts one on a command line, and the leanSPHINCS secret never enters `make` at all: only its path does.

## Layout

- [`contracts`](./contracts): the account, the factory, their tests, and the deployment and operation scripts; the verifier vendored under `contracts/src/vendor/lean-sphincs`.
- [`crates/pqsa`](./crates/pqsa): the signer.
- [`wallet`](./wallet): a Cargo workspace of its own: `ark-core`, the relay chain's decisions and Ethereum's encoding; `pqsa-relay`, the relay chain's tool; `ark-wasm`, the core for the Ark extension.
- [`packages/ark`](./packages/ark): Ark, the wallet, a browser extension; [`PLAN.md`](./PLAN.md) is its plan.
- [`scripts/test-relay.sh`](./scripts/test-relay.sh): `make test-relay`.
- [`vendor`](./vendor): [`vendor/UPSTREAM.md`](./vendor/UPSTREAM.md) records the verifier's commit. The signer's leanSPHINCS and Keccak-256 are crates of pcs's vendored leanVM (`../vendor/leanVM/crates/lean_sphincs`, `../vendor/leanVM/crates/keccak256`), shared with it.
- [`Dockerfile`](./Dockerfile): the signer's image.

# Security

If you discover any bug; flaw; issue; dæmonic incursion; or other malicious, negligent, or incompetent action that impacts the security of any of these projects please responsibly disclose them to us; instructions are available [here](./SECURITY.md).

# License

The [license](./LICENSE) for all of our original work is `LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only`. This includes every asset in this repository: code, documentation, images, branding, and more. You are licensed to use all of it so long as you maintain _maximum possible virality_ and our copyleft licenses.

Permissive open source licenses are tools for the corporate subversion of libre software; visible source licenses are an even more malignant scourge. All original works in this project are to be licensed under the most aggressive, virulently-contagious copyleft terms possible. To that end everything is licensed under the [Source Seppuku License](./licenses/LicenseRef-Seppuku) coupled with the [Viral Public License](./licenses/LicenseRef-VPL) coupled with the [GNU Affero General Public License v3.0](./licenses/AGPL-3.0-only) for use in the event that some unaligned party attempts to weasel their way out of copyleft protections. In short: if you use or modify anything in this project for any reason, your project must be licensed under these same terms or you must kill yourself with a sword.

For art assets specifically, in case you want to further split hairs or attempt to weasel out of this virality, we explicitly license those under the viral and copyleft [Free Art License 1.3](./licenses/FreeArtLicense-1.3).

The vendored leanVM code the signer builds on (`../vendor/leanVM`) is upstream's, under its own MIT and Apache 2.0 licenses. The vendored verifier in [`contracts/src/vendor/lean-sphincs`](./contracts/src/vendor/lean-sphincs) is `ethereum/lean-sphincs`'s, under its own [MIT](./contracts/src/vendor/lean-sphincs/LICENSE-MIT) or [Apache 2.0](./contracts/src/vendor/lean-sphincs/LICENSE-APACHE) license.
