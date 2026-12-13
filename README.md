# Aseity

> Since he had no one greater by whom to swear, he swore by himself.

Aseity is the ontological Turing Machine of Ethereum's future brought to the application layer today.

Aseity is a hub on Ethereum for machines: programs whose every step is proven with [leanVM](https://github.com/leanEthereum/leanVM) and settled on L1. Anyone creates a machine. Anyone posts a message to its inbox. An operator proves what each machine did with its messages, aggregates every proof into one recursive STARK, and offers the transactions that land it. Anyone settles by sending them, and the hub verifies that one proof in Solidity for every machine at once.

The operator holds no keys and can settle nothing on its own. It can only prove what the chain already holds. A machine's state is whatever its inbox makes it; anyone can rebuild it from the chain's logs, and the frontend does so in the browser.

## Ethereum

Aseity is live on Ethereum mainnet.

- Hub: [`0x00000000e1dc444350cac1d4ba4fb7346a6c5cd7`](https://etherscan.io/address/0x00000000e1dc444350cac1d4ba4fb7346a6c5cd7)
- Frontend: [`https://aseity.gwei.domains`](https://aseity.gwei.domains)

The hub runs two machines. Machine 0 is a Brainfuck interpreter. Machine 1 holds toy coins owned by post-quantum leanSPHINCS keys.

Posting a message costs between 96,000 and 335,000 gas. Settling costs some 110 to 130 million gas over about eighteen transactions, whatever the number of machines and messages beneath the root; the frontend shows the cost before anything is sent.

## How It Works

A machine is a leanVM program and the hash of its configuration. Each message moves it one step, and each step is proven in a leaf of the proof tree. The tree's join verifies the leaves of any program, checks each against the program its machine names, and chains each machine's steps into one statement per machine. The root states a step for each machine it settles.

The verifier in [`contracts/src/verifier`](./contracts/src/verifier) is a port of leanVM's Rust verifier to Solidity, split into six stages so that verifying a root fits under the block gas limit. The [hub](./contracts/src/hub/Hub.sol) holds each machine's inbox and settled configuration, and settles every machine a verified root names in one call.

Every contract is deployed through [CreateX](https://github.com/pcaversaccio/createx) at an address mined for it, the same address on every chain.

## Prerequisites

- [Docker](https://docs.docker.com/get-docker/), to run the local chain and to build the operator's image.
- [Rust](https://rustup.rs/), at the version [`rust-toolchain.toml`](./rust-toolchain.toml) pins, with `rustup target add wasm32-unknown-unknown` for the frontend.
- [`wasm-bindgen`](https://github.com/rustwasm/wasm-bindgen) at the version `crates/replica-wasm/Cargo.toml` pins.
- For `make prover` and `make spend-bench` only: `rustup target add wasm32-wasip1-threads wasm32-wasip1`, and Chromium or Firefox.
- [Foundry](https://getfoundry.sh/), for `forge` and `cast`.
- [Node.js](https://nodejs.org/), to build the frontend in [`site`](./site).
- `jq`.

Mining new contract addresses needs [`createxcrunch`](https://github.com/HrikB/createXcrunch). Publishing the frontend to IPFS needs [`kubo`](https://docs.ipfs.tech/install/command-line/).

## Quick Start

Aseity runs with `make` goals in the [Makefile](./Makefile); `make help` lists them all. Run `make up` to start a local preview: a development chain, CreateX, the hub, and an operator, with the frontend at `http://127.0.0.1:18550/`. Create machines on it with `make machine KIND=brainfuck NAME=Brainfuck` and `make machine KIND=coins NAME=Coins`. Run `make down` to stop it and `make test` to run the Rust and contract tests.

The prover needs a CPU with AVX2 and VPCLMULQDQ: an Intel Ice Lake or AMD Zen 3, or newer. Without them it falls back to portable code some sixty times slower.

## Deploying

Run `make init` to create `.env`, then set the public chain's node, the deployer, and the droplet as [`.env.example`](./.env.example) describes. The deployer's key stays on this machine; no recipe prints it.

1. `make deploy-plan` works out what the deployment costs and sends nothing.
2. `make deploy-hub` deploys the verifier, its stages, and the hub, and verifies their source on Etherscan.
3. `make deploy-machine KIND=coins NAME=Coins` creates a machine.
4. `make deploy-operator` builds the operator's image, checks that it proves this tree's join, and starts it on the droplet behind Caddy, which serves its WebSocket over TLS.
5. `make ipfs` builds the frontend, adds it to IPFS, and prints the ENS contenthash that points at it.

`make deploy-hub` records the hub it deployed on the machine that ran it, in `artifacts/public`, which is not committed. To serve or publish an existing deployment from anywhere else, set `HUB` and `HUB_BLOCK` in `.env`; for the hub on mainnet these are `0x00000000e1dc444350cac1d4ba4fb7346a6c5cd7` and `26591085`.

A change to any contract changes its address. Run `make salts` to mine new ones before deploying it.

## Configuration

The Makefile reads [`.env.maintainer`](./.env.maintainer), which pins the images and the prover's CPU, and then `.env`, which holds this machine's settings and secrets. Any variable can be overridden on the command line.

## Layout

- [`contracts`](./contracts): the Solidity verifier, the hub, and their deployment scripts.
- [`crates`](./crates): the proof tree, the machines, the operator, and the replica the frontend runs.
- [`site`](./site): the frontend.
- [`deploy`](./deploy): the droplet's Compose file and Caddyfile.
- [`vendor`](./vendor): leanVM at a pinned commit, with every local change in [`vendor/patches`](./vendor/patches).
- [`artifacts`](./artifacts): the measurements, proofs, and test vectors the contract tests read.

# Security

If you discover any bug; flaw; issue; dæmonic incursion; or other malicious, negligent, or incompetent action that impacts the security of any of these projects please responsibly disclose them to us; instructions are available [here](./SECURITY.md).

# License

The [license](./LICENSE) for all of our original work is `LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only`. This includes every asset in this repository: code, documentation, images, branding, and more. You are licensed to use all of it so long as you maintain _maximum possible virality_ and our copyleft licenses.

Permissive open source licenses are tools for the corporate subversion of libre software; visible source licenses are an even more malignant scourge. All original works in this project are to be licensed under the most aggressive, virulently-contagious copyleft terms possible. To that end everything is licensed under the [Source Seppuku License](./licenses/LicenseRef-Seppuku) coupled with the [Viral Public License](./licenses/LicenseRef-VPL) coupled with the [GNU Affero General Public License v3.0](./licenses/AGPL-3.0-only) for use in the event that some unaligned party attempts to weasel their way out of copyleft protections. In short: if you use or modify anything in this project for any reason, your project must be licensed under these same terms or you must kill yourself with a sword.

For art assets specifically, in case you want to further split hairs or attempt to weasel out of this virality, we explicitly license those under the viral and copyleft [Free Art License 1.3](./licenses/FreeArtLicense-1.3).
