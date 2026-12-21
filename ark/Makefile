# PQ Smart Account: an Ethereum account driven by leanSPHINCS signatures.
#
# Configuration is loaded from `.env.maintainer` (committed defaults) and then
# from `.env` (your own: `make init` makes it from `.env.example`). Any value
# can be given for one run on the make command line.
#
# Usage:
#   make demo      # A local chain, the contracts, an account, an operation.
#   make test      # The signer's and the contracts' tests.
#   make help      # Show all commands.

# Load configuration from `.env.maintainer` if it exists.
-include .env.maintainer

# Load configuration from `.env` if it exists.
-include .env

# Run from the pcs Makefile (its deploy-ark and verify-ark), the node, the
# deployer and the explorer's key are that Makefile's, handed over in the
# environment as PCS_*: what this directory's .env says of them is set aside,
# so the contracts land on the chain the hub does.
ifdef PCS_DEPLOY
L1_RPC := $(PCS_L1_RPC)
ADMIN_PRIVATE_KEY := $(PCS_ADMIN_PRIVATE_KEY)
ETHERSCAN_API_KEY := $(PCS_ETHERSCAN_API_KEY)
DEPLOY_WALLET := $(PCS_DEPLOY_WALLET)
# deploy runs verify in a make of its own, which reads this file again: it is
# handed the node and the explorer's key the same way. The deployer's key is
# not: verify signs nothing.
deploy: export PCS_L1_RPC := $(PCS_L1_RPC)
deploy: export PCS_ETHERSCAN_API_KEY := $(PCS_ETHERSCAN_API_KEY)
endif

# Inside the pcs repository, its .cargo/config.toml builds for the CPU at hand,
# and Cargo applies it to every workspace below it: the signer's build, which
# is verified byte for byte, and the WebAssembly core, which wasm-bindgen then
# refuses. An empty RUSTFLAGS takes precedence over it.
export RUSTFLAGS ?=

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

export FOUNDRY_DISABLE_NIGHTLY_WARNING := 1

# Secrets reach a recipe through its environment and never through its text:
# a recipe's text is echoed, and is read by anyone on the machine while it
# runs. So no recipe below expands $(L1_RPC), $(ADMIN_PRIVATE_KEY) or
# $(SUBMITTER_PRIVATE_KEY); the goals that need them export them to their own
# recipes, and nothing else inherits them, whatever the shell that ran make
# holds. The leanSPHINCS secret never enters make at all: only its path does,
# and only the signer reads it.
unexport L1_RPC ETH_RPC_URL ADMIN_PRIVATE_KEY SUBMITTER_PRIVATE_KEY ETHERSCAN_API_KEY
unexport PCS_L1_RPC PCS_ADMIN_PRIVATE_KEY PCS_ETHERSCAN_API_KEY PCS_DEPLOY_WALLET

# ---------------------------------------------------------------------------
# The signer
#
# `pqsa` holds the leanSPHINCS secret in a file only its owner may read and
# signs 40-byte messages with it. It needs no network. SIGNER=docker runs it from
# its image (`make image`) with no network at all and the key's folder mounted
# read-only.
# ---------------------------------------------------------------------------

# Absolute, since forge goals run their commands from contracts/.
PQSA_BIN = $(CURDIR)/target/release/pqsa

# The relay chain's tool, in Ark's workspace under wallet/, apart from the
# signer and its image. It holds the relay seed, never a leanSPHINCS key.
PQSA_RELAY = $(CURDIR)/wallet/target/release/pqsa-relay
SIGNER ?= local

ifeq ($(SIGNER),docker)
PQSA = docker run --rm --network none --user "$$(id -u):$$(id -g)" \
	-v "$(abspath $(dir $(PQ_KEY_FILE))):/keys:ro" $(IMAGE)
PQSA_KEY = /keys/$(notdir $(PQ_KEY_FILE))
else
PQSA = $(PQSA_BIN)
PQSA_KEY = $(abspath $(PQ_KEY_FILE))
endif

# ---------------------------------------------------------------------------
# The local chain
#
# anvil in a container, with CreateX from its keyless deployment transaction
# and the EntryPoint v0.9 and its SenderCreator set to their mainnet code at
# their mainnet addresses. The contracts land at the addresses their salts
# give, as on any chain. Its development keys are public: they sign for no
# other chain. LOCAL=1 points the holder's goals at it, with a key of its own.
# ---------------------------------------------------------------------------

LOCAL_CHAIN ?= pqsa-chain
LOCAL_PORT ?= 18545
LOCAL_RPC = http://127.0.0.1:$(LOCAL_PORT)
LOCAL_CHAIN_ID = 1337
MNEMONIC = test test test test test test test test test test test junk
LOCAL_DIR = artifacts/local

CREATEX = 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed
CREATEX_DEPLOYER = 0xeD456e05CaAb11d66C4c797dD6c1D6f9A7F352b5
CREATEX_PRESIGNED = contracts/createx/presigned-gaslimit-3000000.json
ENTRYPOINT_CODE = contracts/test/vectors/entrypoint-v09.json

# The salt miner, and how many zero bytes a mined address starts with: about
# fifteen seconds a contract for four on a GPU, an hour for five.
CREATEXCRUNCH ?= $(or $(shell command -v createxcrunch),$(HOME)/createXcrunch/target/release/createxcrunch)
SALT_ZEROS ?= 4

# An address constant of contracts/script/Addresses.sol.
ADDRESS_OF = perl -0ne 'print $$1 if /address internal constant $(1) =\s*(0x[0-9a-fA-F]{40});/' contracts/script/Addresses.sol

ifeq ($(LOCAL),1)
PQ_KEY_FILE = $(or $(LOCAL_KEY),$(LOCAL_DIR)/pq.key)
HOLDER_RPC = $(LOCAL_RPC)
else
PQ_KEY_FILE = $(PQ_KEY)
HOLDER_RPC = $(L1_RPC)
endif

# ---------------------------------------------------------------------------
# Setup and build
# ---------------------------------------------------------------------------

.PHONY: init
init:
	@echo "Initializing configuration files ..."
	@if [ ! -f .env ]; then \
		cp .env.example .env; chmod 600 .env; \
		echo "Created .env from .env.example; please review."; \
	else \
		echo ".env already exists."; \
	fi

# The contracts' dependencies, as contracts/soldeer.lock pins them, when they
# are not there yet (a fresh clone: .gitignore leaves them out).
.PHONY: deps
deps:
	@[ -n "$$(ls -A contracts/dependencies 2>/dev/null)" ] || { \
		echo "Installing the contracts' dependencies ..."; cd contracts && forge soldeer install; }

.PHONY: signer
signer:
	@cargo build --release --locked -p pqsa

.PHONY: relayer
relayer:
	@cd wallet && cargo build --release --locked -p pqsa-relay

.PHONY: build
build: deps signer relayer
	@echo "Building the contracts ..."
	@cd contracts && forge build >/dev/null

.PHONY: test
test: build
	@echo "Running the signer's tests ..."
	cargo test --release --locked -p pqsa
	@echo "Running the relay tool's and Ark's core's tests ..."
	cd wallet && cargo test --release --locked
	@echo "Running the contracts' tests ..."
	@# --force: `forge lint` after an edit can leave a test file in forge's cache
	@# with no artifact, and a plain build then skips its suite without a word.
	cd contracts && forge test --force

# Writes the verifier's vectors anew from the vendored reference: upstream's
# known answer and rejected cases (the target-sum forgeries among them), and
# fresh signatures.
.PHONY: vectors
vectors: signer
	$(PQSA_BIN) vectors ../vendor/leanVM/crates/lean_sphincs/tests/lean_sphincs contracts/test/vectors/verify.json

# Mines a CreateX salt for each contract whose salt in
# contracts/script/Addresses.sol is stale (its creation code changed since it
# was mined), in order, and writes it there with its address and the creation
# code's hash. Needs no chain. `make salts SALT_ZEROS=1` is instant, for a
# local try; a public deployment wants the default.
.PHONY: salts
salts: build
	@[ -x "$(CREATEXCRUNCH)" ] || { echo "Error: there is no createxcrunch at $(CREATEXCRUNCH) (set CREATEXCRUNCH)." >&2; exit 1; }
	@mined=$$(mktemp); pid=""; trap '[ -z "$$pid" ] || kill $$pid 2>/dev/null || true; rm -f "$$mined"' EXIT; \
	while :; do \
		line=$$(cd contracts && forge script script/Salts.s.sol:Salts 2>&1 | \
			sed -n 's/^ *salt \([A-Z]*\) stale \(0x[0-9a-f]\{64\}\)$$/\1 \2/p' | head -n 1); \
		[ -n "$$line" ] || { echo "Every salt is current."; break; }; \
		read -r key hash <<< "$$line"; \
		echo "Mining a salt for $$key ($(SALT_ZEROS) leading zero bytes) ..."; \
		: > "$$mined"; \
		"$(CREATEXCRUNCH)" create3 --leading $(SALT_ZEROS) --output "$$mined" > /dev/null 2>&1 & pid=$$!; \
		until [ -s "$$mined" ]; do \
			kill -0 $$pid 2>/dev/null || { echo "Error: createxcrunch stopped." >&2; exit 1; }; \
			sleep 1; \
		done; \
		kill $$pid; wait $$pid 2>/dev/null || true; pid=""; \
		read -r salt _ address < "$$mined"; \
		address=$$(cast to-check-sum-address "$$address"); \
		KEY=$$key SALT=$$salt ADDRESS=$$address HASH=$$hash perl -0pi -e \
			's/(constant $$ENV{KEY}_SALT =\s*)0x[0-9a-fA-F]{64}/$${1}$$ENV{SALT}/ or die; \
			 s/(address internal constant $$ENV{KEY} =\s*)0x[0-9a-fA-F]{40}/$${1}$$ENV{ADDRESS}/ or die; \
			 s/(constant $$ENV{KEY}_MINED =\s*)0x[0-9a-fA-F]{64}/$${1}$$ENV{HASH}/ or die' \
			contracts/script/Addresses.sol; \
		echo "  $$key at $$address (salt $$salt)"; \
	done

# ---------------------------------------------------------------------------
# The local chain
# ---------------------------------------------------------------------------

.PHONY: chain
chain:
	@if ! docker ps --format '{{.Names}}' | grep -x '$(LOCAL_CHAIN)' >/dev/null; then \
		docker rm -f '$(LOCAL_CHAIN)' >/dev/null 2>&1 || true; \
		echo "Starting the chain $(LOCAL_CHAIN) on port $(LOCAL_PORT) ..."; \
		docker run -d --name '$(LOCAL_CHAIN)' -p '127.0.0.1:$(LOCAL_PORT):8545' \
			--entrypoint anvil $(FOUNDRY_IMAGE) \
			--host 0.0.0.0 --chain-id $(LOCAL_CHAIN_ID) --mnemonic "$(MNEMONIC)" >/dev/null; \
	fi
	@for _ in $$(seq 60); do \
		cast chain-id --rpc-url $(LOCAL_RPC) >/dev/null 2>&1 && exit 0; \
		sleep 1; \
	done; \
	echo "Error: the chain did not come up at $(LOCAL_RPC)." >&2; exit 1

# Deploys the verifier and the factory on the local chain, with CreateX and
# the EntryPoint put there first if they are not.
.PHONY: up
up: chain build
	@id=$$(cast chain-id --rpc-url $(LOCAL_RPC)); [ "$$id" = $(LOCAL_CHAIN_ID) ] || { \
		echo "Error: the chain at $(LOCAL_RPC) is chain $$id, not the development chain. Its keys are public, and sign for no other." >&2; exit 1; }
	@if [ "$$(cast code $(CREATEX) --rpc-url $(LOCAL_RPC))" = 0x ]; then \
		echo "Deploying CreateX on $(LOCAL_CHAIN) ..."; \
		cast send $(CREATEX_DEPLOYER) --value 0.3ether --rpc-url $(LOCAL_RPC) \
			--private-key "$$(cast wallet private-key "$(MNEMONIC)" 1)" >/dev/null; \
		cast publish "$$(jq -r . $(CREATEX_PRESIGNED))" --rpc-url $(LOCAL_RPC) >/dev/null; \
		cast rpc anvil_mine 32 --rpc-url $(LOCAL_RPC) >/dev/null; \
	fi
	@ep=$$(jq -r .entryPoint $(ENTRYPOINT_CODE)); \
	if [ "$$(cast code $$ep --rpc-url $(LOCAL_RPC))" = 0x ]; then \
		echo "Putting the EntryPoint v0.9 on $(LOCAL_CHAIN) ..."; \
		cast rpc anvil_setCode "$$ep" "$$(jq -r .entryPointCode $(ENTRYPOINT_CODE))" --rpc-url $(LOCAL_RPC) >/dev/null; \
		cast rpc anvil_setCode "$$(jq -r .senderCreator $(ENTRYPOINT_CODE))" \
			"$$(jq -r .senderCreatorCode $(ENTRYPOINT_CODE))" --rpc-url $(LOCAL_RPC) >/dev/null; \
	fi
	@echo "Deploying the verifier and the factory ..."
	@out=$$(cd contracts && ADMIN_PRIVATE_KEY="$$(cast wallet private-key "$(MNEMONIC)" 1)" \
		forge script script/Deploy.s.sol:Deploy --rpc-url $(LOCAL_RPC) --broadcast --slow --non-interactive 2>&1) || { \
		echo "$$out" | tail -20 >&2; \
		! echo "$$out" | grep -q StaleSalt || echo "The contracts changed since their salts were mined: run make salts." >&2; \
		exit 1; }; \
	echo "$$out" | grep -E '^ *(- |verifier|factory)'

# ---------------------------------------------------------------------------
# Ark, the wallet: a browser extension (packages/ark) around a Rust core in
# WebAssembly (wallet/). PLAN.md is its plan. pnpm installs its JavaScript;
# wasm-pack builds the core.
# ---------------------------------------------------------------------------

.PHONY: ark-deps
ark-deps:
	@command -v pnpm >/dev/null || { echo "Error: Ark needs pnpm (https://pnpm.io)." >&2; exit 1; }
	@command -v wasm-pack >/dev/null || { echo "Error: Ark needs wasm-pack (https://rustwasm.github.io/wasm-pack/)." >&2; exit 1; }
	@rustup target add wasm32-unknown-unknown >/dev/null
	@# The extension's postinstall (wxt prepare) imports the core's bindings: a
	@# fresh checkout builds them first.
	@[ -f packages/ark/src/wasm/core.js ] || { mkdir -p packages/ark/public && \
		wasm-pack build wallet/wasm --release --target web --out-dir ../../packages/ark/src/wasm --out-name core && \
		cp packages/ark/src/wasm/core_bg.wasm packages/ark/public/core_bg.wasm; }
	@pnpm install --frozen-lockfile

# The extension for Chrome, into packages/ark/.output/chrome-mv3; load it
# unpacked from chrome://extensions.
.PHONY: ark
ark: ark-deps
	@pnpm build

# The extension for Firefox, into packages/ark/.output/firefox-mv2; load it
# from about:debugging as a temporary add-on.
.PHONY: ark-firefox
ark-firefox: ark-deps
	@pnpm build:firefox

# Ark's tests: its types, the extension's own, the core's wallet on the local
# chain, and both browsers end to end on it: the vault from onboarding to a
# stall re-signed, a backup moved from Chrome to Firefox, the popup, and a web
# page using the provider. The end-to-end tests compare the extension's
# signatures with the signer's, so the signer is built first.
.PHONY: test-ark
test-ark: signer up ark ark-firefox test-wallet
	pnpm typecheck
	pnpm test:unit
	ARK_LOCAL_RPC=$(LOCAL_RPC) pnpm test:e2e

# Ark's packages for release, into packages/ark/.output: Chrome's zip, to load
# unpacked or to submit; Firefox's, to sign as an unlisted add-on; and the
# extension's sources, which Firefox's review asks for.
.PHONY: ark-release
ark-release: ark-deps
	@cd packages/ark && pnpm zip && pnpm zip:firefox

# The core's wallet on the local chain: creation, a direct call, a rotation,
# and a stall resolved by the holder signing again (wallet/relay/src/local.rs).
.PHONY: test-wallet
test-wallet: up
	@cd wallet && ARK_LOCAL_RPC=$(LOCAL_RPC) cargo test --release --locked -p pqsa-relay -- --ignored --nocapture

# The relay chain's tests, on a chain of their own: every path a relay takes,
# and every way one can stall (scripts/test-relay.sh).
.PHONY: test-relay
test-relay: build
	@./scripts/test-relay.sh

.PHONY: down
down:
	@docker rm -f '$(LOCAL_CHAIN)' >/dev/null 2>&1 && echo "Stopped $(LOCAL_CHAIN)." || echo "$(LOCAL_CHAIN) is not running."

# The whole path on the local chain: a key, its account's address, ether sent
# there before the account exists, and an operation that creates the account
# and sends some of it on, submitted by an address with no authority over it.
# Then two holders each sign an operation and submit nothing, one relay
# transaction moves both accounts, the first holder's next operation takes the
# direct path, and the relay refuses an operation already spent, one that pays
# too little, and one that would create an account of another verifier.
.PHONY: demo
demo: up
	@mkdir -p -m 700 $(LOCAL_DIR)
	@[ -f $(LOCAL_DIR)/pq.key ] || $(PQSA_BIN) keygen $(LOCAL_DIR)/pq.key >/dev/null
	@account=$$($(MAKE) --no-print-directory -s address LOCAL=1 | sed -n 's/^ *account \(0x[0-9a-fA-F]\{40\}\)$$/\1/p'); \
	recipient=$$(cast wallet address --mnemonic "$(MNEMONIC)" --mnemonic-index 3); \
	echo "Account $$account, from the key in $(LOCAL_DIR)/pq.key."; \
	echo "Sending it 1 ether from a development account ..."; \
	cast send "$$account" --value 1ether --rpc-url $(LOCAL_RPC) \
		--private-key "$$(cast wallet private-key "$(MNEMONIC)" 2)" >/dev/null; \
	before=$$(cast balance "$$recipient" --rpc-url $(LOCAL_RPC)); \
	$(MAKE) --no-print-directory send LOCAL=1 TO="$$recipient" VALUE=0.25; \
	after=$$(cast balance "$$recipient" --rpc-url $(LOCAL_RPC)); \
	echo "The recipient received $$(cast from-wei $$((after - before))) ether."; \
	echo "The account holds $$(cast from-wei $$(cast balance "$$account" --rpc-url $(LOCAL_RPC))) ether."
	@[ -f $(LOCAL_DIR)/pq2.key ] || $(PQSA_BIN) keygen $(LOCAL_DIR)/pq2.key >/dev/null
	@[ -f $(LOCAL_DIR)/pq3.key ] || $(PQSA_BIN) keygen $(LOCAL_DIR)/pq3.key >/dev/null
	@echo; \
	signed () { $(MAKE) --no-print-directory -s send LOCAL=1 SUBMIT=0 "$$@" | sed -n 's/^Signed operation \(.*\.json\)$$/\1/p'; }; \
	refused () { \
		if out=$$($(MAKE) --no-print-directory -s relay LOCAL=1 OPS="$$1" 2>&1); then \
			echo "Error: the relay took an operation it should refuse ($$2)." >&2; exit 1; fi; \
		echo "$$out" | grep -q "drop .*$$2" || { echo "$$out" | tail -5 >&2; \
			echo "Error: the relay refused, but not because the operation $$2." >&2; exit 1; }; \
		echo "  refused: the operation $$2"; }; \
	recipient=$$(cast wallet address --mnemonic "$(MNEMONIC)" --mnemonic-index 3); \
	account=$$($(MAKE) --no-print-directory -s address LOCAL=1 | sed -n 's/^ *account \(0x[0-9a-fA-F]\{40\}\)$$/\1/p'); \
	second=$$($(MAKE) --no-print-directory -s address LOCAL=1 LOCAL_KEY=$(LOCAL_DIR)/pq2.key | sed -n 's/^ *account \(0x[0-9a-fA-F]\{40\}\)$$/\1/p'); \
	echo "A second holder's account $$second, from the key in $(LOCAL_DIR)/pq2.key; sending it 1 ether ..."; \
	cast send "$$second" --value 1ether --rpc-url $(LOCAL_RPC) \
		--private-key "$$(cast wallet private-key "$(MNEMONIC)" 2)" >/dev/null; \
	echo "Each holder signs an operation and submits nothing ..."; \
	first=$$(signed TO="$$recipient" VALUE=0.05); \
	other=$$(signed LOCAL_KEY=$(LOCAL_DIR)/pq2.key TO="$$recipient" VALUE=0.05); \
	[ -n "$$first" ] && [ -n "$$other" ] || { echo "Error: an operation was not signed." >&2; exit 1; }; \
	echo "One relay transaction moves both accounts ..."; \
	out=$$($(MAKE) --no-print-directory -s relay LOCAL=1 OPS="$$first $$other" 2>&1) || { echo "$$out" >&2; exit 1; }; \
	echo "$$out" | grep -vE '^ *(Building|Finished|Compiling|No files|Compiler)'; \
	for moved in "$$account" "$$second"; do \
		echo "$$out" | grep -qi "of $$moved succeeded$$" || { echo "Error: the relay did not move $$moved." >&2; exit 1; }; \
	done; \
	echo "The first holder's account exists now, so its own operation takes the direct path ..."; \
	out=$$($(MAKE) --no-print-directory -s send LOCAL=1 TO="$$recipient" VALUE=0.01 2>&1) || { echo "$$out" >&2; exit 1; }; \
	echo "$$out" | grep -E '^Path|transaction|keeps|succeeded'; \
	echo "$$out" | grep -q '^Path: direct' || { echo "Error: the holder's own operation did not take the direct path." >&2; exit 1; }; \
	echo "The relay refuses what would cost it ..."; \
	refused "$$other" "fails here"; \
	refused "$$(signed TO="$$recipient" VALUE=0.01 MAX_PRIORITY_FEE=0)" "pays too little"; \
	foreign=$$(signed LOCAL_KEY=$(LOCAL_DIR)/pq3.key TO="$$recipient" VALUE=0); \
	verifier=$$($(call ADDRESS_OF,VERIFIER) | tr A-F a-f); verifier=$${verifier#0x}; \
	jq --arg v "$$verifier" '.initCode |= sub($$v; "00000000000000000000000000000000000000aa")' "$$foreign" > "$$foreign.tmp"; \
	mv "$$foreign.tmp" "$$foreign"; \
	refused "$$foreign" "creates no account of this factory"

# ---------------------------------------------------------------------------
# A public chain: deployment
#
# The node is L1_RPC and the deployer ADMIN_PRIVATE_KEY, or DEPLOY_WALLET
# (forge's wallet flags) when that key is empty, both from .env. The contracts
# land at the addresses in contracts/script/Addresses.sol on every chain.
# ---------------------------------------------------------------------------

PUBLIC_GOALS = l1-ready deploy-plan deploy verify info
$(PUBLIC_GOALS): export ETH_RPC_URL := $(L1_RPC)

.PHONY: l1-ready
l1-ready:
	@[ -n "$$ETH_RPC_URL" ] || { echo "Error: L1_RPC not set (check .env)." >&2; exit 1; }
	@cast chain-id >/dev/null 2>&1 || { echo "Error: the node at L1_RPC does not answer." >&2; exit 1; }

# Works out what deploying the verifier and the factory costs there. Sends nothing.
.PHONY: deploy-plan
deploy-plan: l1-ready build
	@chain=$$(cast chain-id); mkdir -p artifacts/public/$$chain; \
	echo "Working out the deployment on chain $$chain. Nothing is sent ..."; \
	(cd contracts && forge script script/Deploy.s.sol:Deploy --rpc-url node --slow 2>&1 || true) | \
		tee artifacts/public/$$chain/deploy-plan.log | grep -E '^ *(- |verifier|factory)|Estimated|SIMULATION COMPLETE|rror' || true

# Deploys the verifier and the factory there. Forge's whole output is shown: a
# keystore's or a hardware wallet's prompt is in it. Gas for what is sent is
# the node's own estimate (--skip-simulation), not forge's: a chain that has
# repriced creating state, as Sepolia has, charges more than forge counts.
.PHONY: deploy
deploy: export ADMIN_PRIVATE_KEY := $(ADMIN_PRIVATE_KEY)
deploy: export ETHERSCAN_API_KEY := $(ETHERSCAN_API_KEY)
deploy: l1-ready build
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || [ -n "$(DEPLOY_WALLET)" ] || { \
		echo "Error: neither ADMIN_PRIVATE_KEY nor DEPLOY_WALLET is set (check .env)." >&2; exit 1; }
	@# (Checked here, by the shell itself: a key forge cannot read would be quoted in its error, and its output is kept.)
	@[ -z "$$ADMIN_PRIVATE_KEY" ] || [[ "$$ADMIN_PRIVATE_KEY" =~ ^0x[0-9a-fA-F]{64}$$ ]] || { \
		echo "Error: ADMIN_PRIVATE_KEY is not 0x and 64 hex digits (check .env)." >&2; exit 1; }
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || unset ADMIN_PRIVATE_KEY; \
	chain=$$(cast chain-id); mkdir -p artifacts/public/$$chain; \
	echo "Deploying the verifier and the factory on chain $$chain ..."; \
	(cd contracts && forge script script/Deploy.s.sol:Deploy --rpc-url node --slow --skip-simulation --gas-estimate-multiplier 110 \
		--broadcast $(DEPLOY_WALLET) 2>&1 || true) | tee artifacts/public/$$chain/deploy.log; \
	grep -q -E 'ONCHAIN EXECUTION COMPLETE|already at' artifacts/public/$$chain/deploy.log || { \
		echo "Error: the deployment did not complete (see artifacts/public/$$chain/deploy.log)." >&2; exit 1; }
	@if [ -n "$$ETHERSCAN_API_KEY" ]; then $(MAKE) --no-print-directory verify; \
	else echo "ETHERSCAN_API_KEY is not set: the contracts are not verified (set it, then make verify)."; fi

# The source of the verifier, the factory and the account implementation,
# verified on Etherscan. A contract already verified is skipped.
.PHONY: verify
verify: export ETHERSCAN_API_KEY := $(ETHERSCAN_API_KEY)
verify: l1-ready build
	@[ -n "$$ETHERSCAN_API_KEY" ] || { echo "Error: ETHERSCAN_API_KEY is not set (check .env)." >&2; exit 1; }
	@chain=$$(cast chain-id); \
	lines=$$(cd contracts && forge script script/Verify.s.sol:Verify 2>&1) || { printf '%s\n' "$$lines" >&2; exit 1; }; \
	failed=0; \
	while read -r _ source address arguments options; do \
		if [ "$$(cast codesize "$$address")" = 0 ]; then \
			echo "  $$source is not deployed at $$address on chain $$chain."; failed=1; continue; \
		fi; \
		echo "Verifying $$source at $$address ..."; \
		args=(); [ "$$arguments" = 0x ] || args=(--constructor-args "$$arguments"); \
		if [ "$$options" != - ]; then read -r -a extra <<< "$$options"; args+=("$${extra[@]}"); fi; \
		(cd contracts && forge verify-contract --rpc-url node --watch "$${args[@]}" "$$address" "$$source") </dev/null || failed=1; \
	done < <(printf '%s\n' "$$lines" | sed -n 's/^ *verify \(.*\)$$/verify \1/p'); \
	[ "$$failed" = 0 ] || { echo "Error: not every contract is verified on chain $$chain (make verify retries)." >&2; exit 1; }; \
	echo "Every contract is verified on chain $$chain."

.PHONY: info
info: l1-ready build
	@chain=$$(cast chain-id); \
	echo "Chain $$chain:"; \
	echo "  verifier $$($(call ADDRESS_OF,VERIFIER))"; \
	echo "  factory  $$($(call ADDRESS_OF,FACTORY))"; \
	out=$$(cd contracts && forge script script/Op.s.sol:Op --sig 'contracts()' --rpc-url node 2>&1) || { \
		echo "$$out" | grep -E 'Squatted|rror' | tail -3 >&2; \
		echo "Error: a contract at these addresses holds other code than it should. Do not use them on this chain." >&2; exit 1; }; \
	echo "$$out" | sed -n 's/^ *contracts /  contracts: /p'

# ---------------------------------------------------------------------------
# A holder's goals
#
# The leanSPHINCS secret is the file PQ_KEY. An operation is signed into a
# file that anyone may submit: its signature binds the operation, never who
# submits it or who is repaid. Operations reach the EntryPoint's `handleOps`
# through a relayer, an ordinary address that pays the gas up front and is
# repaid by the accounts; it has no authority over any of them. The relayer
# is a chain of addresses from RELAY_SEED when that is set (see `relay`), and
# otherwise SUBMITTER_PRIVATE_KEY (or SUBMIT_WALLET and SUBMITTER). SUBMIT=0
# signs and keeps the file without submitting it. LOCAL=1 runs each goal
# against the local chain with a key and a relay seed of its own.
# ---------------------------------------------------------------------------

HOLDER_GOALS = address send op rotate sign-message relay relay-address relay-sweep
$(HOLDER_GOALS): export ETH_RPC_URL := $(HOLDER_RPC)
ifeq ($(LOCAL),1)
$(HOLDER_GOALS): export SUBMITTER_PRIVATE_KEY := $(shell cast wallet private-key "$(MNEMONIC)" 4 2>/dev/null)
RELAY_SEED_FILE = $(LOCAL_DIR)/relay.seed
else
$(HOLDER_GOALS): export SUBMITTER_PRIVATE_KEY := $(SUBMITTER_PRIVATE_KEY)
RELAY_SEED_FILE = $(RELAY_SEED)
endif
$(HOLDER_GOALS): export SUBMITTER := $(SUBMITTER)

# What the relayer pays over the base fee, in wei; an operation must pay at
# least as much.
RELAY_TIP ?= 100000000

# What each address of the relay chain holds, in ether: the vault pays it to
# the next address in every relay. It must cover a relay's gas limit at its
# maximum fee, and it is all an attacker who broke a key in flight could take.
RELAY_FUND ?= 0.01

# How long a relay waits for its transaction to land, in seconds. A
# transaction still pending then is the next run's to report or replace.
RELAY_WAIT ?= 300

# The settings a holder's forge script reads, the empty ones left out.
HOLDER_ENV = PQ_PUBLIC_KEY="$$($(PQSA) pubkey "$(PQSA_KEY)")" \
	$(if $(PQ_ACCOUNT),ACCOUNT=$(PQ_ACCOUNT)) $(if $(PQ_VERIFIER),ACCOUNT_VERIFIER=$(PQ_VERIFIER)) \
	$(if $(MAX_PRIORITY_FEE),MAX_PRIORITY_FEE=$(MAX_PRIORITY_FEE)) $(if $(MAX_FEE),MAX_FEE=$(MAX_FEE)) \
	$(if $(CALL_GAS),CALL_GAS=$(CALL_GAS)) $(if $(VERIFICATION_GAS),VERIFICATION_GAS=$(VERIFICATION_GAS))

# The two words of the 40-byte public key in $$public, as the verifier takes
# them: $$seed and $$root, each 20 bytes at the start of a word.
KEY_WORDS = key=$${public\#0x}; \
	[ $${\#key} = 80 ] || { echo "Error: $$public is not a 40-byte public key." >&2; exit 1; }; \
	seed=0x$${key:0:40}000000000000000000000000; root=0x$${key:40:40}000000000000000000000000

KEY_THERE = [ -n "$(PQ_KEY_FILE)" ] && [ -f "$(PQ_KEY_FILE)" ] || { \
		echo "Error: there is no leanSPHINCS key at '$(PQ_KEY_FILE)' (set PQ_KEY in .env, or make key)." >&2; exit 1; }

# The account's address, from the account named or the key.
ACCOUNT_OF = $(if $(PQ_ACCOUNT),echo $(PQ_ACCOUNT),cd contracts && env $(HOLDER_ENV) \
	forge script script/Op.s.sol:Op --sig 'account()' 2>&1 | sed -n 's/^ *account \(0x[0-9a-fA-F]\{40\}\)$$/\1/p')

# ---------------------------------------------------------------------------
# The relay chain
#
# RELAY_SEED is a file only its owner may read, holding 32 random bytes. Key i
# of its chain is Keccak-256 of a tag, the seed and i, and address i the key's
# address. The chain's head is the first address whose nonce is zero: no
# transaction has shown its public key. It holds RELAY_FUND ether and nothing
# more, and submits one relay: directly to the vault, the holder's own
# account, sending it everything beyond the transaction's gas; or through the
# EntryPoint, after which it returns what it has left to the vault. Either way
# the vault pays the next address RELAY_FUND in the same transaction, so the
# money behind the chain sits in the vault, under leanSPHINCS. Send the first
# head RELAY_FUND once, from any wallet (`make relay-address`).
#
# Everything on chain is pqsa-relay's: it reads the seed itself (no other
# program ever sees it), finds the head, signs the chain's transactions at
# their confirmed nonces, sends and waits for them, replaces one that stalls,
# and settles what an earlier run left pending (RELAY_SEED.pending), so that
# running a command again after a stall never makes its call twice. forge
# builds the operations and the calldata; the signer signs them.
# ---------------------------------------------------------------------------

# The relayer, made ready in the recipe's shell: with a relay seed, the seed
# loaded and $$chain=1; otherwise the submitter checked and $$chain=0.
ifneq ($(RELAY_SEED_FILE),)
RELAY_LOAD = $(if $(filter 1,$(LOCAL)),[ -f "$(RELAY_SEED_FILE)" ] || { mkdir -p -m 700 "$(dir $(RELAY_SEED_FILE))"; \
		$(PQSA_RELAY) seed "$(RELAY_SEED_FILE)"; };) \
	[ -f "$(RELAY_SEED_FILE)" ] || { echo "Error: there is no relay seed at '$(RELAY_SEED_FILE)' (make relay-seed)." >&2; exit 1; }; \
	unset SUBMITTER_PRIVATE_KEY; chain=1
else
RELAY_LOAD = [ -n "$$SUBMITTER_PRIVATE_KEY" ] || { [ -n "$(SUBMIT_WALLET)" ] && [ -n "$$SUBMITTER" ]; } || { \
		echo "Error: set RELAY_SEED, or SUBMITTER_PRIVATE_KEY, or SUBMIT_WALLET and SUBMITTER (check .env)." >&2; exit 1; }; \
	[ -n "$$SUBMITTER_PRIVATE_KEY" ] || unset SUBMITTER_PRIVATE_KEY; chain=0
endif

# The vault: the holder's own account, which funds the chain and is repaid.
RELAY_VAULT = $(KEY_THERE); vault=$$($(ACCOUNT_OF)); \
	[ -n "$$vault" ] || { echo "Error: the vault, the account of PQ_KEY, could not be worked out." >&2; exit 1; }

# What every pqsa-relay command that sends needs: the tip, how long to wait,
# and RELAY_FUND in wei.
RELAY_ARGS = --tip $(RELAY_TIP) --wait $(RELAY_WAIT)
FUND_WEI = $$(cast to-wei $(RELAY_FUND) ether)

# Readies a relay: with the chain, finds the vault, and has pqsa-relay settle
# what earlier runs left pending, find the head, and move on what the address
# before it holds (to the head, if its relay reverted and so never funded the
# head; otherwise, if it is worth a transfer, to the vault). Sets $$index,
# $$head, $$headbal, $$next and $$vaultcode, and $$fund, the settings that
# make the vault pay the next address RELAY_FUND. LOCAL=1 sends the first head
# RELAY_FUND from a development account.
RELAY_PREP = $(RELAY_LOAD); fund=; \
	if [ "$$chain" = 1 ]; then \
		$(RELAY_VAULT); \
		prep=$$($(PQSA_RELAY) prepare "$(RELAY_SEED_FILE)" --vault "$$vault" $(RELAY_ARGS)); \
		read -r index head headbal next vaultcode <<< "$$prep"; \
		$(if $(filter 1,$(LOCAL)),if [ "$$headbal" = 0 ]; then \
			cast send "$$head" --value $(RELAY_FUND)ether --private-key "$$(cast wallet private-key "$(MNEMONIC)" 4)" >/dev/null; \
			headbal=$$(cast balance "$$head"); fi;) \
		[ "$$headbal" != 0 ] || { echo "Error: the relay chain's head $$head holds nothing. Send it $(RELAY_FUND) Ether once, from any wallet; the vault funds every head after it." >&2; exit 1; }; \
		echo "  relaying from address $$index of the chain, $$head, which holds $$(cast from-wei $$headbal) ether"; \
		fund="FUND_TO=$$next FUND_VALUE=$(FUND_WEI)"; \
	fi

# Relays the signed operations in $$files (paths from contracts/, separated by
# commas), and $$funding if set, after RELAY_PREP, in one transaction, logging
# forge's checks to $$log. forge refuses what would cost the relayer, and
# with the chain writes the call for pqsa-relay to send; otherwise forge sends
# it from the submitter. $$require, if set, names an operation that must
# succeed.
RELAY_SUBMIT = basefee=$$(cast base-fee); maxfee=$$((2 * basefee + $(RELAY_TIP))); txdata="$$log.handleops"; \
	if (cd contracts && env OP_FILES="$$files" FUNDING_FILE="$${funding:-}" RELAY_VAULT="$${vault:-}" TX_DATA_FILE="../$$txdata" \
		$$([ "$$chain" = 1 ] && echo RELAY_HEAD=$$head) RELAY_TIP=$(RELAY_TIP) RELAY_MAX_FEE=$$maxfee \
		RELAY_OWN=$${own:-$${vault:-0x0000000000000000000000000000000000000000}} \
		$(if $(PQ_VERIFIER),ACCOUNT_VERIFIER=$(PQ_VERIFIER)) \
		forge script script/Op.s.sol:Op --sig 'relay()' --rpc-url node \
		$$([ "$$chain" = 1 ] || echo --broadcast --slow --priority-gas-price $(RELAY_TIP) --with-gas-price $$maxfee) \
		$(SUBMIT_WALLET)) > "$$log" 2>&1; \
		then sent=1; else sent=0; fi; \
	sed -n 's/^ *\(relay\|drop\) /  \1 /p' "$$log"; \
	[ "$$sent" = 1 ] || { \
		grep -qE 'NothingToRelay' "$$log" && echo "Error: no operation could be relayed." >&2; \
		grep -qE 'FundingRefused' "$$log" && echo "Error: the vault's operation funding the next head could not be relayed." >&2; \
		need=$$(sed -n 's/.*Underfunded(\(0x[0-9a-fA-F]*\), \([0-9]*\)[ )].*/\1 \2/p' "$$log" | head -1); \
		[ -z "$$need" ] || echo "Error: the submitter $${need% *} needs $$(cast from-wei $${need\#* }) ether to send this; fund it." >&2; \
		grep -E 'rror' "$$log" | grep -vE 'NothingToRelay|FundingRefused|Underfunded' | tail -3 >&2 || true; \
		echo "Error: nothing was submitted (see $$log)." >&2; exit 1; }; \
	if [ "$$chain" = 1 ]; then \
		$(PQSA_RELAY) entrypoint "$(RELAY_SEED_FILE)" --index $$index --vault $$vault \
			--entrypoint $$(sed -n 's/^ *to \(0x[0-9a-fA-F]\{40\}\)$$/\1/p' "$$log" | tail -1) \
			--data "$$txdata" --fund $(FUND_WEI) $(RELAY_ARGS) $${require:-} $(if $(filter 1,$(LOCAL)),--strict); \
	else \
		$(PQSA_RELAY) report --tx $$(jq -r '.receipts[-1].transactionHash' contracts/broadcast/Op.s.sol/$$(cast chain-id)/relay-latest.json) $${require:-}; \
	fi

# Prepares an operation making $$calldata on the account into $$op, with
# $$fund's settings and the nonce key $$noncekey (0 if empty), and signs it
# there. Sets $$hash and $$out. The vault's operations that only fund the
# relay chain take nonce key 1, so that they never wait on, or block, the
# holder's own operations in the same batch.
OP_SIGN = out=$$(cd contracts && env $(HOLDER_ENV) $$fund $${noncekey:+NONCE_KEY=$$noncekey} CALL_DATA="$$calldata" OP_FILE="../$$op" \
		forge script script/Op.s.sol:Op --sig 'prepare()' --rpc-url node 2>&1) || { \
		echo "$$out" | tail -20 >&2; exit 1; }; \
	echo "$$out" | sed -n 's/^ *\(account\|create\|prefund\|holds\|funds\|WARNING\)/  \1/p'; \
	hash=$$(echo "$$out" | sed -n 's/^ *userOpHash \(0x[0-9a-f]\{64\}\)$$/\1/p'); \
	message=$$(echo "$$out" | sed -n 's/^ *message \(0x[0-9a-f]\{80\}\)$$/\1/p'); \
	[ -n "$$hash" ] && [ "$$message" = "$${hash}0000000000000000" ] || { echo "Error: no operation hash." >&2; exit 1; }; \
	echo "Signing $$hash with leanSPHINCS ..."; \
	sig=$$op.sig; $(PQSA) sign "$(PQSA_KEY)" "$$message" > "$$sig"; \
	jq --rawfile s "$$sig" '.signature = ($$s | rtrimstr("\n"))' "$$op" > "$$op.tmp"; mv "$$op.tmp" "$$op"; rm -f "$$sig"

# A direct execution making $$calldata on the vault, after RELAY_PREP: the
# key signs `directDigest` of the call and of paying the next head RELAY_FUND,
# with the head as the only address allowed to submit. The head submits it to
# the vault itself, with no EntryPoint, and sends the vault everything it
# holds beyond the transaction's cost: its gas, as the node estimates it, at
# the base fee with room for one block's rise and RELAY_TIP (pqsa-relay
# direct). What the head keeps is only the gas it did not use. A call that
# costs more than the head holds is refused before it is sent, with how much
# more to send the head. The file is $$op, the log $$log.
DIRECT_RUN = out=$$(cd contracts && env $(HOLDER_ENV) $$fund DIRECT_SUBMITTER=$$head CALL_DATA="$$calldata" \
		OP_FILE="../$$op" forge script script/Op.s.sol:Op --sig 'prepareDirect()' --rpc-url node 2>&1) || { \
		echo "$$out" | tail -20 >&2; exit 1; }; \
	echo "$$out" | sed -n 's/^ *\(account\|direct nonce\|funds\|WARNING\)/  \1/p'; \
	digest=$$(echo "$$out" | sed -n 's/^ *digest \(0x[0-9a-f]\{64\}\)$$/\1/p'); \
	message=$$(echo "$$out" | sed -n 's/^ *message \(0x[0-9a-f]\{80\}\)$$/\1/p'); \
	[ -n "$$digest" ] && [ "$$message" = "$${digest}0000000000000000" ] || { echo "Error: no direct digest." >&2; exit 1; }; \
	echo "Signing $$digest with leanSPHINCS ..."; \
	sig=$$op.sig; $(PQSA) sign "$(PQSA_KEY)" "$$message" > "$$sig"; \
	jq --rawfile s "$$sig" '.signature = ($$s | rtrimstr("\n"))' "$$op" > "$$op.tmp"; mv "$$op.tmp" "$$op"; rm -f "$$sig"; \
	data=$$(cd contracts && OP_FILE="../$$op" forge script script/Op.s.sol:Op --sig 'directCalldata()' 2>&1 | \
		sed -n 's/^ *calldata \(0x[0-9a-f]*\)$$/\1/p'); \
	[ -n "$$data" ] || { echo "Error: the direct execution could not be encoded." >&2; exit 1; }; \
	printf '%s' "$$data" > "$$op.data"; \
	$(PQSA_RELAY) direct "$(RELAY_SEED_FILE)" --index $$index --vault $$vault --data "$$op.data" --fund $(FUND_WEI) $(RELAY_ARGS)

# One operation making $$calldata on the account: prepared by forge, its
# message (its hash and eight zero bytes) signed by the signer, the signature
# put in the operation's file, and the file relayed unless SUBMIT=0. Relayed
# by the chain, it also pays the next head RELAY_FUND, and once the account
# is deployed it takes the direct path (DIRECT_RUN) instead of the
# EntryPoint. The file is kept under artifacts/ops/<chain>/.
OP_RUN = dir=artifacts/ops/$$(cast chain-id); mkdir -p $$dir; stamp=$$(date +%Y%m%d-%H%M%S)-$$RANDOM; \
	op=$$dir/$$stamp.json; log=$$dir/$$stamp.log; fund=; \
	if [ "$(SUBMIT)" = 0 ]; then \
		$(OP_SIGN); \
		echo "Signed operation $$op"; \
		echo "  Anyone may submit it: make relay OPS=$$op"; \
	else \
		$(RELAY_PREP); \
		if [ "$$chain" = 1 ] && [ "$$vaultcode" != 0 ]; then \
			echo "Path: direct, from the relay chain to the vault."; \
			$(DIRECT_RUN); \
		else \
			$(OP_SIGN); \
			echo "Path: the EntryPoint$$([ "$$chain" = 1 ] && echo ', since the account is not deployed yet')."; \
			own=$$(echo "$$out" | sed -n 's/^ *account \(0x[0-9a-fA-F]\{40\}\)$$/\1/p'); \
			files="../$$op"; funding=; require="--require $$hash"; $(RELAY_SUBMIT); \
		fi; \
	fi

# Makes a leanSPHINCS secret at PQ_KEY, readable only by its owner, and prints
# its public key. Refuses to replace one.
.PHONY: key
key: signer
	@[ -n "$(PQ_KEY_FILE)" ] || { echo "Error: PQ_KEY is not set (check .env)." >&2; exit 1; }
	@mkdir -p -m 700 "$(dir $(PQ_KEY_FILE))"
	@echo "Public key: $$($(PQSA_BIN) keygen "$(PQ_KEY_FILE)")"
	@echo "Secret written to $(PQ_KEY_FILE). Back it up: nothing else recovers the account."

.PHONY: pubkey
pubkey: signer
	@$(KEY_THERE)
	@$(PQSA) pubkey "$(PQSA_KEY)"

# The account's address and whether it is deployed. Ether and tokens may be
# sent to it before it is: the first operation creates it.
.PHONY: address
address: build
	@$(KEY_THERE)
	@out=$$(cd contracts && env $(HOLDER_ENV) forge script script/Op.s.sol:Op --sig 'account()' \
		$(if $(HOLDER_RPC),--rpc-url node) 2>&1) || { \
		echo "$$out" | grep -E 'Squatted|NotAnAccount|rror' | tail -3 >&2; \
		echo "Error: the contracts or the account hold other code than they should. Do not fund this account." >&2; exit 1; }; \
	echo "$$out" | sed -n 's/^ *\(account\|deployed\|contracts\|WARNING\)/  \1/p'

# An operation that sends VALUE ether, and calldata if DATA is given:
#   make send TO=0x... VALUE=0.1 [DATA=0x...]
.PHONY: send
send: build
	@$(KEY_THERE)
	@[ -n "$(TO)" ] || { echo 'Usage: make send TO=0x... VALUE=0.1 [DATA=0x...]' >&2; exit 1; }
	@calldata=$$(cast calldata 'execute(address,uint256,bytes)' "$(TO)" "$$(cast to-wei $(or $(VALUE),0) ether)" "$(or $(DATA),0x)"); \
	$(OP_RUN)

# An operation making any call on the account, such as executeBatch:
#   make op CALL_DATA=0x...
.PHONY: op
op: build
	@$(KEY_THERE)
	@[ -n "$(CALL_DATA)" ] || { echo 'Usage: make op CALL_DATA=0x...' >&2; exit 1; }
	@calldata="$(CALL_DATA)"; $(OP_RUN)

# Rotates the account to the key at NEW_PQ_KEY, and to NEW_VERIFIER if given.
# The new key signs its own adoption; the current key signs the operation.
# Afterwards set PQ_KEY to the new key and PQ_ACCOUNT to the account.
.PHONY: rotate
rotate: build
	@$(KEY_THERE)
	@[ -n "$(NEW_PQ_KEY)" ] && [ -f "$(NEW_PQ_KEY)" ] || { echo 'Usage: make rotate NEW_PQ_KEY=path [NEW_VERIFIER=0x...]' >&2; exit 1; }
	@[ "$(SUBMIT)" != 0 ] || { echo "Error: rotate submits its operation itself, to check the account took the new key." >&2; exit 1; }
	@account=$$($(ACCOUNT_OF)); \
	[ "$$(cast codesize "$$account")" != 0 ] || { echo "Error: the account $$account is not deployed yet; its first operation creates it." >&2; exit 1; }; \
	verifier=$(or $(NEW_VERIFIER),$$(cast call "$$account" 'verifier()(address)')); \
	public=$$($(PQSA_BIN) pubkey "$(NEW_PQ_KEY)"); \
	$(KEY_WORDS); \
	digest=$$(cast call "$$account" 'rotationDigest(address,bytes32,bytes32)(bytes32)' "$$verifier" "$$seed" "$$root"); \
	proof=$$($(PQSA_BIN) sign "$(NEW_PQ_KEY)" "$${digest}0000000000000000"); \
	inner=$$(cast calldata 'rotate(address,bytes32,bytes32,bytes)' "$$verifier" "$$seed" "$$root" "$$proof"); \
	calldata=$$(cast calldata 'execute(address,uint256,bytes)' "$$account" 0 "$$inner"); \
	echo "Rotating $$account to the key $$public under the verifier $$verifier ..."; \
	$(OP_RUN); \
	[ "$$(cast call "$$account" 'publicKeySeed()(bytes32)')" = "$$seed" ] && \
	[ "$$(cast call "$$account" 'publicKeyRoot()(bytes32)')" = "$$root" ] || { \
		echo "Error: the account still answers to its old key. Keep PQ_KEY as it is." >&2; exit 1; }; \
	echo "The account now answers to the new key. Set PQ_KEY=$(NEW_PQ_KEY) and PQ_ACCOUNT=$$account in .env."

# An ERC-1271 signature of an application's hash: the key signs the account's
# messageDigest of it, and eight zero bytes. Prints the signature.
#   make sign-message HASH=0x...
.PHONY: sign-message
sign-message: build
	@$(KEY_THERE)
	@[ -n "$(HASH)" ] || { echo 'Usage: make sign-message HASH=0x...' >&2; exit 1; }
	@account=$$($(ACCOUNT_OF)); \
	[ "$$(cast codesize "$$account")" != 0 ] || { echo "Error: the account $$account is not deployed yet; ERC-1271 needs its code." >&2; exit 1; }; \
	digest=$$(cast call "$$account" 'messageDigest(bytes32)(bytes32)' "$(HASH)"); \
	$(PQSA) sign "$(PQSA_KEY)" "$${digest}0000000000000000"

# Makes the relay chain's seed at RELAY_SEED, readable only by its owner.
# Refuses to replace one. The seed holds no authority over any account; it
# holds the gas money the chain carries.
.PHONY: relay-seed
relay-seed: relayer
	@[ -n "$(RELAY_SEED)" ] || { echo "Error: RELAY_SEED is not set (check .env)." >&2; exit 1; }
	@[ ! -e "$(RELAY_SEED)" ] || { echo "Error: $(RELAY_SEED) exists; it is not replaced." >&2; exit 1; }
	@mkdir -p -m 700 "$(dir $(RELAY_SEED))"
	@$(PQSA_RELAY) seed "$(RELAY_SEED)"
	@echo "Relay seed written to $(RELAY_SEED). make relay-address prints the address to fund."

# The relay chain's head: the address to send RELAY_FUND to, once, before the
# first relay; the vault funds every head after it.
.PHONY: relay-address
relay-address: build
	@[ -n "$(RELAY_SEED_FILE)" ] || { echo "Error: RELAY_SEED is not set (check .env)." >&2; exit 1; }
	@$(RELAY_LOAD); $(PQSA_RELAY) address "$(RELAY_SEED_FILE)" --fund $(FUND_WEI)

# Moves what the address before the relay chain's head kept: to the head if
# the head holds nothing (a relay that reverted), otherwise to the vault. Every
# relay does this first; this goal does it alone.
.PHONY: relay-sweep
relay-sweep: build
	@[ -n "$(RELAY_SEED_FILE)" ] || { echo "Error: RELAY_SEED is not set (check .env)." >&2; exit 1; }
	@$(RELAY_LOAD); $(RELAY_VAULT); $(PQSA_RELAY) sweep "$(RELAY_SEED_FILE)" --vault "$$vault" $(RELAY_ARGS)

# Relays signed operations, a holder's own or anyone else's, in one
# transaction. Each file is an operation as `send`, `op` or SUBMIT=0 writes
# it. An operation that would not land, or would not repay the relayer, is
# dropped and the rest go on: see `relay` in contracts/script/Op.s.sol.
# Relayed by the chain, the batch also carries an operation of the vault, the
# account of PQ_KEY, that pays the next head RELAY_FUND; it is signed here.
#   make relay OPS="op1.json op2.json"
.PHONY: relay
relay: build
	@[ -n "$(OPS)" ] || { echo 'Usage: make relay OPS="op1.json op2.json ..."' >&2; exit 1; }
	@dir=artifacts/ops/$$(cast chain-id)/relay; mkdir -p $$dir; stamp=$$(date +%Y%m%d-%H%M%S)-$$RANDOM; \
	log=$$dir/$$stamp.log; files=; n=0; funding=; \
	for f in $(OPS); do \
		[ -f "$$f" ] || { echo "Error: there is no file $$f." >&2; exit 1; }; \
		jq -e 'type == "object" and (.signature | type) == "string"' "$$f" >/dev/null 2>&1 || { \
			echo "Error: $$f is not a signed operation." >&2; exit 1; }; \
		n=$$((n + 1)); copy=$$dir/$$stamp-$$n.json; cp "$$f" "$$copy"; \
		echo "  $$copy is $$f"; files="$${files:+$$files,}../$$copy"; \
	done; \
	$(RELAY_PREP); \
	if [ "$$chain" = 1 ]; then \
		echo "The vault signs the operation that funds the next head ..."; \
		op=$$dir/$$stamp-fund.json; calldata=0x; noncekey=1; $(OP_SIGN); funding="../$$op"; \
	fi; \
	$(RELAY_SUBMIT)

# ---------------------------------------------------------------------------
# The signer's image
#
# `pqsa` alone, built from this tree's sources and pcs's vendored leanSPHINCS
# and Keccak-256 (the context is pcs's root), run as an unprivileged user. It needs no network and is run with none.
# ---------------------------------------------------------------------------

.PHONY: image
image:
	@echo "Building $(IMAGE) ..."
	docker build \
		--build-arg BUILD_IMAGE=$(BUILD_IMAGE) \
		--build-arg RUNTIME_IMAGE=$(RUNTIME_IMAGE) \
		--build-arg PQSA_UID=$(PQSA_UID) \
		-t $(IMAGE) \
		-f Dockerfile ..
	@echo "Build complete: $(IMAGE)"

# The image signs as this tree's signer verifies: a throwaway key made and
# used inside it, its signature checked here.
.PHONY: verify-image
verify-image: signer
	@echo "Verifying $(IMAGE) ..."
	@message=0x$$(head -c 36 /dev/urandom | od -An -tx1 | tr -d ' \n'); \
	out=$$(docker run --rm --network none --entrypoint sh $(IMAGE) -c \
		"pqsa keygen /tmp/k && pqsa sign /tmp/k $$message"); \
	{ read -r public; read -r signature; } <<< "$$out"; \
	$(PQSA_BIN) verify "$$public" "$$message" "$$signature" >/dev/null && \
		echo "  The image's signature verifies here." || { echo "Error: the image's signature does not verify." >&2; exit 1; }

# The image with ARGS, the key's folder mounted read-only at /keys:
#   make run-image ARGS="pubkey /keys/pq.key"
.PHONY: run-image
run-image:
	@[ -n "$(PQ_KEY_FILE)" ] || { echo "Error: PQ_KEY is not set (check .env)." >&2; exit 1; }
	@docker run --rm --network none --user "$$(id -u):$$(id -g)" \
		-v "$(abspath $(dir $(PQ_KEY_FILE))):/keys:ro" $(IMAGE) $(ARGS)

# ---------------------------------------------------------------------------

.PHONY: clean
clean:
	@echo "Removing build output and kept operations ..."
	rm -rf target contracts/out contracts/cache contracts/broadcast artifacts/ops artifacts/test

.PHONY: help
help:
	@echo "PQ Smart Account"
	@echo ""
	@echo "  init             Create .env from .env.example."
	@echo "  build            Build the signer and the contracts."
	@echo "  test             The signer's and the contracts' tests."
	@echo "  test-relay       The relay chain's tests on a chain of their own: every path, every stall."
	@echo "  ark              Ark, the wallet, for Chrome (packages/ark/.output/chrome-mv3)."
	@echo "  ark-firefox      Ark for Firefox (packages/ark/.output/firefox-mv2)."
	@echo "  test-ark         Ark's tests: its types, its core's wallet, and Chrome and Firefox end to end."
	@echo "  test-wallet      Ark's core wallet on the local chain: creation, direct, rotation, a stall re-signed."
	@echo "  ark-release      Ark's release packages for Chrome and Firefox (packages/ark/.output)."
	@echo "  vectors          Write the verifier's test vectors anew from the reference."
	@echo "  salts            Mine a CreateX salt for each contract whose creation code changed."
	@echo ""
	@echo "  chain            Start the local chain alone."
	@echo "  up               The local chain with CreateX, the EntryPoint, the verifier and the factory."
	@echo "  demo             Up, then a key, its account, ether sent there, and an operation."
	@echo "  down             Stop the local chain. Its state is not kept."
	@echo ""
	@echo "  deploy-plan      Work out the deployment's cost on L1_RPC. Sends nothing."
	@echo "  deploy           Deploy the verifier and the factory on L1_RPC; verify them if ETHERSCAN_API_KEY is set."
	@echo "  verify           Verify the verifier, the factory and the implementation on Etherscan."
	@echo "  info             Whether the contracts are deployed on L1_RPC's chain."
	@echo ""
	@echo "  key              Make a leanSPHINCS secret at PQ_KEY."
	@echo "  pubkey           Print its public key."
	@echo "  address          The account's address, and whether it is deployed."
	@echo "  send TO= VALUE=  An operation that sends VALUE ether (and DATA= calldata)."
	@echo "  op CALL_DATA=    An operation making any call on the account."
	@echo "                   (Direct to the account once it exists; SUBMIT=0 signs into a file for anyone to relay.)"
	@echo "  relay OPS=       Relay signed operations, anyone's, in one transaction."
	@echo "  relay-seed       Make the relay chain's seed at RELAY_SEED."
	@echo "  relay-address    The relay chain's head and the address after it; where top-ups go."
	@echo "  relay-sweep      Move what the address before the head kept: to the head after a revert, else to the vault."
	@echo "  rotate NEW_PQ_KEY=   Rotate the account to a new key (and NEW_VERIFIER=)."
	@echo "  sign-message HASH=   An ERC-1271 signature of an application's hash."
	@echo "                   (LOCAL=1 runs any of these against the local chain.)"
	@echo ""
	@echo "  image            Build the signer's Docker image."
	@echo "  verify-image     Check the image signs as this tree verifies."
	@echo "  run-image ARGS=  Run the image with the key's folder mounted read-only."
	@echo "                   (SIGNER=docker signs every operation with the image.)"
	@echo ""
	@echo "  clean            Remove build output and kept operations."
	@echo "  help             Show this help message."
	@echo ""
	@echo "Local workflow:"
	@echo "  make demo                       # Everything, end to end, on a local chain."
	@echo "  make send LOCAL=1 TO=0x... VALUE=0.1"
	@echo ""
	@echo "Holder workflow:"
	@echo "  make init           # Then set in .env: L1_RPC, PQ_KEY, RELAY_SEED."
	@echo "  make key            # A leanSPHINCS secret; back it up."
	@echo "  make relay-seed     # The relay chain; make relay-address, and fund it for gas."
	@echo "  make address        # The account; send it ether from any wallet."
	@echo "  make send TO=0x... VALUE=0.1   # The first operation creates the account."
	@echo ""
	@echo "Deployment workflow:"
	@echo "  make salts          # A CreateX salt for each contract whose code changed."
	@echo "  make deploy-plan    # What the deployment costs. Sends nothing."
	@echo "  make deploy         # Deploy the verifier and the factory."
	@echo ""
	@echo "Configuration:"
	@echo "  Variables are loaded from .env.maintainer, then .env."
