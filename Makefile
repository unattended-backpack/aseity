# PCS: state machines proven with leanVM, settled together on Ethereum.
#
# Configuration is loaded from `.env.maintainer` (committed defaults) and then
# from `.env` (your own: `make init` makes it from `.env.example`). Any value
# can be given for one run on the make command line.
#
# Usage:
#   make up        # The local preview: a chain, a hub, the operator, the page.
#   make down      # Stop it. Its state is kept.
#   make help      # Show all commands.

# Load configuration from `.env.maintainer` if it exists.
-include .env.maintainer

# Load configuration from `.env` if it exists.
-include .env

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

export FOUNDRY_DISABLE_NIGHTLY_WARNING := 1

# Secrets reach a recipe through its environment and never through its text:
# a recipe's text is echoed, and is read by anyone on the machine while it
# runs. So no recipe below expands $(L1_RPC) or $(ADMIN_PRIVATE_KEY); the
# goals that need them export them to their own recipes, and nothing else
# inherits them, whatever the shell that ran make holds.
unexport L1_RPC ETH_RPC_URL ADMIN_PRIVATE_KEY ETHERSCAN_API_KEY

# ---------------------------------------------------------------------------
# The local preview
#
# One instance is a chain (reth in dev mode under Fusaka rules, one block a
# second, its state in a Docker volume), a hub deployed on it, and an operator
# that proves and serves the page. It holds no key: pages post and settle
# from their own wallets. Account 1 of the development mnemonic deploys the
# hub and creates its machines.
#
# A second instance beside the first (a test) is the same goals with another
# chain, other ports and another data directory:
#   make up HUB_CHAIN=pcs-chain-test HUB_CHAIN_PORT=18579 \
#           HUB_PAGE_PORT=18582 HUB_DATA=artifacts/hubop-test
# ---------------------------------------------------------------------------

# The chain's container; its volume is $(HUB_CHAIN)-data. HUB_GENESIS, if set, is a chain specification the chain
# starts from in place of reth's own development chain (`make ark-up` gives one holding the EntryPoint).
HUB_CHAIN ?= pcs-chain
HUB_GENESIS ?=
HUB_CHAIN_PORT ?= 18546
# The page's port. Pages ask the operator over a WebSocket on the next one.
HUB_PAGE_PORT ?= 18550
# The deployment's record and what the operator keeps: its proofs, its log.
HUB_DATA ?= artifacts/hubop
# The page the operator serves, read from disk at every request. No goal
# builds into this folder: `make publish-site` alone replaces it.
SITE_LIVE ?= artifacts/site-live
HUB_WEB ?= $(SITE_LIVE)
# The gossip network between operators: where this one listens (a multiaddr,
# such as /ip4/0.0.0.0/tcp/18560; empty joins none), the peers it asks first,
# and HUB_MDNS=1 to look for peers on the local network.
HUB_P2P ?=
HUB_BOOTSTRAP ?=
HUB_MDNS ?=
# The deployment an operator follows: its own instance's, or another's for a
# second operator of the same hub (make peer).
HUB_DEPLOYMENT ?= $(HUB_DATA)/deployment

# An instance is a chain and a data directory together. The preview's chain
# with another's data directory, or the reverse, would stop the preview's
# operator, overwrite its record, or delete its proofs.
ifneq ($(HUB_CHAIN),pcs-chain)
ifeq ($(HUB_DATA),artifacts/hubop)
$(error HUB_CHAIN is $(HUB_CHAIN) and HUB_DATA is still the preview's, $(HUB_DATA). Give the second instance a data directory of its own)
endif
else
ifneq ($(HUB_DATA),artifacts/hubop)
$(error HUB_DATA is $(HUB_DATA) and HUB_CHAIN is still the preview's, $(HUB_CHAIN). Give the second instance a chain of its own)
endif
endif

LOCAL_RPC = http://127.0.0.1:$(HUB_CHAIN_PORT)
# reth's dev chain. The development keys are public: they sign for no other.
LOCAL_CHAIN_ID = 1337
MNEMONIC = test test test test test test test test test test test junk

# CreateX deploys the verifier, its stages and the hub, each at the address
# its salt in contracts/script/HubAddresses.sol gives (`make salts`). It is at
# the same address on every chain it is on; a local chain gets it from its
# keyless deployment transaction, signed by its authors for any chain, which
# its deployer pays 0.3 ETH of gas for.
CREATEX = 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed
CREATEX_DEPLOYER = 0xeD456e05CaAb11d66C4c797dD6c1D6f9A7F352b5
CREATEX_PRESIGNED = contracts/createx/presigned-gaslimit-3000000.json
# The salt miner, and how many zero bytes a mined address starts with: about
# fifteen seconds a contract for four on a GPU, an hour for five.
CREATEXCRUNCH ?= $(or $(shell command -v createxcrunch),$(HOME)/createXcrunch/target/release/createxcrunch)
SALT_ZEROS ?= 4

# CreateX on the local chain, if it is not there yet. Its salts are open, so
# CreateX reads the hash of the block 32 before the current one when it uses
# them: a new chain is waited on until it has that many.
CREATEX_LOCAL = if [ "$$(cast code $(CREATEX) --rpc-url $(LOCAL_RPC))" = 0x ]; then \
		echo "Deploying CreateX on $(HUB_CHAIN) ..."; \
		cast send $(CREATEX_DEPLOYER) --value 0.3ether --rpc-url $(LOCAL_RPC) \
			--private-key "$$(cast wallet private-key "$(MNEMONIC)" 1)" >/dev/null; \
		cast publish "$$(jq -r . $(CREATEX_PRESIGNED))" --rpc-url $(LOCAL_RPC) >/dev/null; \
		[ "$$(cast code $(CREATEX) --rpc-url $(LOCAL_RPC))" != 0x ] || { \
			echo "Error: CreateX did not land on $(HUB_CHAIN)." >&2; exit 1; }; \
	fi; \
	while [ "$$(cast block-number --rpc-url $(LOCAL_RPC))" -lt 32 ]; do sleep 1; done

# What the verifier, its six stages and the hub compile to. A deployment is
# recorded with it, and a hub is deployed anew when it or the join changes:
# a hub is immutable, so the earlier one keeps its messages.
CODE = for name in Verifier StageBus StageTables StageKeccak StageRing StageWhir StageEnd Hub; do \
		jq -er .deployedBytecode.object "contracts/out/$$name.sol/$$name.json"; \
	done | sha256sum | cut -d' ' -f1

# Stop this instance's operator, and the sender of a landing it had under
# way, which is a child that would outlive it.
OPERATOR_DOWN = if [ -f $(HUB_DATA)/operator.pid ] && kill -0 "$$(cat $(HUB_DATA)/operator.pid)" 2>/dev/null; then \
		kill "$$(cat $(HUB_DATA)/operator.pid)" 2>/dev/null || true; \
	fi; \
	rm -f $(HUB_DATA)/operator.pid; \
	for pid in $(HUB_DATA)/*/landing.pid; do \
		[ ! -f "$$pid" ] || kill "$$(cat "$$pid")" 2>/dev/null || true; \
	done

# The operator of this instance's recorded hub, as a command.
OPERATOR_LOCAL = read -r hub block _ < $(HUB_DEPLOYMENT); \
	set -- ./target/release/huboperator --rpc $(LOCAL_RPC) --hub "$$hub" --from-block "$$block" \
		--listen 127.0.0.1:$(HUB_PAGE_PORT) --data "$(HUB_DATA)/$$hub" --contracts contracts --web "$(HUB_WEB)" \
		--seal-ms $(SEAL_MS) --posted $(POSTED) \
		$(if $(HUB_P2P),--p2p "$(HUB_P2P)") $(if $(HUB_BOOTSTRAP),--bootstrap "$(HUB_BOOTSTRAP)") $(if $(HUB_MDNS),--mdns)

.PHONY: init
init:
	@echo "Initializing configuration files ..."
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		echo "Created .env from .env.example - please review."; \
	else \
		echo ".env already exists."; \
	fi

.PHONY: chain
chain:
	@if ! docker ps --format '{{.Names}}' | grep -x '$(HUB_CHAIN)' >/dev/null; then \
		if docker ps -a --format '{{.Names}}' | grep -x '$(HUB_CHAIN)' >/dev/null; then \
			echo "Starting the chain $(HUB_CHAIN) ..."; \
			docker start '$(HUB_CHAIN)' >/dev/null; \
		else \
			echo "Creating the chain $(HUB_CHAIN) on port $(HUB_CHAIN_PORT) ..."; \
			docker run -d --name '$(HUB_CHAIN)' -v '$(HUB_CHAIN)-data:/data' \
				$(if $(HUB_GENESIS),-v '$(abspath $(HUB_GENESIS)):/genesis.json:ro') \
				-p '127.0.0.1:$(HUB_CHAIN_PORT):8545' $(RETH_IMAGE) \
				node --dev --dev.block-time 1s $(if $(HUB_GENESIS),--chain /genesis.json) --http --http.addr 0.0.0.0 \
				--http.api eth,net,web3,debug,txpool --http.corsdomain '*' --datadir /data >/dev/null; \
		fi; \
	fi
	@for _ in $$(seq 60); do \
		cast chain-id --rpc-url $(LOCAL_RPC) >/dev/null 2>&1 && exit 0; \
		sleep 1; \
	done; \
	echo "Error: the chain did not come up at $(LOCAL_RPC)." >&2; exit 1

# The contracts' dependencies, as contracts/soldeer.lock pins them, when they
# are not there yet (a fresh clone: .gitignore leaves them out).
.PHONY: deps
deps:
	@[ -n "$$(ls -A contracts/dependencies 2>/dev/null)" ] || { \
		echo "Installing the contracts' dependencies ..."; cd contracts && forge soldeer install; }

.PHONY: build
build: deps
	@echo "Building the operator and the contracts ..."
	@cargo build --release -p huboperator -p hubsettle
	@cd contracts && forge build >/dev/null

# Deploys a verifier and a hub on the local chain, unless the one recorded
# there pins the current join and was made from the current contracts.
.PHONY: hub
hub: chain build
	@mkdir -p $(HUB_DATA)
	@id=$$(cast chain-id --rpc-url $(LOCAL_RPC) 2>/dev/null) || { echo "Error: the chain at $(LOCAL_RPC) does not answer." >&2; exit 1; }; \
	[ "$$id" = $(LOCAL_CHAIN_ID) ] || { \
		echo "Error: the chain at $(LOCAL_RPC) is chain $$id, not the development chain. Its keys are public, and sign for no other." >&2; \
		exit 1; }
	@settings=$$(./target/release/hubsettle deployment); eval "$$settings"; \
	code=$$($(CODE)); \
	hub=""; \
	if [ -f $(HUB_DATA)/deployment ]; then \
		read -r hub block deployed < $(HUB_DATA)/deployment || true; \
		pinned=$$(cast call "$$hub" 'programRoot()(bytes32)' --rpc-url $(LOCAL_RPC) 2>/dev/null || true); \
		[ "$$pinned" = "$$PROGRAM_ROOT" ] && [ "$${deployed:-}" = "$$code" ] || hub=""; \
	fi; \
	if [ -n "$$hub" ]; then \
		echo "Hub $$hub is deployed on $(HUB_CHAIN) (after block $$block)."; \
		exit 0; \
	fi; \
	$(CREATEX_LOCAL); \
	echo "Deploying the verifier and a hub for the join $$PROGRAM_ROOT ..."; \
	block=$$(cast block-number --rpc-url $(LOCAL_RPC)); \
	out=$$(cd contracts && FOUNDRY_SCRIPT_EXECUTION_PROTECTION=false \
		forge script script/HubDeploy.s.sol:HubDeploy --rpc-url $(LOCAL_RPC) \
		--private-key "$$(cast wallet private-key "$(MNEMONIC)" 1)" --broadcast --slow \
		--non-interactive --gas-estimate-multiplier 110 2>&1) || { \
		echo "$$out" | tail -20 >&2; \
		! echo "$$out" | grep -q Squatted || echo "Other code is at a salt's address (did the contracts change?): run make salts for new addresses." >&2; \
		exit 1; }; \
	hub=$$(echo "$$out" | sed -n 's/^ *hub \(0x[0-9a-fA-F]\{40\}\)$$/\1/p' | tail -n 1); \
	[ -n "$$hub" ] || { echo "Error: the deployment logged no hub." >&2; exit 1; }; \
	echo "$$hub $$block $$code" > $(HUB_DATA)/deployment; \
	echo "Hub $$hub is deployed on $(HUB_CHAIN) (after block $$block)."

# Mines new CreateX salts and writes them, with the addresses they give, to
# contracts/script/HubAddresses.sol: for every contract, or for those SALTS
# names (BUS TABLES KECCAK RING WHIR END VERIFIER HUB). A salt gives an address
# and nothing more. Needs no chain. SALT_ZEROS sets the zero bytes an address
# starts with: `make salts SALT_ZEROS=1` is instant, for a local try.
SALTS ?= BUS TABLES KECCAK RING WHIR END VERIFIER HUB
.PHONY: salts
salts:
	@[ -x "$(CREATEXCRUNCH)" ] || { echo "Error: there is no createxcrunch at $(CREATEXCRUNCH) (set CREATEXCRUNCH)." >&2; exit 1; }
	@mined=$$(mktemp); pid=""; trap '[ -z "$$pid" ] || kill $$pid 2>/dev/null || true; rm -f "$$mined"' EXIT; \
	for key in $(SALTS); do \
		grep -q "constant $${key}_SALT =" contracts/script/HubAddresses.sol || { echo "Error: there is no salt $$key." >&2; exit 1; }; \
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
		KEY=$$key SALT=$$salt ADDRESS=$$address perl -0pi -e \
			's/(constant $$ENV{KEY}_SALT =\s*)0x[0-9a-fA-F]{64}/$${1}$$ENV{SALT}/ or die; \
			 s/(address internal constant $$ENV{KEY} =\s*)0x[0-9a-fA-F]{40}/$${1}$$ENV{ADDRESS}/ or die' \
			contracts/script/HubAddresses.sol; \
		echo "  $$key at $$address (salt $$salt)"; \
	done

# The operator is started detached from this terminal, so it outlives the
# shell and the session that started it. An operator this instance already
# runs is stopped first.
OPERATOR_START = $(OPERATOR_LOCAL); \
	echo "Starting the operator for the hub $$hub ..."; \
	setsid nohup "$$@" > $(HUB_DATA)/operator.log 2>&1 < /dev/null & \
	echo $$! > $(HUB_DATA)/operator.pid; \
	for _ in $$(seq 180); do \
		if curl -s -m 2 http://127.0.0.1:$(HUB_PAGE_PORT)/config.json 2>/dev/null | grep -i "$${hub:2}" >/dev/null; then \
			echo "  Page: http://127.0.0.1:$(HUB_PAGE_PORT)/"; \
			echo "  Log:  $(HUB_DATA)/operator.log (make logs)"; \
			exit 0; \
		fi; \
		kill -0 "$$(cat $(HUB_DATA)/operator.pid)" 2>/dev/null || { \
			echo "Error: the operator stopped:" >&2; tail -5 $(HUB_DATA)/operator.log >&2; exit 1; }; \
		sleep 1; \
	done; \
	echo "Error: the operator did not answer on port $(HUB_PAGE_PORT) (see $(HUB_DATA)/operator.log)." >&2; exit 1

PAGE_THERE = [ -f "$(HUB_WEB)/index.html" ] || { \
		echo "Error: there is no page in $(HUB_WEB). Build and publish one: make site publish-site." >&2; \
		exit 1; }

.PHONY: up
up: hub
	@$(PAGE_THERE)
	@$(OPERATOR_DOWN)
	@$(OPERATOR_START)

# A second operator of an instance's hub, on the same chain, with a data
# directory and ports of its own, joined to the first over the gossip
# network: make peer HUB_CHAIN=... HUB_CHAIN_PORT=... HUB_PAGE_PORT=...
# HUB_DATA=<its own> HUB_DEPLOYMENT=<the first's>/deployment HUB_P2P=...
# HUB_BOOTSTRAP=<the first's address>. It deploys nothing.
.PHONY: peer
peer: build
	@$(PAGE_THERE)
	@[ -f "$(HUB_DEPLOYMENT)" ] || { echo "Error: there is no deployment at $(HUB_DEPLOYMENT)." >&2; exit 1; }
	@[ "$(HUB_DEPLOYMENT)" != "$(HUB_DATA)/deployment" ] || { echo "Error: a peer follows another instance's deployment (HUB_DEPLOYMENT)." >&2; exit 1; }
	@mkdir -p $(HUB_DATA)
	@$(OPERATOR_DOWN)
	@$(OPERATOR_START)

# A machine on this instance's hub: make machine KIND=coins NAME="Coins". The
# same route as on a public chain (deploy-machine): HubCreate, one machine and
# its vault a call. A new hub has none until one is made.
MACHINE_CREATE = read -r kind genesis app facts programs < <(./target/release/hubsettle kind "$(KIND)"); \
	echo "Creating the machine \"$(NAME)\" ($(KIND)) on the hub $$hub, through a vault ..."; \
	(cd contracts && HUB="$$hub" KIND="$$kind" APP="$$app" GENESIS="$$genesis" FACTS="$$facts" PROGRAMS="$$programs" NAME="$(NAME)" FOUNDRY_SCRIPT_EXECUTION_PROTECTION=false \
		forge script script/HubCreate.s.sol:HubCreate --rpc-url "$$rpc" --broadcast --slow --skip-simulation --non-interactive $$wallet 2>&1) | \
		sed -n 's/^ *machine \([0-9]*\)$$/  Machine \1 created./p; s/^ *vault \(0x[0-9a-fA-F]*\)$$/  Its vault: \1./p; /rror/p'
.PHONY: machine
machine: build
	@[ -n "$(KIND)" ] && [ -n "$(NAME)" ] || { echo 'Usage: make machine KIND=brainfuck|coins|shielded NAME="a name"' >&2; exit 1; }
	@[ -f $(HUB_DATA)/deployment ] || { echo "Error: no hub is deployed here. Run 'make up' first." >&2; exit 1; }
	@read -r hub _ < $(HUB_DATA)/deployment; rpc=$(LOCAL_RPC); wallet=""; \
	ADMIN_PRIVATE_KEY=$$(cast wallet private-key "$(MNEMONIC)" 1); export ADMIN_PRIVATE_KEY; \
	$(MACHINE_CREATE)

# The hub session on a throwaway chain: five machines of three apps
# (Brainfuck, coins, shielded coins), their messages, and four roots settled
# through the verifier and the hub, the fourth carrying a private Brainfuck
# message in segments; every machine is then checked against the reference
# (HubSession.s.sol). Throwaway chains run on ports 1857x and 1858x:
# make hub-session SESSION_PORT=18577. The
# roots are artifacts/hub's; PROVE=1 proves them again first (about a
# minute), rewriting those tracked fixtures under fresh randomness. The chain
# is a container of its own with no volume, removed after.
SESSION_CHAIN ?= pcs-session
SESSION_PORT ?= 18552
# The session's roots were made for the hub a fresh development account's
# eighth deployment lands at.
SESSION_HUB = 0xa513e6e4b8f2a923d98304ec87f64353c4d5c853
.PHONY: hub-session
hub-session: deps
	@cargo build --release -q -p hubsettle -p portgen
	@cd contracts && forge build >/dev/null
	@if [ -n "$(PROVE)" ]; then \
		echo "Proving the session's roots ..."; \
		out=$$(./target/release/hubsettle artifacts/hub $(LOCAL_CHAIN_ID) $(SESSION_HUB) 2>&1) || { echo "$$out" | tail -20 >&2; exit 1; }; \
		echo "$$out" | grep -E '^[a-z]+:'; \
		for name in first second third fourth fourth3 forged otherhub holding midrun; do \
			./target/release/portgen committed artifacts/hub $$name > /dev/null || exit 1; \
		done; \
	fi
	@docker rm -f '$(SESSION_CHAIN)' >/dev/null 2>&1 || true
	@docker run -d --name '$(SESSION_CHAIN)' -p '127.0.0.1:$(SESSION_PORT):8545' $(RETH_IMAGE) \
		node --dev --dev.block-time 1s --http --http.addr 0.0.0.0 --http.api eth,net,web3 >/dev/null
	@for _ in $$(seq 60); do cast chain-id --rpc-url http://127.0.0.1:$(SESSION_PORT) >/dev/null 2>&1 && break; sleep 1; done
	@echo "Landing the session on the chain $(SESSION_CHAIN) (a few minutes) ..."
	@out=$$(cd contracts && FOUNDRY_SCRIPT_EXECUTION_PROTECTION=false forge script script/HubSession.s.sol:HubSession \
		--rpc-url http://127.0.0.1:$(SESSION_PORT) --private-key "$$(cast wallet private-key "$(MNEMONIC)" 0)" \
		--broadcast --slow --non-interactive --gas-estimate-multiplier 110 2>&1); status=$$?; \
	docker rm -f '$(SESSION_CHAIN)' >/dev/null 2>&1 || true; \
	echo "$$out" | grep -E '^ *(hub 0x|machines settled)|ONCHAIN EXECUTION'; \
	[ $$status -eq 0 ] && echo "$$out" | grep -q 'ONCHAIN EXECUTION COMPLETE' || { echo "$$out" | tail -20 >&2; exit 1; }

# The same operator in this terminal: Ctrl-C stops it, and the chain keeps
# running.
.PHONY: run
run: hub
	@$(OPERATOR_DOWN)
	@$(OPERATOR_LOCAL); echo $$$$ > $(HUB_DATA)/operator.pid; exec "$$@"

.PHONY: stop
stop:
	@$(OPERATOR_DOWN)
	@echo "The operator of $(HUB_DATA) is stopped."

.PHONY: down
down:
	@$(OPERATOR_DOWN)
	@docker stop '$(HUB_CHAIN)' >/dev/null 2>&1 || true
	@echo "Stopped. The chain's state is kept in the Docker volume $(HUB_CHAIN)-data."

.PHONY: logs
logs:
	@tail -n 40 -f $(HUB_DATA)/operator.log

.PHONY: status
status:
	@docker ps --format '{{.Names}}: {{.Status}}' | grep '^$(HUB_CHAIN):' || echo "$(HUB_CHAIN): not running"
	@if [ -f $(HUB_DATA)/operator.pid ] && kill -0 "$$(cat $(HUB_DATA)/operator.pid)" 2>/dev/null; then \
		echo "operator: running (pid $$(cat $(HUB_DATA)/operator.pid)), page at http://127.0.0.1:$(HUB_PAGE_PORT)/"; \
	else \
		echo "operator: not running"; \
	fi
	@[ ! -f $(HUB_DATA)/deployment ] || echo "hub, the block before it, and its contracts: $$(cat $(HUB_DATA)/deployment)"

# Deletes this instance: its chain with every message posted to it, and
# what its operator kept. The preview itself (the default instance) is
# deleted only when that is said: CONFIRM=1.
.PHONY: clean
clean:
ifeq ($(HUB_CHAIN)$(CONFIRM),pcs-chain)
	@echo "This deletes the preview: the chain $(HUB_CHAIN), every message posted to it, and the proofs in $(HUB_DATA)."
	@echo "To do so: make clean CONFIRM=1   (make down stops it and keeps its state.)"
	@exit 1
endif
	@echo "Tearing down $(HUB_CHAIN) and $(HUB_DATA) ..."
	@$(OPERATOR_DOWN)
	@docker rm -f '$(HUB_CHAIN)' >/dev/null 2>&1 || true
	@docker volume rm '$(HUB_CHAIN)-data' >/dev/null 2>&1 || true
	@rm -rf $(HUB_DATA)
	@echo "The chain and what the operator kept are deleted."

# ---------------------------------------------------------------------------
# The page
#
# The page's source is site/ (Astro and Svelte). It rebuilds every machine
# from the chain's logs with a WebAssembly module made from crates/replica.
# A build goes into a folder of its own (SITE_OUT); the folder the local
# operator serves (SITE_LIVE) changes only when a build is published to it.
# ---------------------------------------------------------------------------

SITE_OUT ?= site/dist

.PHONY: wasm
wasm:
	@echo "Building the page's WebAssembly module ..."
	@RUSTFLAGS="" cargo build --release -q -p replica-wasm --target wasm32-unknown-unknown
	@mkdir -p web/pkg
	@wasm-bindgen --target web --out-dir web/pkg --out-name replica \
		target/wasm32-unknown-unknown/release/replica_wasm.wasm
	@wasm-bindgen --target nodejs --out-dir target/wasm-node --out-name replica \
		target/wasm32-unknown-unknown/release/replica_wasm.wasm

# The client's prover for a page or an extension (crates/prover-wasm under the loader in web/prover): one build with
# threads (rustup target wasm32-wasip1-threads) and one without (wasm32-wasip1), into web/prover/pkg.
.PHONY: prover
prover:
	@echo "Building the client's prover for WebAssembly ..."
	@RUSTFLAGS="" cargo build --release -q -p prover-wasm --target wasm32-wasip1-threads
	@RUSTFLAGS="" cargo build --release -q -p prover-wasm --target wasm32-wasip1
	@mkdir -p web/prover/pkg
	@cp target/wasm32-wasip1-threads/release/prover_wasm.wasm web/prover/pkg/prover-threaded.wasm
	@cp target/wasm32-wasip1/release/prover_wasm.wasm web/prover/pkg/prover-plain.wasm

# The loader checked and the spend proof timed in a headless browser (SPEND_PLAIN=1: the one-thread module). Under
# the shell's -e, every wait is guarded: Firefox stopped by TERM exits 143, and a failed run must still stop the
# browser and remove its profile.
SPEND_BROWSER ?= chromium
SPEND_THREADS ?= 4
SPEND_PROOFS ?= 3
SPEND_PORT ?= 18577
SPEND_PLAIN ?=

.PHONY: spend-bench
spend-bench: prover
	@rm -rf target/prover-bench && mkdir -p target/prover-bench
	@cp web/prover/*.js web/prover/pkg/*.wasm scripts/prover-bench/index.html target/prover-bench/
	@echo "Proving in $(SPEND_BROWSER), $(SPEND_THREADS) threads ..."
	@profile=$$(mktemp -d); \
	node scripts/prover-bench/server.mjs target/prover-bench $(SPEND_PORT) & server=$$!; \
	url="http://127.0.0.1:$(SPEND_PORT)/?threads=$(SPEND_THREADS)&proofs=$(SPEND_PROOFS)$(if $(SPEND_PLAIN),&plain=1)"; \
	case "$(SPEND_BROWSER)" in \
		firefox) firefox --headless --no-remote --profile $$profile "$$url" >/dev/null 2>&1 & browser=$$! ;; \
		*) $(SPEND_BROWSER) --headless=new --user-data-dir=$$profile "$$url" >/dev/null 2>&1 & browser=$$! ;; \
	esac; \
	status=0; wait $$server || status=$$?; kill $$browser 2>/dev/null || true; wait $$browser 2>/dev/null || true; \
	sleep 1; rm -rf $$profile 2>/dev/null; exit $$status

.PHONY: site
# Embedded wallets run Ark's core and the client's prover in the page: their files go under site/public/ark.
.PHONY: site-ark
site-ark: prover
	@$(MAKE) --no-print-directory -C ark ark-deps >/dev/null
	@cd ark && RUSTFLAGS="" pnpm -s run build:wasm >/dev/null 2>&1
	@mkdir -p site/public/ark/prover
	@cp ark/packages/ark/src/wasm/core_bg.wasm site/public/ark/core_bg.wasm
	@cp web/prover/*.js web/prover/pkg/*.wasm site/public/ark/prover/

site: wasm site-ark
	@echo "Building the page into $(SITE_OUT) ..."
	@[ -d site/node_modules ] || npm --prefix site ci
	@npm --prefix site run build -- --outDir "$(abspath $(SITE_OUT))" >/dev/null
	@echo "Build complete: $(SITE_OUT)"

.PHONY: publish-site
publish-site:
	@[ -f "$(SITE_OUT)/index.html" ] || { echo "Error: there is no build in $(SITE_OUT). Run 'make site' first." >&2; exit 1; }
	@echo "Publishing $(SITE_OUT) to $(SITE_LIVE), which the local operator serves ..."
	@rm -rf "$(SITE_LIVE).new" "$(SITE_LIVE).old"
	@cp -r "$(SITE_OUT)" "$(SITE_LIVE).new"
	@[ ! -d "$(SITE_LIVE)" ] || mv "$(SITE_LIVE)" "$(SITE_LIVE).old"
	@mv "$(SITE_LIVE).new" "$(SITE_LIVE)"
	@rm -rf "$(SITE_LIVE).old"

# The page as a folder any static host can serve (IPFS among them), with the
# config.json that tells it its chain and hub. Built in a folder of its own.
# This one is for the local instance, and names no operator.
.PHONY: static-local
static-local:
ifndef OUT
	@echo "Usage: make static-local OUT=<dir>"
else
	@[ -f $(HUB_DATA)/deployment ] || { echo "Error: no hub is deployed. Run 'make up' first." >&2; exit 1; }
	@$(MAKE) --no-print-directory site SITE_OUT=artifacts/site-static
	@read -r hub block _ < $(HUB_DATA)/deployment; \
	APPS=$$(./target/release/hubsettle kind brainfuck | cut -d" " -f1),$$(./target/release/hubsettle kind coins | cut -d" " -f1),$$(./target/release/hubsettle kind shielded | cut -d" " -f1); \
	mkdir -p "$(OUT)"; cp -r artifacts/site-static/. "$(OUT)"/; \
	jq -n --argjson chain "$$(cast chain-id --rpc-url $(LOCAL_RPC))" --arg hub "$$(echo "$$hub" | tr 'A-F' 'a-f')" \
		--argjson from "$$block" --arg rpc "$(LOCAL_RPC)" --arg apps "$$APPS" \
		'{chain: $$chain, hub: $$hub, from: $$from, rpc: $$rpc, ws: null, operator: false, apps: ($$apps | split(",") | {brainfuck: .[0], coins: .[1], shielded: .[2]})}' \
		> "$(OUT)/config.json"; \
	echo "Static page for the hub $$hub written to $(OUT)."
endif

# ---------------------------------------------------------------------------
# A public chain
#
# The hub on a chain that is not ours to start: a testnet, or Ethereum. The
# node is L1_RPC and the deployer's key ADMIN_PRIVATE_KEY, both from .env.
# A deployment is recorded under artifacts/public/<chain id>/, and the goals
# after it read the record (or HUB and HUB_BLOCK, for a hub deployed
# elsewhere).
#
# The operator here holds no key and sends no transaction. Pages ask it over
# a WebSocket for proofs and for settlements, which their own accounts send.
# ---------------------------------------------------------------------------

# Blocks the operator stays behind the chain's head, how often it reads the
# chain (ms), and how many blocks of logs it asks for at once.
CONFIRMATIONS ?= 2
POLL_MS ?= 4000
LOG_RANGE ?= 2000
# How often the operator seals its pool into the machines' runs (ms): a
# message is in its run, spendable on, and its leaf proven within that, and a
# settlement lands whatever has gathered whenever one is asked for. 0 seals
# only when a settlement is asked for.
SEAL_MS ?= 2000
# Whether the operator posts payments in batches (docs/posted-batches.md): 1
# holds a pooled payment until a batch gives it its queue place, and never
# projects or routes it.
POSTED ?= 0
# Where a public operator listens on this machine: its own page and state
# (never exposed), and the WebSocket that pages reach.
OPERATOR_HTTP_PORT ?= 18590
OPERATOR_WS_PORT ?= 18591
# The gossip network between operators: the port it listens on (TCP, and UDP
# for QUIC), and the peers it asks first (multiaddrs, comma separated; empty
# for the first operator of a hub, whom the others are told of).
OPERATOR_P2P_PORT ?= 18592
OPERATOR_BOOTSTRAP ?=

PUBLIC_GOALS = l1-ready deploy-plan deploy-hub verify-hub deploy-machine deploy-machines verify-machines deploy-ark verify-ark info operator static ipfs run-image setup-operator deploy-operator
$(PUBLIC_GOALS): export ETH_RPC_URL := $(L1_RPC)

# The hub to serve: HUB and HUB_BLOCK, or the record of this chain.
PUBLIC_HUB = chain=$$(cast chain-id); \
	if [ -n "$(HUB)" ]; then \
		hub="$(HUB)"; block="$(HUB_BLOCK)"; \
		[ -n "$$block" ] || { echo "Error: HUB is set and HUB_BLOCK is not (check .env)." >&2; exit 1; }; \
	else \
		[ -f artifacts/public/$$chain/deployment ] || { \
			echo "Error: no hub is recorded for chain $$chain. Run 'make deploy-hub', or set HUB and HUB_BLOCK in .env." >&2; \
			exit 1; }; \
		read -r hub block _ < artifacts/public/$$chain/deployment; \
	fi

.PHONY: l1-ready
l1-ready:
	@[ -n "$$ETH_RPC_URL" ] || { echo "Error: L1_RPC not set (check .env)." >&2; exit 1; }
	@cast chain-id >/dev/null 2>&1 || { echo "Error: the node at L1_RPC does not answer." >&2; exit 1; }

# Works out what deploying the verifier and a hub costs there. Sends nothing.
.PHONY: deploy-plan
deploy-plan: l1-ready build
	@chain=$$(cast chain-id); mkdir -p artifacts/public/$$chain; \
	settings=$$(./target/release/hubsettle deployment); eval "$$settings"; \
	echo "Working out a hub deployment for the join $$PROGRAM_ROOT on chain $$chain. Nothing is sent ..."; \
	(cd contracts && FOUNDRY_SCRIPT_EXECUTION_PROTECTION=false \
		forge script script/HubDeploy.s.sol:HubDeploy --rpc-url node --slow --gas-estimate-multiplier 110 2>&1 || true) | \
		tee artifacts/public/$$chain/deploy-plan.log | grep -E 'hub 0x|Estimated|SIMULATION COMPLETE|rror' || true

# Gas for what is sent is the node's own estimate (--skip-simulation), not
# forge's: forge's EVM can lag the chain's rules, and a chain that has
# repriced creating state (as Sepolia has) charges far more than forge's
# simulation counts, so a transaction sized by forge runs out of gas.
#
# Deploys the verifier and a hub there, signed with ADMIN_PRIVATE_KEY, or
# with DEPLOY_WALLET (forge's wallet flags) when that key is empty. Forge's
# whole output is shown: a keystore's or a hardware wallet's prompt is in it.
.PHONY: deploy-hub
deploy-hub: export ADMIN_PRIVATE_KEY := $(ADMIN_PRIVATE_KEY)
deploy-hub: export ETHERSCAN_API_KEY := $(ETHERSCAN_API_KEY)
deploy-hub: l1-ready build
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || [ -n "$(DEPLOY_WALLET)" ] || { \
		echo "Error: neither ADMIN_PRIVATE_KEY nor DEPLOY_WALLET is set (check .env)." >&2; exit 1; }
	@# (Checked here, by the shell itself: a key forge cannot read would be quoted in its error, and its output is kept.)
	@[ -z "$$ADMIN_PRIVATE_KEY" ] || [[ "$$ADMIN_PRIVATE_KEY" =~ ^0x[0-9a-fA-F]{64}$$ ]] || { \
		echo "Error: ADMIN_PRIVATE_KEY is not 0x and 64 hex digits (check .env)." >&2; exit 1; }
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || unset ADMIN_PRIVATE_KEY; \
	chain=$$(cast chain-id); mkdir -p artifacts/public/$$chain; \
	settings=$$(./target/release/hubsettle deployment); eval "$$settings"; \
	code=$$($(CODE)); \
	block=$$(cast block-number); \
	echo "Deploying the verifier and a hub for the join $$PROGRAM_ROOT on chain $$chain ..."; \
	(cd contracts && FOUNDRY_SCRIPT_EXECUTION_PROTECTION=false \
		forge script script/HubDeploy.s.sol:HubDeploy --rpc-url node --slow --skip-simulation --gas-estimate-multiplier 110 \
		--broadcast $(DEPLOY_WALLET) 2>&1 || true) | tee artifacts/public/$$chain/deploy.log; \
	hub=$$(sed -n 's/^ *hub \(0x[0-9a-fA-F]\{40\}\)$$/\1/p' artifacts/public/$$chain/deploy.log | tail -n 1); \
	[ -n "$$hub" ] || { echo "Error: the deployment logged no hub (see artifacts/public/$$chain/deploy.log)." >&2; exit 1; }; \
	if ! grep -q 'ONCHAIN EXECUTION COMPLETE' artifacts/public/$$chain/deploy.log; then \
		grep -q '^ *- Hub already at' artifacts/public/$$chain/deploy.log || { \
			echo "Error: the deployment did not complete (see artifacts/public/$$chain/deploy.log)." >&2; exit 1; }; \
		read -r recorded _ < artifacts/public/$$chain/deployment 2>/dev/null || recorded=""; \
		[ "$$recorded" = "$$hub" ] || { \
			echo "Error: the hub $$hub was already deployed, and the block it was deployed in is not known here: set HUB and HUB_BLOCK in .env." >&2; exit 1; }; \
		echo "Hub $$hub is already deployed on chain $$chain, as recorded in artifacts/public/$$chain/deployment."; \
		exit 0; \
	fi; \
	pinned=""; for _ in $$(seq 30); do \
		pinned=$$(cast call "$$hub" 'programRoot()(bytes32)' 2>/dev/null) && [ -n "$$pinned" ] && break; sleep 2; \
	done; \
	[ "$$pinned" = "$$PROGRAM_ROOT" ] || { \
		echo "Error: the hub at $$hub does not pin the join $$PROGRAM_ROOT." >&2; exit 1; }; \
	echo "$$hub $$block $$code" > artifacts/public/$$chain/deployment; \
	echo "Hub $$hub is deployed on chain $$chain (after block $$block)."; \
	echo "  Recorded in artifacts/public/$$chain/deployment"
	@if [ -n "$$ETHERSCAN_API_KEY" ]; then $(MAKE) --no-print-directory verify-hub; \
	else echo "ETHERSCAN_API_KEY is not set: the contracts are not verified (set it, then make verify-hub)."; fi

# Verification on Etherscan with the compiler's whole input. Compiled with
# via_ir, a contract's code depends on every source compiled beside it, and
# forge verify-contract sends only the sources a contract imports: Etherscan
# then compiles other code than was deployed (StageEnd on Sepolia). So the
# contracts are compiled whole once (forge build --force --build-info) and that
# very input goes to Etherscan for each contract (its API v2, by curl). The
# key reaches curl on its standard input, never on its command line. Defines
# `verify <address> <path:Name> <constructor arguments, 0x...>`; a contract
# already verified is skipped, and one the explorer has not indexed yet is
# asked for again.
VERIFY_INPUT = input=artifacts/verify/input.json; info=artifacts/verify/build-info; \
	rm -rf "$$info"; mkdir -p "$$info"; \
	echo "Compiling the contracts whole, for the explorer ..."; \
	(cd contracts && forge build --force --build-info --build-info-path "../$$info" >/dev/null) || exit 1; \
	jq -c .input "$$(ls "$$info"/*.json | head -n 1)" > "$$input"; \
	compiler=v$$(jq -r .metadata.compiler.version contracts/out/Hub.sol/Hub.json); \
	api="https://api.etherscan.io/v2/api?chainid=$$(cast chain-id)"; \
	ask() { printf 'form-string = "apikey=%s"\n' "$$ETHERSCAN_API_KEY" | curl -s -m 120 -K - "$$api" --form-string module=contract "$$@"; }; \
	verify() { \
		local address=$$1 source=$$2 arguments=$${3\#0x} reply status result guid; \
		if [ -n "$$(ask --form-string action=getsourcecode --form-string address="$$address" | jq -r '.result[0].SourceCode // empty' 2>/dev/null)" ]; then \
			echo "  already verified."; return 0; \
		fi; \
		for _ in 1 2 3 4 5 6; do \
			reply=$$(ask --form-string action=verifysourcecode --form-string codeformat=solidity-standard-json-input \
				--form-string contractaddress="$$address" --form-string contractname="$$source" \
				--form-string compilerversion="$$compiler" --form-string constructorArguements="$$arguments" \
				-F "sourceCode=<$$input"); \
			status=$$(printf '%s' "$$reply" | jq -r '.status // empty'); result=$$(printf '%s' "$$reply" | jq -r '.result // empty'); \
			if [ "$$status" = 1 ]; then guid=$$result; break; fi; \
			case "$$result" in *[Aa]lready\ [Vv]erified*) echo "  already verified."; return 0 ;; esac; \
			echo "  Etherscan: $$result; asking again in 15 seconds ..."; sleep 15; \
		done; \
		[ -n "$${guid:-}" ] || { echo "  Etherscan did not take it."; return 1; }; \
		for _ in $$(seq 30); do \
			sleep 10; \
			result=$$(ask --form-string action=checkverifystatus --form-string guid="$$guid" | jq -r '.result // empty'); \
			case "$$result" in \
				*[Pp]ending*) ;; \
				Pass*|*[Aa]lready\ [Vv]erified*) echo "  verified."; return 0 ;; \
				*) echo "  Etherscan: $$result"; return 1 ;; \
			esac; \
		done; \
		echo "  Etherscan is still checking it (make the goal again to see)."; return 1; \
	}

# The source of the verifier, its stages and the hub, verified on Etherscan at
# the addresses in contracts/script/HubAddresses.sol, each with the
# constructor arguments it was deployed with (HubVerify). deploy-hub runs this
# when ETHERSCAN_API_KEY is set; run it again if the explorer lagged. A
# contract already verified is skipped.
.PHONY: verify-hub
verify-hub: export ETHERSCAN_API_KEY := $(ETHERSCAN_API_KEY)
verify-hub: l1-ready build
	@[ -n "$$ETHERSCAN_API_KEY" ] || { echo "Error: ETHERSCAN_API_KEY is not set (check .env)." >&2; exit 1; }
	@settings=$$(./target/release/hubsettle deployment); eval "$$settings"; \
	chain=$$(cast chain-id); \
	lines=$$(cd contracts && forge script script/HubVerify.s.sol:HubVerify 2>&1) || { printf '%s\n' "$$lines" >&2; exit 1; }; \
	$(VERIFY_INPUT); \
	failed=0; \
	while read -r _ source address arguments; do \
		if [ "$$(cast codesize "$$address")" = 0 ]; then \
			echo "  $$source is not deployed at $$address on chain $$chain."; failed=1; continue; \
		fi; \
		echo "Verifying $$source at $$address ..."; \
		verify "$$address" "$$source" "$$arguments" </dev/null || failed=1; \
	done < <(printf '%s\n' "$$lines" | sed -n 's/^ *verify \(.*\)$$/verify \1/p'); \
	[ "$$failed" = 0 ] || { echo "Error: not every contract is verified on chain $$chain (see above; make verify-hub retries)." >&2; exit 1; }; \
	echo "Every contract of the hub is verified on chain $$chain."

# A machine on that hub, by the same route as `make machine`, signed as
# deploy-hub signs: make deploy-machine KIND=coins NAME="Coins".
.PHONY: deploy-machine
deploy-machine: export ADMIN_PRIVATE_KEY := $(ADMIN_PRIVATE_KEY)
deploy-machine: l1-ready build
	@[ -n "$(KIND)" ] && [ -n "$(NAME)" ] || { echo 'Usage: make deploy-machine KIND=brainfuck|coins|shielded NAME="a name"' >&2; exit 1; }
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || [ -n "$(DEPLOY_WALLET)" ] || { \
		echo "Error: neither ADMIN_PRIVATE_KEY nor DEPLOY_WALLET is set (check .env)." >&2; exit 1; }
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || unset ADMIN_PRIVATE_KEY; \
	$(PUBLIC_HUB); rpc=node; wallet="$(DEPLOY_WALLET)"; \
	$(MACHINE_CREATE)

# Ark's leanSPHINCS verifier and vault factory, by Ark's own goals (make -C ark
# deploy, verify), on this Makefile's L1_RPC and signed as deploy-hub signs:
# every vault of the page, Ark's and the embedded wallets', is made by them.
# They land at the same address on every chain; one already there is kept.
ARK_GOALS = deploy-ark verify-ark
$(ARK_GOALS): export PCS_DEPLOY := 1
$(ARK_GOALS): export PCS_L1_RPC := $(L1_RPC)
$(ARK_GOALS): export PCS_ADMIN_PRIVATE_KEY := $(ADMIN_PRIVATE_KEY)
$(ARK_GOALS): export PCS_ETHERSCAN_API_KEY := $(ETHERSCAN_API_KEY)
$(ARK_GOALS): export PCS_DEPLOY_WALLET := $(DEPLOY_WALLET)
.PHONY: deploy-ark verify-ark
deploy-ark: l1-ready
	@$(MAKE) --no-print-directory -C ark deploy
verify-ark: l1-ready
	@$(MAKE) --no-print-directory -C ark verify

# The standard machines on that hub, Brainfuck, Coins and Shielded, in that
# order, each through a vault of its own. A hub that has some of them already
# (a run that stopped) gets the rest; each vault is recorded in
# artifacts/public/<chain>/machines and verified on Etherscan when
# ETHERSCAN_API_KEY is set.
.PHONY: deploy-machines
deploy-machines: export ADMIN_PRIVATE_KEY := $(ADMIN_PRIVATE_KEY)
deploy-machines: export ETHERSCAN_API_KEY := $(ETHERSCAN_API_KEY)
deploy-machines: l1-ready build
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || [ -n "$(DEPLOY_WALLET)" ] || { \
		echo "Error: neither ADMIN_PRIVATE_KEY nor DEPLOY_WALLET is set (check .env)." >&2; exit 1; }
	@[ -n "$$ADMIN_PRIVATE_KEY" ] || unset ADMIN_PRIVATE_KEY; \
	$(PUBLIC_HUB); \
	count=$$(cast call "$$hub" 'count()(uint256)'); \
	record=artifacts/public/$$chain/machines; \
	[ "$$count" != 0 ] || printf '' > "$$record"; \
	[ "$$(wc -l < "$$record" 2>/dev/null || echo 0)" = "$$count" ] || { \
		echo "Error: the hub $$hub has $$count machines, and $$record records others: these are not the machines deploy-machines made." >&2; exit 1; }; \
	[ "$$count" -lt 3 ] || { echo "The hub $$hub has its three machines already."; exit 0; }; \
	index=0; \
	for pair in brainfuck:Brainfuck coins:Coins shielded:Shielded; do \
		index=$$((index + 1)); [ "$$index" -gt "$$count" ] || continue; \
		KIND=$${pair%%:*}; NAME=$${pair#*:}; \
		read -r kind genesis app facts < <(./target/release/hubsettle kind "$$KIND"); \
		echo "Creating the machine \"$$NAME\" ($$KIND) on the hub $$hub, through a vault ..."; \
		out=$$(cd contracts && HUB="$$hub" KIND="$$kind" APP="$$app" GENESIS="$$genesis" FACTS="$$facts" NAME="$$NAME" FOUNDRY_SCRIPT_EXECUTION_PROTECTION=false \
			forge script script/HubCreate.s.sol:HubCreate --rpc-url node --broadcast --slow --skip-simulation --non-interactive $(DEPLOY_WALLET) 2>&1) || { \
			printf '%s\n' "$$out" | grep -i rror >&2; echo "Error: the machine $$NAME was not created." >&2; exit 1; }; \
		machine=$$(printf '%s\n' "$$out" | sed -n 's/^ *machine \([0-9]*\)$$/\1/p' | tail -n 1); \
		vault=$$(printf '%s\n' "$$out" | sed -n 's/^ *vault \(0x[0-9a-fA-F]*\)$$/\1/p' | tail -n 1); \
		[ -n "$$vault" ] || { echo "Error: the machine $$NAME logged no vault." >&2; exit 1; }; \
		echo "  Machine $$machine created; its vault: $$vault."; \
		printf '%s %s %s %s %s\n' "$$machine" "$$vault" "$$kind" "$$app" "$$NAME" >> "$$record"; \
	done; \
	echo "  Recorded in $$record"
	@if [ -n "$$ETHERSCAN_API_KEY" ]; then $(MAKE) --no-print-directory verify-machines; \
	else echo "ETHERSCAN_API_KEY is not set: the machines' vaults are not verified (set it, then make verify-machines)."; fi

# The source of each machine vault deploy-machines recorded, verified on
# Etherscan with the arguments it was created with.
.PHONY: verify-machines
verify-machines: export ETHERSCAN_API_KEY := $(ETHERSCAN_API_KEY)
verify-machines: l1-ready build
	@[ -n "$$ETHERSCAN_API_KEY" ] || { echo "Error: ETHERSCAN_API_KEY is not set (check .env)." >&2; exit 1; }
	@$(PUBLIC_HUB); \
	record=artifacts/public/$$chain/machines; \
	[ -s "$$record" ] || { echo "Error: no machines are recorded for chain $$chain (make deploy-machines)." >&2; exit 1; }; \
	$(VERIFY_INPUT); \
	failed=0; \
	while read -r machine vault kind app name; do \
		echo "Verifying the vault of machine $$machine ($$name) at $$vault ..."; \
		arguments=$$(cast abi-encode 'constructor(address,bytes32,bytes32,string)' "$$hub" "$$kind" "$$app" "$$name"); \
		verify "$$vault" src/hub/MachineVault.sol:MachineVault "$$arguments" </dev/null || failed=1; \
	done < "$$record"; \
	[ "$$failed" = 0 ] || { echo "Error: not every machine vault is verified on chain $$chain (make verify-machines retries)." >&2; exit 1; }; \
	echo "Every machine vault is verified on chain $$chain."

# Everything a fresh chain needs, in order: Ark's contracts, the verifier and
# the hub, and the standard machines, each verified when ETHERSCAN_API_KEY is
# set. Each step keeps what is already there, so a run that stopped is run
# again from the top.
.PHONY: deploy-all
deploy-all:
	@$(MAKE) --no-print-directory deploy-ark
	@$(MAKE) --no-print-directory deploy-hub
	@$(MAKE) --no-print-directory deploy-machines

.PHONY: info
info: l1-ready
	@$(PUBLIC_HUB); \
	echo "Chain $$chain: hub $$hub, deployed after block $$block."; \
	echo "  Join pinned: $$(cast call "$$hub" 'programRoot()(bytes32)')"; \
	echo "  Machines:    $$(cast call "$$hub" 'count()(uint256)')"

# The operator for that hub, on this machine, in this terminal.
.PHONY: operator
operator: l1-ready build
	@$(PUBLIC_HUB); \
	echo "Running an operator for the hub $$hub on chain $$chain ..."; \
	echo "  Pages ask at ws://127.0.0.1:$(OPERATOR_WS_PORT)"; \
	exec ./target/release/huboperator --hub "$$hub" --from-block "$$block" \
		--listen 127.0.0.1:$(OPERATOR_HTTP_PORT) --ws 127.0.0.1:$(OPERATOR_WS_PORT) \
		--data "artifacts/public/$$chain/$$hub" --contracts contracts --web "$(SITE_LIVE)" \
		--confirmations $(CONFIRMATIONS) --poll-ms $(POLL_MS) --log-range $(LOG_RANGE) --seal-ms $(SEAL_MS) \
		--public-rpc "$(PUBLIC_RPC)" --public-rpc-log-range "$(PUBLIC_RPC_LOG_RANGE)" --public-rpc-rate "$(PUBLIC_RPC_RATE)" \
		--p2p /ip4/0.0.0.0/tcp/$(OPERATOR_P2P_PORT),/ip4/0.0.0.0/udp/$(OPERATOR_P2P_PORT)/quic-v1 \
		$(if $(OPERATOR_BOOTSTRAP),--bootstrap "$(OPERATOR_BOOTSTRAP)")

# The page for that hub, as a folder any static host can serve. PUBLIC_RPC
# is a node address a browser may ask (empty leaves reads to the user's
# wallet); the operator it names is wss://$(OPERATOR_DOMAIN).
.PHONY: static
static: l1-ready
ifndef OUT
	@echo "Usage: make static OUT=<dir>"
else
	@$(MAKE) --no-print-directory site SITE_OUT=artifacts/site-static
	@$(PUBLIC_HUB); \
	APPS=$$(./target/release/hubsettle kind brainfuck | cut -d" " -f1),$$(./target/release/hubsettle kind coins | cut -d" " -f1),$$(./target/release/hubsettle kind shielded | cut -d" " -f1); \
	mkdir -p "$(OUT)"; cp -r artifacts/site-static/. "$(OUT)"/; \
	jq -n --argjson chain "$$chain" --arg hub "$$(echo "$$hub" | tr 'A-F' 'a-f')" --argjson from "$$block" --arg apps "$$APPS" \
		'{chain: $$chain, hub: $$hub, from: $$from, operator: false, apps: ($$apps | split(",") | {brainfuck: .[0], coins: .[1], shielded: .[2]})}' \
		> "$(OUT)/config.json"; \
	jq -n --arg rpc "$(PUBLIC_RPC)" --arg range "$(PUBLIC_RPC_LOG_RANGE)" --arg rate "$(PUBLIC_RPC_RATE)" \
		--arg ws "$(if $(OPERATOR_DOMAIN),wss://$(OPERATOR_DOMAIN))" \
		'{rpc: [$$rpc] | map(select(. != "") | {url: .} + (if $$range == "" then {} else {logRange: ($$range | tonumber)} end) + (if $$rate == "" then {} else {rate: ($$rate | tonumber)} end)), operator: [$$ws] | map(select(. != ""))}' \
		> "$(OUT)/suggestions.json"; \
	echo "Static page for the hub $$hub on chain $$chain written to $(OUT)."
	@[ -n "$(OPERATOR_DOMAIN)" ] || echo "  OPERATOR_DOMAIN is not set: this copy suggests no operator."
	@[ -n "$(PUBLIC_RPC)" ] || echo "  PUBLIC_RPC is not set: this copy suggests no node, and reads through the wallet unless one is given."
endif

# The page for that hub, built afresh into artifacts/ipfs/site (as `make
# static` builds it) and added to IPFS through the local node, which pins it.
# Prints its CID and the ENS contenthash that points at it, and records both
# in artifacts/public/<chain>/ipfs. The node has to stay online, or the page
# be pinned elsewhere too, for others to fetch it.
.PHONY: ipfs
ipfs: l1-ready
	@command -v ipfs >/dev/null || { echo "Error: there is no ipfs (kubo) on this machine." >&2; exit 1; }
	@rm -rf artifacts/ipfs/site
	@$(MAKE) --no-print-directory static OUT=artifacts/ipfs/site
	@chain=$$(cast chain-id); \
	cid=$$(ipfs add -r -Q --cid-version 1 artifacts/ipfs/site); \
	contenthash=0xe301$$(ipfs cid format -b base16 "$$cid" | cut -c2-); \
	mkdir -p artifacts/public/$$chain; \
	printf '%s %s\n' "$$cid" "$$contenthash" > artifacts/public/$$chain/ipfs; \
	echo "Added to IPFS and pinned here: ipfs://$$cid"; \
	echo "  ENS contenthash: $$contenthash"; \
	echo "  Through a gateway: https://$$cid.ipfs.dweb.link/"; \
	echo "  Recorded in artifacts/public/$$chain/ipfs"; \
	[ -n "$$(ipfs swarm peers 2>/dev/null | head -n 1)" ] || \
		echo "  The IPFS node is offline: run 'ipfs daemon', or pin the CID elsewhere, before anyone can fetch it."

# ---------------------------------------------------------------------------
# The operator's image
#
# The prover picks its field arithmetic when it is built: on a CPU without
# AVX2 and VPCLMULQDQ it falls back to portable code some sixty times slower.
# So the image is built for a stated CPU (OPERATOR_TARGET_CPU and
# OPERATOR_TARGET_FEATURES), never for this machine's, and refuses to start
# on one that lacks what it was built to use (OPERATOR_CPU_FLAGS).
# ---------------------------------------------------------------------------

OPERATOR_IMAGE = $(OPERATOR_NAME):latest
# The Docker volume a trial on this machine keeps its proofs in.
OPERATOR_VOLUME ?= $(OPERATOR_NAME)-data

.PHONY: image
image: deps
	@echo "Building $(OPERATOR_IMAGE) for $(OPERATOR_TARGET_CPU) $(OPERATOR_TARGET_FEATURES) ..."
	docker build \
		--build-arg BUILD_IMAGE=$(BUILD_IMAGE) \
		--build-arg RUNTIME_IMAGE=$(RUNTIME_IMAGE) \
		--build-arg FOUNDRY_IMAGE=$(FOUNDRY_IMAGE) \
		--build-arg OPERATOR_UID=$(OPERATOR_UID) \
		--build-arg TARGET_CPU=$(OPERATOR_TARGET_CPU) \
		--build-arg TARGET_FEATURES=$(OPERATOR_TARGET_FEATURES) \
		--build-arg CPU_FLAGS="$(OPERATOR_CPU_FLAGS)" \
		-f Dockerfile.operator \
		-t $(OPERATOR_IMAGE) \
		.
	@echo "Build complete: $(OPERATOR_IMAGE)"

# The image proves the join this tree does, and proves at the speed of the
# CPU's own instructions: the smallest settlement in seconds.
.PHONY: verify-image
verify-image:
	@echo "Verifying $(OPERATOR_IMAGE) ..."
	@here=$$(./target/release/hubsettle program | sed -n 's/^root=//p'); \
	there=$$(docker run --rm --entrypoint hubsettle $(OPERATOR_IMAGE) program | sed -n 's/^root=//p'); \
	[ -n "$$there" ] && [ "$$here" = "$$there" ] || { \
		echo "Error: the image proves the join $$there, and this tree $$here." >&2; exit 1; }; \
	echo "  Join: $$there, as this tree's."
	@docker run --rm --entrypoint hubsettle $(OPERATOR_IMAGE) probe | sed 's/^/  /'

# The image on this machine, for the hub of the configured chain: a trial
# before the droplet. It shares this machine's network.
.PHONY: run-image
run-image: l1-ready
	@$(PUBLIC_HUB); \
	echo "Running $(OPERATOR_IMAGE) for the hub $$hub on chain $$chain ..."; \
	echo "  Pages ask at ws://127.0.0.1:$(OPERATOR_WS_PORT)"; \
	docker run --rm --name $(OPERATOR_NAME) --network host \
		-e ETH_RPC_URL -e HUB="$$hub" -e HUB_BLOCK="$$block" \
		-e CONFIRMATIONS=$(CONFIRMATIONS) -e POLL_MS=$(POLL_MS) -e LOG_RANGE=$(LOG_RANGE) -e SEAL_MS=$(SEAL_MS) \
		-e HTTP_LISTEN=127.0.0.1:$(OPERATOR_HTTP_PORT) -e WS_LISTEN=127.0.0.1:$(OPERATOR_WS_PORT) \
		-e P2P_PORT=$(OPERATOR_P2P_PORT) -e P2P_BOOTSTRAP="$(OPERATOR_BOOTSTRAP)" \
		-e PUBLIC_RPC="$(PUBLIC_RPC)" -e PUBLIC_RPC_LOG_RANGE="$(PUBLIC_RPC_LOG_RANGE)" -e PUBLIC_RPC_RATE="$(PUBLIC_RPC_RATE)" \
		-v $(OPERATOR_VOLUME):/pcs/artifacts \
		$(OPERATOR_IMAGE)

# ---------------------------------------------------------------------------
# The droplet
#
# DROPLET is an SSH destination, user@host, whose user can run Docker. OPERATOR_DOMAIN's
# DNS A record must point at it, and its firewall must let in ports 80 and
# 443: Caddy gets a certificate for the domain from Let's Encrypt and passes
# the WebSocket through to the operator, which publishes no port of its own.
# The image goes over SSH: no registry is involved.
#
# The droplet is sent the node's address and the hub. The deployer's key
# never leaves this machine.
# ---------------------------------------------------------------------------

SSH_OPTS = $(if $(DROPLET_SSH_KEY),-i $(DROPLET_SSH_KEY) -o IdentitiesOnly=yes)
REMOTE = ssh -n $(SSH_OPTS) $(DROPLET)
SEND = ssh $(SSH_OPTS) $(DROPLET)
SCP = scp -q $(SSH_OPTS)
ON_DROPLET = cd $(DROPLET_DIR) && docker compose

.PHONY: droplet-ready
droplet-ready:
	@[ -n "$(DROPLET)" ] || { echo "Error: DROPLET not set (check .env)." >&2; exit 1; }
	@[ -z "$(DROPLET_SSH_KEY)" ] || [ -f $(DROPLET_SSH_KEY) ] || { \
		echo "Error: there is no SSH key at $(DROPLET_SSH_KEY)." >&2; exit 1; }
	@$(REMOTE) -o BatchMode=yes -o ConnectTimeout=15 true || { \
		echo "Error: cannot log in to $(DROPLET) over SSH. DROPLET is user@host (a bare host logs in as $$(id -un)); DROPLET_SSH_KEY is the key." >&2; exit 1; }
	@$(REMOTE) 'docker compose version >/dev/null' || { \
		echo "Error: $(DROPLET) cannot run 'docker compose'. Install Docker there first." >&2; exit 1; }
	@missing=$$($(REMOTE) 'for flag in $(OPERATOR_CPU_FLAGS); do grep -qw "$$flag" /proc/cpuinfo || printf "%s " "$$flag"; done'); \
	[ -z "$$missing" ] || { \
		echo "Error: the droplet's CPU lacks $$missing. The image is built to use $(OPERATOR_CPU_FLAGS), and would not start there." >&2; \
		exit 1; }
	@$(REMOTE) "awk '/MemTotal/ && \$$2 < 3500000 { print \"Warning: the droplet has \" int(\$$2 / 1024) \" MB of memory. Proving a settlement holds about 2 GB.\" }' /proc/meminfo"

.PHONY: push-operator
push-operator: droplet-ready
	@docker image inspect $(OPERATOR_IMAGE) >/dev/null 2>&1 || { \
		echo "Error: there is no image $(OPERATOR_IMAGE). Run 'make image' first." >&2; exit 1; }
	@echo "Sending $(OPERATOR_IMAGE) to $(DROPLET) ..."
	@docker save $(OPERATOR_IMAGE) | gzip -c | $(SEND) 'gunzip | docker load'

.PHONY: setup-operator
setup-operator: l1-ready droplet-ready
	@[ -n "$(OPERATOR_DOMAIN)" ] || { echo "Error: OPERATOR_DOMAIN not set (check .env)." >&2; exit 1; }
	@echo "Setting up the operator in $(DROPLET):$(DROPLET_DIR) ..."
	@$(REMOTE) 'mkdir -p $(DROPLET_DIR)'
	@$(SCP) deploy/docker-compose.yml $(DROPLET):$(DROPLET_DIR)/docker-compose.yml
	@$(SCP) deploy/Caddyfile $(DROPLET):$(DROPLET_DIR)/Caddyfile
	@printf '%s\n' "OPERATOR_IMAGE=$(OPERATOR_IMAGE)" "CADDY_IMAGE=$(CADDY_IMAGE)" \
		"OPERATOR_DOMAIN=$(OPERATOR_DOMAIN)" "P2P_PORT=$(OPERATOR_P2P_PORT)" | $(SEND) 'cat > $(DROPLET_DIR)/.env'
	@$(PUBLIC_HUB); \
	echo "  Hub $$hub on chain $$chain, from block $$block."; \
	printf '%s\n' "ETH_RPC_URL=$$ETH_RPC_URL" "HUB=$$hub" "HUB_BLOCK=$$block" \
		"CONFIRMATIONS=$(CONFIRMATIONS)" "POLL_MS=$(POLL_MS)" "LOG_RANGE=$(LOG_RANGE)" "SEAL_MS=$(SEAL_MS)" \
		"P2P_PORT=$(OPERATOR_P2P_PORT)" "P2P_EXTERNAL=/dns4/$(OPERATOR_DOMAIN)/tcp/$(OPERATOR_P2P_PORT)" \
		"P2P_BOOTSTRAP=$(OPERATOR_BOOTSTRAP)" \
		"PUBLIC_RPC=$(PUBLIC_RPC)" "PUBLIC_RPC_LOG_RANGE=$(PUBLIC_RPC_LOG_RANGE)" "PUBLIC_RPC_RATE=$(PUBLIC_RPC_RATE)" | \
		$(SEND) 'umask 077 && cat > $(DROPLET_DIR)/operator.env'

# Builds the image, checks it, sends it, and starts it on the droplet behind
# Caddy. The proofs the operator there has kept stay in its volume.
.PHONY: deploy-operator
deploy-operator: l1-ready droplet-ready image verify-image push-operator setup-operator
	@echo "Starting the operator on $(DROPLET) ..."
	@$(REMOTE) '$(ON_DROPLET) up -d --remove-orphans'
	@echo "  Pages ask at wss://$(OPERATOR_DOMAIN) once Caddy has its certificate (make logs-operator)."

.PHONY: logs-operator
logs-operator: droplet-ready
	$(REMOTE) '$(ON_DROPLET) logs --tail 100 -f $(SVC)'

.PHONY: status-operator
status-operator: droplet-ready
	@$(REMOTE) '$(ON_DROPLET) ps'

.PHONY: stop-operator
stop-operator: droplet-ready
	@echo "Stopping the operator on $(DROPLET). What it kept stays in its volume ..."
	@$(REMOTE) '$(ON_DROPLET) down'

# ---------------------------------------------------------------------------
# Tests
#
# The two end-to-end checks start an instance of their own beside the
# preview (TEST_INSTANCE), post and settle on it, and delete it.
# ---------------------------------------------------------------------------

TEST_CHAIN ?= pcs-chain-test
TEST_CHAIN_PORT ?= 18579
TEST_PAGE_PORT ?= 18582
TEST_DATA ?= artifacts/hubop-test
TEST_INSTANCE = HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_PAGE_PORT=$(TEST_PAGE_PORT) HUB_DATA=$(TEST_DATA)

# One test at a time on the test instance: a second would deploy on the
# first's chain, and delete it under it when it ended.
TEST_FREE = ! docker ps -a --format '{{.Names}}' | grep -x '$(TEST_CHAIN)' >/dev/null || { \
		echo "Error: the test instance $(TEST_CHAIN) exists. Another test is running there, or one was cut off (make clean $(TEST_INSTANCE))." >&2; \
		exit 1; }

.PHONY: test
test: deps
	@echo "Running the Rust tests ..."
	cargo test --release -p coins -p coinsapp -p hub -p hubsettle -p replica -p huboperator
	@echo "Running the contracts' tests ..."
	cd contracts && forge test

# A page's whole exchange with the operator, by a script standing in for the
# page and its wallet: posts, a proof for each, a settlement it sends itself.
.PHONY: test-operator
test-operator: wasm
	@$(TEST_FREE)
	@$(MAKE) --no-print-directory up $(TEST_INSTANCE)
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=brainfuck NAME=Brainfuck
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=coins NAME=Coins
	@code=0; \
	EXPECT_HUB=$$(cut -d' ' -f1 $(TEST_DATA)/deployment) RESTART='$(MAKE) --no-print-directory up $(TEST_INSTANCE)' \
	node scripts/operator_check.cjs http://127.0.0.1:$(TEST_PAGE_PORT) || code=$$?; \
	cp -f $(TEST_DATA)/operator.log artifacts/test-operator.log 2>/dev/null; \
	$(MAKE) --no-print-directory clean $(TEST_INSTANCE); \
	exit $$code

# A shielded coins machine on an instance of its own and two operators of it,
# joined over the gossip network, driven by two wallets kept apart: a mint
# offered from one operator to the other (a proof is more than gossip
# carries), a payment to an address handed to both, a note spent twice (one
# dropped, the settlement lands), a restart with a transaction in the pool,
# and each wallet's machine against its operator's and the hub.
.PHONY: test-shielded-operator
test-shielded-operator: wasm
	@$(TEST_FREE)
	@cargo build --release -q -p shieldedwallet
	@$(MAKE) --no-print-directory up $(TEST_INSTANCE) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,4)
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=shielded NAME=Shielded
	@code=0; hub=$$(cut -d' ' -f1 $(TEST_DATA)/deployment); first=""; \
	for _ in $$(seq 30); do \
		first=$$(curl -s -m 2 http://127.0.0.1:$(TEST_PAGE_PORT)/api/state | jq -r '.gossip.listening[0] // empty'); \
		[ -z "$$first" ] || break; sleep 1; \
	done; \
	{ [ -n "$$first" ] || { echo "FAIL the first operator names no gossip address"; false; }; } && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_PEER,b,6,8) && \
	EXPECT_HUB=$$hub SHIELDED_WALLETS=$(TEST_DATA)/wallets A_LOG=$(TEST_DATA)/operator.log \
	RESTART='$(MAKE) --no-print-directory up $(TEST_INSTANCE) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,4)' \
	node scripts/shielded_check.cjs http://127.0.0.1:$(TEST_PAGE_PORT) http://127.0.0.1:$(call GOSSIP_PORT,6) || code=1; \
	cp -f $(TEST_DATA)/operator.log artifacts/test-shielded-operator.log 2>/dev/null; \
	$(MAKE) --no-print-directory stop HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_DATA=$(TEST_DATA)/peer-b >/dev/null; \
	$(MAKE) --no-print-directory clean $(TEST_INSTANCE); \
	exit $$code

# Payments as facts (docs/contention.md): a shielded machine that takes routed
# payments, two operators joined over the gossip network and a third told of no
# one. A payment handed to one as a fact reaches the other; both route and fold
# it, one lands first, the other's facts and route land behind it, and the third
# folds what is left from the chain alone.
.PHONY: test-contention
test-contention: export SEAL_MS := 0
test-contention: wasm
	@$(TEST_FREE)
	@cargo build --release -q -p shieldedwallet
	@$(MAKE) --no-print-directory up $(TEST_INSTANCE) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,4)
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=shielded NAME=Shielded
	@code=0; hub=$$(cut -d' ' -f1 $(TEST_DATA)/deployment); first=""; \
	for _ in $$(seq 30); do \
		first=$$(curl -s -m 2 http://127.0.0.1:$(TEST_PAGE_PORT)/api/state | jq -r '.gossip.listening[0] // empty'); \
		[ -z "$$first" ] || break; sleep 1; \
	done; \
	{ [ -n "$$first" ] || { echo "FAIL the first operator names no gossip address"; false; }; } && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_PEER,b,6,8) && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_LONE,c,10,12) && \
	EXPECT_HUB=$$hub SHIELDED_WALLETS=$(TEST_DATA)/wallets \
	node scripts/contention_check.cjs http://127.0.0.1:$(TEST_PAGE_PORT) http://127.0.0.1:$(call GOSSIP_PORT,6) http://127.0.0.1:$(call GOSSIP_PORT,10) || code=1; \
	cp -f $(TEST_DATA)/operator.log artifacts/test-contention.log 2>/dev/null; \
	for peer in b c; do $(MAKE) --no-print-directory stop HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_DATA=$(TEST_DATA)/peer-$$peer >/dev/null; done; \
	$(MAKE) --no-print-directory clean $(TEST_INSTANCE); \
	exit $$code

# Posted batches, the smallest slice (docs/posted-batches.md, step 2): a
# shielded machine, two operators joined over the gossip network that post
# payments in batches with their aggregates uploaded in parts, and a third told
# of no one. A double spend straddles the two batches; the third reads both
# aggregates back from the chain and lands the fold; every operator and wallet
# agrees and no leaf is proven twice.
.PHONY: test-posted
test-posted: export SEAL_MS := 0
test-posted: export POSTED := 1
test-posted: wasm
	@$(TEST_FREE)
	@cargo build --release -q -p shieldedwallet
	@$(MAKE) --no-print-directory up $(TEST_INSTANCE) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,4)
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=shielded NAME=Shielded
	@code=0; hub=$$(cut -d' ' -f1 $(TEST_DATA)/deployment); first=""; \
	for _ in $$(seq 30); do \
		first=$$(curl -s -m 2 http://127.0.0.1:$(TEST_PAGE_PORT)/api/state | jq -r '.gossip.listening[0] // empty'); \
		[ -z "$$first" ] || break; sleep 1; \
	done; \
	{ [ -n "$$first" ] || { echo "FAIL the first operator names no gossip address"; false; }; } && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_PEER,b,6,8) && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_LONE,c,10,12) && \
	EXPECT_HUB=$$hub SHIELDED_WALLETS=$(TEST_DATA)/wallets \
	node scripts/posted_check.cjs http://127.0.0.1:$(TEST_PAGE_PORT) http://127.0.0.1:$(call GOSSIP_PORT,6) http://127.0.0.1:$(call GOSSIP_PORT,10) || code=1; \
	cp -f $(TEST_DATA)/operator.log artifacts/test-posted.log 2>/dev/null; \
	for peer in b c; do cp -f $(TEST_DATA)/peer-$$peer/operator.log artifacts/test-posted-$$peer.log 2>/dev/null; \
		$(MAKE) --no-print-directory stop HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_DATA=$(TEST_DATA)/peer-$$peer >/dev/null; done; \
	$(MAKE) --no-print-directory clean $(TEST_INSTANCE); \
	exit $$code

# What a posted payment costs (docs/posted-batches.md, step 2): one operator
# posting in batches; gas per payment at SIZES payments a batch, wallet-to-L1
# time, and one landing past LONE batches of one payment each (a lone exit).
# Writes artifacts/measure-posted.json.
SIZES ?= 1,10,50
LONE ?= 100
.PHONY: measure-posted
measure-posted: export SEAL_MS := 0
measure-posted: export POSTED := 1
measure-posted: wasm
	@$(TEST_FREE)
	@cargo build --release -q -p shieldedwallet
	@$(MAKE) --no-print-directory up $(TEST_INSTANCE)
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=shielded NAME=Shielded
	@code=0; SHIELDED_WALLETS=$(TEST_DATA)/wallets SIZES=$(SIZES) LONE=$(LONE) MEASURE_OUT=artifacts/measure-posted.json \
	node scripts/posted_measure.cjs http://127.0.0.1:$(TEST_PAGE_PORT) || code=1; \
	cp -f $(TEST_DATA)/operator.log artifacts/measure-posted.log 2>/dev/null; \
	$(MAKE) --no-print-directory clean $(TEST_INSTANCE); \
	exit $$code

# Four operators of one hub on the test chain, over the gossip network: a
# message handed to one reaches the others, one settles what all hold, the
# others follow; a fourth that comes late takes its peers' proofs, and
# survives peers that send a bad one. Then a fifth, told of no one, works
# alone as a network of its own (restarted midway: its pool comes back from
# its disk), and a sixth, told of the first and the
# fifth, joins the two: the first takes the fifth's span of its side's work
# and lands one root over both sides (SPOIL_SPAN=1 spoils that span, to be
# refused). Peers find each other through the
# first alone (Kademlia), on 127.0.0.1, never by mDNS. Each peer keeps its
# data inside the test instance's, so the instance's clean takes it too.
GOSSIP_PORT = $(shell echo $$(($(TEST_PAGE_PORT) + $(1))))
GOSSIP_PEER = HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_DATA=$(TEST_DATA)/peer-$(1) \
	HUB_PAGE_PORT=$(call GOSSIP_PORT,$(2)) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,$(3)) \
	HUB_DEPLOYMENT=$(TEST_DATA)/deployment HUB_BOOTSTRAP=$$first
# A peer told of no one: a network of its own, until another is told of it.
GOSSIP_LONE = HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_DATA=$(TEST_DATA)/peer-$(1) \
	HUB_PAGE_PORT=$(call GOSSIP_PORT,$(2)) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,$(3)) \
	HUB_DEPLOYMENT=$(TEST_DATA)/deployment
.PHONY: test-gossip
# Its operators seal only when a settlement is asked for: what it checks of
# pools, races and partitions is that mode. How several operators keep their
# unsettled runs alike while each seals on its own clock is open (docs/zk-join.md).
test-gossip: export SEAL_MS := 0
test-gossip: wasm
	@$(TEST_FREE)
	@$(MAKE) --no-print-directory up $(TEST_INSTANCE) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,4)
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=brainfuck NAME=Brainfuck
	@$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=coins NAME=Coins
	@code=0; hub=$$(cut -d' ' -f1 $(TEST_DATA)/deployment); first=""; \
	for _ in $$(seq 30); do \
		first=$$(curl -s -m 2 http://127.0.0.1:$(TEST_PAGE_PORT)/api/state | jq -r '.gossip.listening[0] // empty'); \
		[ -z "$$first" ] || break; sleep 1; \
	done; \
	pages="http://127.0.0.1:$(TEST_PAGE_PORT) http://127.0.0.1:$(call GOSSIP_PORT,6) http://127.0.0.1:$(call GOSSIP_PORT,10)"; \
	dirs="$(TEST_DATA)/$$hub,$(TEST_DATA)/peer-b/$$hub,$(TEST_DATA)/peer-c/$$hub"; \
	{ [ -n "$$first" ] || { echo "FAIL the first operator names no gossip address"; false; }; } && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_PEER,b,6,8) && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_PEER,c,10,12) && \
	EXPECT_HUB=$$hub PROOF_DIRS=$$dirs node scripts/gossip_check.cjs net $(TEST_DATA)/gossip.json $$pages && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_PEER,d,14,16) && \
	EXPECT_HUB=$$hub LATE_LOG=$(TEST_DATA)/peer-d/operator.log node scripts/gossip_check.cjs late $(TEST_DATA)/gossip.json $$pages http://127.0.0.1:$(call GOSSIP_PORT,14) && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_LONE,e,18,20) && \
	{ lone=""; for _ in $$(seq 30); do \
		lone=$$(curl -s -m 2 http://127.0.0.1:$(call GOSSIP_PORT,18)/api/state | jq -r '.gossip.listening[0] // empty' || true); \
		[ -z "$$lone" ] || break; sleep 1; \
	done; [ -n "$$lone" ]; } && \
	EXPECT_HUB=$$hub node scripts/gossip_check.cjs fold1 $(TEST_DATA)/gossip.json $$pages http://127.0.0.1:$(call GOSSIP_PORT,14) http://127.0.0.1:$(call GOSSIP_PORT,18) && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_LONE,e,18,20) && \
	EXPECT_HUB=$$hub SPAN_DIR=$(TEST_DATA)/peer-e/$$hub E_LOG=$(TEST_DATA)/peer-e/operator.log node scripts/gossip_check.cjs restart $(TEST_DATA)/gossip.json $$pages http://127.0.0.1:$(call GOSSIP_PORT,14) http://127.0.0.1:$(call GOSSIP_PORT,18) && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_LONE,f,22,24) HUB_BOOTSTRAP=$$first,$$lone && \
	EXPECT_HUB=$$hub FOLD_LOG=$(TEST_DATA)/operator.log SPAN_DIR=$(TEST_DATA)/peer-e/$$hub E_LOG=$(TEST_DATA)/peer-e/operator.log node scripts/gossip_check.cjs fold2 $(TEST_DATA)/gossip.json $$pages http://127.0.0.1:$(call GOSSIP_PORT,14) http://127.0.0.1:$(call GOSSIP_PORT,18) http://127.0.0.1:$(call GOSSIP_PORT,22) && \
	EXPECT_HUB=$$hub REVEAL_LOGS=$(TEST_DATA)/peer-b/operator.log,$(TEST_DATA)/peer-c/operator.log,$(TEST_DATA)/peer-d/operator.log,$(TEST_DATA)/peer-e/operator.log,$(TEST_DATA)/peer-f/operator.log node scripts/gossip_check.cjs reveal $(TEST_DATA)/gossip.json $$pages http://127.0.0.1:$(call GOSSIP_PORT,14) http://127.0.0.1:$(call GOSSIP_PORT,18) http://127.0.0.1:$(call GOSSIP_PORT,22) || code=1; \
	for peer in b c d e f; do \
		$(MAKE) --no-print-directory stop HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_DATA=$(TEST_DATA)/peer-$$peer >/dev/null; \
	done; \
	mkdir -p artifacts/test-gossip-logs; (cd $(TEST_DATA) && find . -name operator.log | while read f; do cp -f "$$f" "$(CURDIR)/artifacts/test-gossip-logs/$$(echo $$f | cut -c3- | tr / _)"; done); \
	$(MAKE) --no-print-directory clean $(TEST_INSTANCE); \
	exit $$code

# Facts through two operators of one hub on the test chain (docs/parity.md):
# seventeen Brainfuck machines and a FactVault for a lock, paid on lock facts.
# A fact handed to one operator reaches the other over the gossip network and
# survives a restart; one operator settles it alone through settleTree, and the
# vault pays on it once; then a message to every machine and a fact in zero
# knowledge settle in one root, past the sixteen machines a settlement once
# took, and the vault pays on the fact recorded for good.
FACT_MACHINES ?= 17
FACT_SECRET = 0x5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e
.PHONY: test-facts
test-facts: wasm
	@$(TEST_FREE)
	@$(MAKE) --no-print-directory up $(TEST_INSTANCE) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,4)
	@for i in $$(seq $(FACT_MACHINES)); do \
		$(MAKE) --no-print-directory machine $(TEST_INSTANCE) KIND=brainfuck NAME=Brainfuck$$i >/dev/null || exit 1; \
	done
	@code=0; hub=$$(cut -d' ' -f1 $(TEST_DATA)/deployment); first=""; \
	read -r program lock < <(./target/release/hubsettle lock $(FACT_SECRET) | paste -sd' '); \
	vault=$$(cd contracts && forge create src/hub/FactVault.sol:FactVault --rpc-url http://127.0.0.1:$(TEST_CHAIN_PORT) \
		--private-key "$$(cast wallet private-key "$(MNEMONIC)" 2)" --broadcast --value 1ether \
		--constructor-args "$$hub" "$$program" "$$lock" 2>&1 | sed -n 's/^Deployed to: \(0x[0-9a-fA-F]*\)$$/\1/p'); \
	for _ in $$(seq 30); do \
		first=$$(curl -s -m 2 http://127.0.0.1:$(TEST_PAGE_PORT)/api/state | jq -r '.gossip.listening[0] // empty'); \
		[ -z "$$first" ] || break; sleep 1; \
	done; \
	{ [ -n "$$vault" ] || { echo "FAIL the vault was not deployed"; false; }; } && \
	{ [ -n "$$first" ] || { echo "FAIL the first operator names no gossip address"; false; }; } && \
	$(MAKE) --no-print-directory peer $(call GOSSIP_PEER,b,6,8) && \
	EXPECT_HUB=$$hub VAULT=$$vault SECRET=$(FACT_SECRET) HUBSETTLE=./target/release/hubsettle \
	RESTART='$(MAKE) --no-print-directory up $(TEST_INSTANCE) HUB_P2P=/ip4/127.0.0.1/tcp/$(call GOSSIP_PORT,4)' \
	node scripts/facts_check.cjs http://127.0.0.1:$(TEST_PAGE_PORT) http://127.0.0.1:$(call GOSSIP_PORT,6) || code=1; \
	$(MAKE) --no-print-directory stop HUB_CHAIN=$(TEST_CHAIN) HUB_CHAIN_PORT=$(TEST_CHAIN_PORT) HUB_DATA=$(TEST_DATA)/peer-b >/dev/null; \
	$(MAKE) --no-print-directory clean $(TEST_INSTANCE); \
	exit $$code

# ---------------------------------------------------------------------------
# Shielded coins (crates/shielded, crates/shieldedapp)
#
# A machine of zero-knowledge transactions on this computer: wallets mint and
# send notes, each transaction is proven by its sender with the zero-knowledge
# prover, and the chain log is replayed with every proof verified. The hub's
# join lifts a transaction's leaf beside its proof with its claim lift
# (`lift`); a shielded machine settles on a chain beside the others
# (hubsettle).
# ---------------------------------------------------------------------------

SHIELDED_DIR ?= artifacts/shielded

# One command: make shielded CMD="send alice bob 30". The commands are key,
# deposit, send, withdraw, balance, junk, chain, respend and lift (`shielded`
# with none lists them). Each spend is posted as a batch's one entry.
.PHONY: shielded
shielded:
	@SHIELDED_DIR=$(SHIELDED_DIR) cargo run --release -q -p shieldedapp --bin shielded -- $(CMD)

# A tour from nothing: two wallets, two deposits, two transfers, a payout, an
# attempt to spend a spent note, the chain as an observer sees it, and the
# last leaf lifted by the hub's join.
.PHONY: shielded-tour
shielded-tour:
	@rm -rf $(SHIELDED_DIR)
	@$(MAKE) --no-print-directory shielded CMD="key alice"
	@$(MAKE) --no-print-directory shielded CMD="key bob"
	@$(MAKE) --no-print-directory shielded CMD="deposit alice 1000"
	@$(MAKE) --no-print-directory shielded CMD="deposit alice 200"
	@$(MAKE) --no-print-directory shielded CMD="send alice bob 130"
	@$(MAKE) --no-print-directory shielded CMD="send bob alice 5"
	@$(MAKE) --no-print-directory shielded CMD="withdraw alice 50 0x00000000000000000000000000000000000000a2"
	@$(MAKE) --no-print-directory shielded CMD="balance alice"
	@$(MAKE) --no-print-directory shielded CMD="balance bob"
	@$(MAKE) --no-print-directory shielded CMD="respend bob"
	@$(MAKE) --no-print-directory shielded CMD="chain"
	@$(MAKE) --no-print-directory shielded CMD="lift"

# The wallet of a shielded machine on a running hub: make wallet CMD="mint alice".
# It rebuilds the machine from the operator's state, proves on this computer,
# and hands each transaction to the operator. Commands: key, mint, send,
# balance, address, resubmit, status. SHIELDED_OPERATOR may name several
# operators, comma-separated: each transaction goes to all of them.
# SHIELDED_MACHINE picks the machine (default: the first).
# Either may be set in .env; empty there means the default.
SHIELDED_OPERATOR_GIVEN := $(strip $(SHIELDED_OPERATOR))
ifeq ($(strip $(SHIELDED_OPERATOR)),)
SHIELDED_OPERATOR = http://127.0.0.1:$(HUB_PAGE_PORT)
endif
ifeq ($(strip $(SHIELDED_WALLETS)),)
SHIELDED_WALLETS = artifacts/shielded-wallets
endif

.PHONY: wallet
wallet:
	@[ -n "$(CMD)" ] || { echo 'Usage: make wallet CMD="key|address|mint|balance|resubmit <name> | send <from> <to> <amount> | status"' >&2; exit 1; }
	@SHIELDED_OPERATOR=$(SHIELDED_OPERATOR) SHIELDED_WALLETS=$(SHIELDED_WALLETS) \
		cargo run --release -q -p shieldedwallet -- $(CMD)

# The wallet in Docker, for someone who clones this tree and has no Rust:
# `make wallet-image` once, then `make wallet-docker CMD="key bob"` and the
# rest as above. Its wallets live in PUBLIC_WALLETS, apart from the local
# preview's, and it asks the public network's operator (PUBLIC_OPERATOR)
# unless SHIELDED_OPERATOR is set (on the command line or in .env).
# An address file to pay goes in PUBLIC_WALLETS, and is named
# by its file name.
WALLET_IMAGE = $(WALLET_NAME):latest
PUBLIC_WALLETS ?= artifacts/public-wallets
WALLET_OPERATOR = $(or $(SHIELDED_OPERATOR_GIVEN),$(PUBLIC_OPERATOR))

.PHONY: wallet-image
wallet-image: deps
	@echo "Building $(WALLET_IMAGE) for this computer's CPU ..."
	docker build \
		--build-arg BUILD_IMAGE=$(BUILD_IMAGE) \
		--build-arg RUNTIME_IMAGE=$(RUNTIME_IMAGE) \
		-f Dockerfile.wallet \
		-t $(WALLET_IMAGE) \
		.
	@echo "Build complete: $(WALLET_IMAGE). Next: make wallet-docker CMD=\"key <name>\""

.PHONY: wallet-docker
wallet-docker:
	@[ -n "$(CMD)" ] || { echo 'Usage: make wallet-docker CMD="key|address|mint|balance|resubmit <name> | send <from> <to> <amount> | status"' >&2; exit 1; }
	@[ -n "$(WALLET_OPERATOR)" ] || { echo "Error: no operator to ask: set PUBLIC_OPERATOR or SHIELDED_OPERATOR." >&2; exit 1; }
	@docker image inspect $(WALLET_IMAGE) >/dev/null 2>&1 || { echo "Error: there is no $(WALLET_IMAGE): run make wallet-image first." >&2; exit 1; }
	@mkdir -p $(PUBLIC_WALLETS)
	@docker run --rm --user "$$(id -u):$$(id -g)" \
		-v "$(abspath $(PUBLIC_WALLETS)):/wallets" \
		-e SHIELDED_OPERATOR="$(WALLET_OPERATOR)" \
		$(if $(SHIELDED_MACHINE),-e SHIELDED_MACHINE="$(SHIELDED_MACHINE)") \
		$(WALLET_IMAGE) $(CMD)

.PHONY: test-shielded
test-shielded:
	cargo test --release -p shielded -p shieldedapp

# ---------------------------------------------------------------------------
# Global
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Ark with the hub: one instance where the page and the post-quantum smart
# account meet. Its chain is reth's development chain with the EntryPoint in
# its genesis (scripts/ark-genesis.sh); on it, a hub and its operator serving
# the page from site/dist, a Brainfuck, a coins and a shielded machine, then Ark's verifier and factory (ark/, make -C ark
# up), and Ark built for Chrome and Firefox. Load ark/packages/ark/.output/
# chrome-mv3 unpacked, give it the node http://127.0.0.1:$(ARK_CHAIN_PORT),
# fund its relay head (make ark-fund TO=...), and open the page: it finds Ark
# by EIP-6963, and the vault posts to machines' vaults as any wallet does.
# ---------------------------------------------------------------------------

ARK_CHAIN ?= pcs-ark
ARK_CHAIN_PORT ?= 18571
ARK_PAGE_PORT ?= 18572
ARK_DATA ?= artifacts/hubop-ark
ARK_INSTANCE = HUB_CHAIN=$(ARK_CHAIN) HUB_CHAIN_PORT=$(ARK_CHAIN_PORT) HUB_PAGE_PORT=$(ARK_PAGE_PORT) \
	HUB_DATA=$(ARK_DATA) HUB_GENESIS=$(ARK_DATA)/genesis.json HUB_WEB=site/dist

.PHONY: ark-up
ark-up: site prover
	@mkdir -p $(ARK_DATA)
	@[ -f $(ARK_DATA)/genesis.json ] || sh scripts/ark-genesis.sh $(RETH_IMAGE) ark/contracts/test/vectors/entrypoint-v09.json $(ARK_DATA)/genesis.json
	@$(MAKE) --no-print-directory up $(ARK_INSTANCE)
	@[ -f $(ARK_DATA)/machines ] || { \
		$(MAKE) --no-print-directory machine $(ARK_INSTANCE) KIND=brainfuck NAME="Brainfuck" && \
		$(MAKE) --no-print-directory machine $(ARK_INSTANCE) KIND=coins NAME="Coins" && \
		$(MAKE) --no-print-directory machine $(ARK_INSTANCE) KIND=shielded NAME="Shielded" && \
		touch $(ARK_DATA)/machines; }
	@$(MAKE) --no-print-directory -C ark up LOCAL_CHAIN=$(ARK_CHAIN) LOCAL_PORT=$(ARK_CHAIN_PORT)
	@mkdir -p ark/packages/ark/public/prover
	@cp web/prover/*.js web/prover/pkg/*.wasm ark/packages/ark/public/prover/
	@$(MAKE) --no-print-directory -C ark ark ark-firefox
	@echo "Ark and the hub on $(ARK_CHAIN): node http://127.0.0.1:$(ARK_CHAIN_PORT), page http://127.0.0.1:$(ARK_PAGE_PORT)/"
	@echo "  Chrome: load ark/packages/ark/.output/chrome-mv3 unpacked. Firefox: ark/packages/ark/.output/firefox-mv2."

# Sends ETH (default 10) from the development mnemonic's third account to TO
# on the Ark instance's chain: a relay head, or a vault.
ARK_FUND ?= 10ether
.PHONY: ark-fund
ark-fund:
	@[ -n "$(TO)" ] || { echo "Error: make ark-fund TO=<address> [ARK_FUND=10ether]" >&2; exit 1; }
	@cast send "$(TO)" --value $(ARK_FUND) --rpc-url http://127.0.0.1:$(ARK_CHAIN_PORT) \
		--private-key "$$(cast wallet private-key "$(MNEMONIC)" 2)" >/dev/null && echo "Sent $(ARK_FUND) to $(TO)."

# Ark in Chromium on that instance (ark/tests/e2e/tests/hub.spec.ts): a page
# finds Ark by EIP-6963 and its vault posts to the Brainfuck machine's vault;
# then the operator's page itself, by its own Connect, operator box and Post.
# Ark's relay sends each, and the operator runs each from the vault.
.PHONY: test-ark-hub
test-ark-hub: ark-up
	@cd ark && ARK_HUB_PAGE=http://127.0.0.1:$(ARK_PAGE_PORT) ARK_LOCAL_RPC=http://127.0.0.1:$(ARK_CHAIN_PORT) \
		xvfb-run -a pnpm --filter @ark/e2e exec playwright test tests/hub.spec.ts

.PHONY: ark-down
ark-down:
	@$(MAKE) --no-print-directory down $(ARK_INSTANCE)

.PHONY: ark-clean
ark-clean:
	@$(MAKE) --no-print-directory clean $(ARK_INSTANCE)

.PHONY: help
help:
	@echo "PCS"
	@echo ""
	@echo "  init             Create .env from .env.example."
	@echo ""
	@echo "  up               Start the local preview: chain, hub, operator (detached), page."
	@echo "  run              The same, with the operator in this terminal."
	@echo "  peer             A second operator of an instance's hub, joined over the gossip network."
	@echo "  stop             Stop the operator. The chain keeps running."
	@echo "  down             Stop the operator and the chain. Their state is kept."
	@echo "  logs             Follow the operator's log."
	@echo "  status           What is running, and the hub deployed."
	@echo "  clean            Delete the instance: its chain, its messages, its proofs (the preview: CONFIRM=1)."
	@echo "  chain            Start the local chain alone."
	@echo "  hub              Deploy a hub on the local chain (with CreateX) if it has none for this build."
	@echo "  build            Build the operator and the contracts."
	@echo ""
	@echo "  shielded CMD=..  One shielded coins command (key, mint, send, balance, chain, respend, lift), in SHIELDED_DIR."
	@echo "  wallet CMD=..    A shielded machine's wallet on the running hub (key, mint, send, balance, status)."
	@echo "  wallet-image     Build the wallet's Docker image, for this computer (no Rust needed)."
	@echo "  wallet-docker CMD=..  The wallet in that image, on the public network (PUBLIC_OPERATOR)."
	@echo "  shielded-tour    Shielded coins from nothing: wallets, mints, transfers, a refused re-spend, the chain, a lift."
	@echo "  hub-session      Five machines of three apps, shielded coins among them, settled on a throwaway chain (PROVE=1 reproves)."
	@echo "  test-shielded    The shielded coins tests."
	@echo ""
	@echo "  ark-up           Ark and the hub on one chain: hub, operator and page, Ark's contracts, Ark for Chrome and Firefox."
	@echo "  ark-fund TO=..   Send ETH on that chain to a relay head or a vault (ARK_FUND, default 10ether)."
	@echo "  test-ark-hub     Ark in Chromium on that instance: the page connects to it and its vault posts to a machine."
	@echo "  ark-down         Stop that instance; ark-clean deletes it."
	@echo ""
	@echo "  wasm             Build the page's WebAssembly module."
	@echo "  prover           Build the client's prover for WebAssembly into web/prover/pkg."
	@echo "  spend-bench      Check the prover's loader and time the spend proof in a headless browser (SPEND_BROWSER, SPEND_THREADS, SPEND_PROOFS, SPEND_PLAIN)."
	@echo "  site             Build the page into SITE_OUT (default site/dist)."
	@echo "  publish-site     Replace the page the local operator serves with that build."
	@echo "  static-local OUT=dir  The local hub's page as a folder for a static host."
	@echo ""
	@echo "  salts            Mine new CreateX salts (all, or SALTS=\"HUB ...\")."
	@echo "  deploy-plan      Work out a hub deployment's cost on L1_RPC. Sends nothing."
	@echo "  deploy-hub       Deploy the verifier and a hub on L1_RPC; verify them if ETHERSCAN_API_KEY is set."
	@echo "  verify-hub       Verify the verifier, its stages and the hub on Etherscan."
	@echo "  deploy-ark       Deploy Ark's verifier and vault factory on L1_RPC; verify them if ETHERSCAN_API_KEY is set."
	@echo "  verify-ark       Verify Ark's contracts on Etherscan."
	@echo "  deploy-machines  Create Brainfuck, Coins and Shielded on that hub, if it has none; verify their vaults."
	@echo "  verify-machines  Verify the machines' vaults on Etherscan."
	@echo "  deploy-all       deploy-ark, deploy-hub, then deploy-machines: everything a fresh chain needs."
	@echo "  info             The hub recorded for L1_RPC's chain."
	@echo "  operator         Run an operator for that hub on this machine."
	@echo "  static OUT=dir   That hub's page as a folder for a static host."
	@echo "  ipfs             That hub's page, added to IPFS and pinned; prints its CID and ENS contenthash."
	@echo ""
	@echo "  image            Build the operator's Docker image."
	@echo "  verify-image     Check the image proves this tree's join, and how fast."
	@echo "  run-image        Run the image on this machine for that hub."
	@echo "  deploy-operator  Build, check and send the image; start it on the droplet behind Caddy."
	@echo "  push-operator    Send the image to the droplet."
	@echo "  setup-operator   Send the droplet its Compose file, Caddyfile and settings."
	@echo "  logs-operator    Follow the droplet's logs (SVC=operator or SVC=caddy)."
	@echo "  status-operator  What runs on the droplet."
	@echo "  stop-operator    Stop the operator on the droplet."
	@echo "  droplet-ready    Check the droplet: SSH, Docker, the CPU's instructions, memory."
	@echo ""
	@echo "  test             The Rust and contract tests."
	@echo "  test-operator    An instance of its own, driven as a page with a wallet would."
	@echo "  test-shielded-operator  A shielded machine on an instance of its own, driven by its wallet."
	@echo "  help             Show this help message."
	@echo ""
	@echo "Local workflow:"
	@echo "  make up            # Chain, hub and operator; the page at http://127.0.0.1:$(HUB_PAGE_PORT)/."
	@echo "  make machine KIND=coins NAME=Coins   # Create a machine on the hub."
	@echo "  make machine KIND=shielded NAME=Shielded   # A shielded coins machine; then: make wallet CMD=\"key alice\"."
	@echo "  make site          # Build the page from site/."
	@echo "  make publish-site  # Put that build on the page the operator serves."
	@echo ""
	@echo "Public chain workflow:"
	@echo "  make init          # Then set in .env: L1_RPC, ADMIN_PRIVATE_KEY,"
	@echo "                     #   DROPLET, OPERATOR_DOMAIN."
	@echo "  make salts         # New CreateX salts, and so new addresses."
	@echo "  make deploy-plan   # What the deployment costs. Sends nothing."
	@echo "  make deploy-hub    # Deploy the verifier and an empty hub."
	@echo "  make deploy-machine KIND=coins NAME=Coins   # Create a machine on it."
	@echo "  make deploy-operator   # The operator, on the droplet, behind TLS."
	@echo "  make ipfs              # The page on IPFS: its CID and ENS contenthash."
	@echo ""
	@echo "Configuration:"
	@echo "  Variables are loaded from .env.maintainer, then .env."
	@echo "  Override them on the command line, such as:"
	@echo "    HUB_CHAIN, HUB_CHAIN_PORT, HUB_PAGE_PORT, HUB_DATA  - a second local instance."
	@echo "    HUB_WEB       - the folder the local operator serves (default $(SITE_LIVE))."
	@echo "    SALT_ZEROS    - zero bytes a mined address starts with (default 4)."
