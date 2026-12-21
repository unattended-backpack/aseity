#!/usr/bin/env bash
# The relay chain's tests: every path a relay takes on chain, and every way a
# relay can stall, run against the project's own tooling on a fresh local
# chain of its own. Each check fails the run; nothing is judged by eye.
#
# `make test-relay` runs it. It starts the chain pqsa-test-relay on port 18555
# (TEST_RELAY_PORT), keeps its keys and seed under artifacts/test-relay, and
# stops the chain when it ends, unless KEEP_CHAIN=1.
#
# Stalls are made by switching the chain's automatic mining off: a sent
# transaction then stays pending, as one priced under the base fee stays in a
# node's pool, until a block is mined by hand.

set -euo pipefail
cd "$(dirname "$0")/.."

export FOUNDRY_DISABLE_NIGHTLY_WARNING=1
export LOCAL_CHAIN=pqsa-test-relay
export LOCAL_PORT=${TEST_RELAY_PORT:-18555}
export ETH_RPC_URL=http://127.0.0.1:$LOCAL_PORT
DIR=artifacts/test-relay
OUT=$DIR/out
MNEMONIC="test test test test test test test test test test test junk"
ENTRY_POINT=0x433709009B8330FDa32311DF1C2AFA402eD8D009
FUND=10000000000000000 # RELAY_FUND, 0.01 ether
PEND=$DIR/relay.seed.pending
RECIPIENT=$(cast wallet address --mnemonic "$MNEMONIC" --mnemonic-index 3)
DEV=$(cast wallet private-key "$MNEMONIC" 7)
PASSED=0

stop_chain () { [ "${KEEP_CHAIN:-}" = 1 ] || docker rm -f "$LOCAL_CHAIN" >/dev/null 2>&1 || true; }
trap stop_chain EXIT

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

fail () {
  echo "FAIL: $*" >&2
  if [ -n "${LAST:-}" ] && [ -f "$LAST" ]; then
    echo "--- $LAST ---" >&2; grep -vE 'Finished|Building|Compiling' "$LAST" | tail -15 >&2
  fi
  exit 1
}
eq () { [ "$1" = "$2" ] || fail "$3: expected $2, got $1"; }
gt () { python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) > int(sys.argv[2]) else 1)' "$1" "$2" || fail "$3: $1 is not above $2"; }
le () { python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) <= int(sys.argv[2]) else 1)' "$1" "$2" || fail "$3: $1 is above $2"; }
says () { grep -qE -- "$1" "$LAST" || fail "the output does not say /$1/"; }
silent_on () { ! grep -qE -- "$1" "$LAST" || fail "the output says /$1/"; }
no_pending () { [ ! -e "$PEND" ] || fail "$PEND remains: $(cat "$PEND")"; }
pass () { PASSED=$((PASSED + 1)); echo "  ok  $*"; }

# ---------------------------------------------------------------------------
# The tooling and the chain
# ---------------------------------------------------------------------------

m () { make --no-print-directory -s LOCAL=1 LOCAL_DIR=$DIR "$@"; }

# Runs a make goal into $OUT/<name>.out; sets RC and LAST.
run () {
  local name=$1; shift
  LAST=$OUT/$name.out
  if m "$@" > "$LAST" 2>&1; then RC=0; else RC=$?; fi
}
ok () { run "$@"; [ "$RC" = 0 ] || fail "$1 exited $RC"; }
refused () { run "$@"; [ "$RC" != 0 ] || fail "$1 succeeded, and should not have"; }

rpc () { cast rpc "$@" >/dev/null; }
mine () { rpc evm_mine; }
automine () { rpc evm_setAutomine "$1"; }
bal () { cast balance "$1"; }
nonce () { cast nonce "$1"; }
code () { cast codesize "$1"; }
set_bal () { rpc anvil_setBalance "$1" "$(cast to-hex "$2")"; }
direct_nonce () { cast call "$1" 'directNonce()(uint256)' | cut -d' ' -f1; }
ep_nonce () { cast call $ENTRY_POINT 'getNonce(address,uint192)(uint256)' "$1" 0 | cut -d' ' -f1; }
price () { echo $(( $(cast base-fee) * 9 / 8 + 100000000 )); }
pool () { cast rpc txpool_content | jq -r --arg a "${1,,}" '(.pending[$a] // {}) | to_entries[] | .value.hash'; }
receipt_status () { cast receipt --async "$1" --json 2>/dev/null | jq -r .status || echo none; }

account_of () { m address LOCAL_KEY="$1" | sed -n 's/^ *account \(0x[0-9a-fA-F]\{40\}\)$/\1/p'; }
head_ () { m relay-address | sed -n 's/^ *head \(0x[0-9a-fA-F]\{40\}\) .*/\1/p'; }
index_ () { m relay-address | sed -n 's/^ *head 0x[0-9a-fA-F]* (address \([0-9]*\) .*/\1/p'; }
next_ () { m relay-address | sed -n 's/^ *after it \(0x[0-9a-fA-F]\{40\}\) .*/\1/p'; }
key () { [ -f "$DIR/$1.key" ] || target/release/pqsa keygen "$DIR/$1.key" >/dev/null; echo "$DIR/$1.key"; }
fund () { cast send "$1" --value "$2" --private-key "$DEV" >/dev/null; }

# Runs a make goal in the background into $OUT/<name>.out. Once the pool holds
# a transaction from $2 other than $3, mines a block a second until the goal
# ends; sets RC and LAST.
rerun_mining () {
  local name=$1 from=$2 old=$3; shift 3
  LAST=$OUT/$name.out
  m "$@" > "$LAST" 2>&1 & local job=$!
  local h=
  for _ in $(seq 180); do
    h=$(pool "$from"); { [ -n "$h" ] && [ "$h" != "$old" ]; } && break
    kill -0 $job 2>/dev/null || break
    sleep 1
  done
  while kill -0 $job 2>/dev/null; do mine; sleep 1; done
  if wait $job; then RC=0; else RC=$?; fi
}

# Sends with mining off and a short wait, so that the transaction stalls.
stall () {
  local name=$1; shift
  automine false
  run "$name" "$@" RELAY_WAIT=6
  [ "$RC" != 0 ] || fail "$name landed, though nothing was mined"
  says 'has not landed after 6 seconds'
  [ -s "$PEND" ] || fail "$name left no record in $PEND"
}

# ---------------------------------------------------------------------------
echo "Starting a chain of its own and deploying ..."
docker rm -f "$LOCAL_CHAIN" >/dev/null 2>&1 || true
! cast chain-id >/dev/null 2>&1 || fail "something already answers on port $LOCAL_PORT; set TEST_RELAY_PORT to a free one"
rm -rf "$DIR"; mkdir -p -m 700 "$DIR"; mkdir -p "$OUT"
make --no-print-directory -s up > "$OUT/up.out" 2>&1 || { LAST=$OUT/up.out; fail "make up"; }

K1=$(key pq); VAULT=$(account_of "$K1")
fund "$VAULT" 20ether

echo "The relay chain, set up ..."
ok address0 relay-address
says 'head 0x[0-9a-fA-F]{40} \(address 0 of the chain\)'
says 'Send the head 0.01 Ether once'
pass "relay-address names the first head and asks for its fund"

echo "Creation, through the EntryPoint ..."
H=$(head_); NEXT=$(next_); R0=$(bal "$RECIPIENT")
ok create send TO="$RECIPIENT" VALUE=0.25
says '^Path: the EntryPoint, since the account is not deployed yet'
says "of ${VAULT,,} succeeded"
gt "$(code "$VAULT")" 0 "the vault's code"
eq "$(nonce "$H")" 2 "the head's nonce, the relay and its return transfer"
eq "$(bal "$H")" 0 "what the head kept after its return transfer"
eq "$(bal "$NEXT")" $FUND "the next head's fund"
eq "$(( $(bal "$RECIPIENT") - R0 ))" 250000000000000000 "what the recipient received"
eq "$(cat $DIR/relay.seed.index)" 1 "the index hint"
no_pending
pass "the first operation creates the account, funds the next head and empties the relay's"

echo "The direct path ..."
H=$(head_); NEXT=$(next_); R0=$(bal "$RECIPIENT"); P=$(price)
ok direct send TO="$RECIPIENT" VALUE=0.01
says '^Path: direct, from the relay chain to the vault'
eq "$(direct_nonce "$VAULT")" 1 "the vault's direct nonce"
eq "$(( $(bal "$RECIPIENT") - R0 ))" 10000000000000000 "what the recipient received"
eq "$(bal "$NEXT")" $FUND "the next head's fund"
le "$(bal "$H")" $((10000 * P)) "what the head kept"
eq "$(cast tx "$(sed -n 's/^ *transaction \(0x[0-9a-f]\{64\}\),.*/\1/p' "$LAST")" to | tr A-F a-f)" "${VAULT,,}" "the transaction's destination"
no_pending
pass "a send goes straight to the vault, funds the next head, and leaves only unused gas"

ok address1 relay-address
says "address $(index_) of the chain"
says "kept $(bal "$H") wei, its unused gas"
pass "relay-address reports what the last head kept"

echo "Funds ..."
H=$(head_); B=$(bal "$H")
set_bal "$H" 0
refused short-direct send TO="$RECIPIENT" VALUE=0.01
says 'Send it 0\.[0-9]+ more, from any wallet'
eq "$(nonce "$H")" 0 "the head's nonce after a refusal"
set_bal "$H" "$B"
pass "a direct call the head cannot pay for is refused with the shortfall, and nothing sent"

fund "$H" 12ether; V0=$(bal "$VAULT")
ok topup send TO="$RECIPIENT" VALUE=0.01
gt "$(bal "$VAULT")" "$(python3 -c "print($V0 + 11_900_000_000_000_000_000)")" "the vault after a 12 ether top-up"
pass "a top-up past 9.22 ether passes through the head to the vault"

PRIOR=$H; H=$(head_)
set_bal "$PRIOR" 10000000000000000000; V0=$(bal "$VAULT")
ok prior-big send TO="$RECIPIENT" VALUE=0.01
says 'returning what relay address [0-9]+ kept to the vault'
eq "$(bal "$PRIOR")" 0 "the prior address after its return"
gt "$(bal "$VAULT")" "$(python3 -c "print($V0 + 9_900_000_000_000_000_000)")" "the vault after the return"
pass "what the prior address holds, 10 ether here, returns to the vault before the next relay"

echo "A relay that reverted, and relay-sweep ..."
PRIOR=$(head_); ok pre-revert send TO="$RECIPIENT" VALUE=0.01
H=$(head_); set_bal "$PRIOR" $FUND; set_bal "$H" 0
ok after-revert send TO="$RECIPIENT" VALUE=0.01
says 'never funded the head; moving its balance to the head'
says 'the call succeeded'
eq "$(bal "$PRIOR")" 0 "the reverted head after the move"
pass "a head left unfunded by a reverted relay is funded from the reverted one's balance"

PRIOR=$H; set_bal "$PRIOR" 3000000000000000; V0=$(bal "$VAULT")
ok sweep relay-sweep
says 'swept [0-9]+ wei to'
eq "$(bal "$PRIOR")" 0 "the prior address after relay-sweep"
gt "$(bal "$VAULT")" "$V0" "the vault after relay-sweep"
ok sweep-again relay-sweep
says 'Nothing to move'
pass "relay-sweep returns what the prior address holds, and then finds nothing"

echo "Stalled direct relays ..."
H=$(head_); N0=$(direct_nonce "$VAULT")
stall stall-a send TO="$RECIPIENT" VALUE=0.01
OLD=$(pool "$H"); [ -n "$OLD" ] || fail "nothing pending from the head"
rerun_mining replace-a "$H" "$OLD" send TO="$RECIPIENT" VALUE=0.01
automine true
eq "$RC" 0 "the rerun's exit"
says 'still pending; this run replaces it'
says 'replacing 0x[0-9a-f]{40}.s earlier transaction at nonce 0'
eq "$(receipt_status "$OLD")" none "the stalled transaction's receipt"
eq "$(direct_nonce "$VAULT")" $((N0 + 1)) "the direct nonce"
no_pending
pass "a stalled direct relay is replaced at a higher price, and the call made once"

H=$(head_); N0=$(direct_nonce "$VAULT")
stall stall-b send TO="$RECIPIENT" VALUE=0.01
mine; automine true
refused landed-b send TO="$RECIPIENT" VALUE=0.01
says 'has landed and succeeded'
says 'This run sends nothing more'
eq "$(direct_nonce "$VAULT")" $((N0 + 1)) "the direct nonce"
no_pending
ok after-b send TO="$RECIPIENT" VALUE=0.01
eq "$(direct_nonce "$VAULT")" $((N0 + 2)) "the direct nonce after the next send"
pass "a stalled relay that lands before the rerun is reported, and the rerun sends nothing"

H=$(head_); N0=$(direct_nonce "$VAULT")
stall stall-c send TO="$RECIPIENT" VALUE=0.01
OLD=$(pool "$H"); RAW=$(cast tx "$OLD" --raw)
LAST=$OUT/race-c.out
m send TO="$RECIPIENT" VALUE=0.01 RELAY_WAIT=60 > "$LAST" 2>&1 & JOB=$!
for _ in $(seq 120); do NEW=$(pool "$H"); { [ -n "$NEW" ] && [ "$NEW" != "$OLD" ]; } && break; sleep 1; done
[ -n "$NEW" ] && [ "$NEW" != "$OLD" ] || fail "the rerun sent no replacement"
rpc anvil_dropTransaction "$NEW"
printf '%s' "$RAW" | jq -R '{jsonrpc: "2.0", id: 1, method: "eth_sendRawTransaction", params: [.]}' \
  | curl -sS -H 'content-type: application/json' --data-binary @- "$ETH_RPC_URL" >/dev/null
mine
if wait $JOB; then RC=0; else RC=$?; fi
automine true
[ "$RC" != 0 ] || fail "the rerun claimed its own transaction landed"
says 'landed instead of this one, and succeeded'
eq "$(receipt_status "$OLD")" 0x1 "the original's receipt"
eq "$(direct_nonce "$VAULT")" $((N0 + 1)) "the direct nonce"
no_pending
pass "when the stalled original lands over its replacement, the rerun says so and makes no call"

H=$(head_); N0=$(direct_nonce "$VAULT")
stall stall-f send TO="$RECIPIENT" VALUE=0.01
rpc anvil_dropTransaction "$(pool "$H")"; automine true
ok dropped-f send TO="$RECIPIENT" VALUE=0.01
says 'is not pending here; this run sends afresh'
says 'replacing'
eq "$(direct_nonce "$VAULT")" $((N0 + 1)) "the direct nonce"
no_pending
pass "a stalled relay the pool dropped is sent afresh, priced to replace it anywhere it lingers"

echo "Stalled EntryPoint relays and return transfers ..."
K3=$(key pq3); A3=$(account_of "$K3"); fund "$A3" 0.5ether; H=$(head_)
stall stall-d send LOCAL_KEY="$K3" TO="$RECIPIENT" VALUE=0.01
OLD=$(pool "$H")
rerun_mining replace-d "$H" "$OLD" send LOCAL_KEY="$K3" TO="$RECIPIENT" VALUE=0.01
automine true
eq "$RC" 0 "the rerun's exit"
says 'replacing'
says "of ${A3,,} succeeded"
gt "$(code "$A3")" 0 "the created account's code"
eq "$(ep_nonce "$A3")" 1 "the account's EntryPoint nonce"
eq "$(bal "$H")" 0 "what the relay's head kept"
no_pending
pass "a stalled relay creating an account is replaced, and the account created once"

K4=$(key pq4); A4=$(account_of "$K4"); fund "$A4" 0.5ether; H=$(head_)
stall stall-g send LOCAL_KEY="$K4" TO="$RECIPIENT" VALUE=0.01
mine; automine true
gt "$(bal "$H")" 0 "what the landed relay's head holds before the rerun"
V0=$(bal "$A4")
refused landed-g send LOCAL_KEY="$K4" TO="$RECIPIENT" VALUE=0.01
says 'The EntryPoint relay an earlier run left waiting, 0x[0-9a-f]{64}, has landed and succeeded'
says "of ${A4,,} succeeded"
says 'This run sends nothing more'
eq "$(bal "$H")" 0 "the landed relay's head after the rerun"
gt "$(bal "$A4")" "$V0" "the vault after the rerun"
eq "$(ep_nonce "$A4")" 1 "the account's EntryPoint nonce"
no_pending
pass "a stalled EntryPoint relay that lands first is reported, its head emptied, nothing more sent"

PRIOR=$(head_); ok pre-e send TO="$RECIPIENT" VALUE=0.01
set_bal "$PRIOR" 3000000000000000
stall stall-e relay-sweep
OLD=$(pool "$PRIOR")
rerun_mining replace-e "$PRIOR" "$OLD" relay-sweep
automine true
eq "$RC" 0 "the rerun's exit"
says 'replacing'
says 'swept [0-9]+ wei to'
eq "$(bal "$PRIOR")" 0 "the prior address"
no_pending
set_bal "$PRIOR" 3000000000000000
stall stall-e2 relay-sweep
mine; automine true
ok landed-e relay-sweep
says 'the transfer an earlier run left waiting, 0x[0-9a-f]{64}, has landed and succeeded'
says 'Nothing to move'
no_pending
pass "a stalled return transfer is replaced, or reported once it lands"

echo "Relays of other holders' operations ..."
K2=$(key pq2); A2=$(account_of "$K2"); fund "$A2" 1ether
signed () { m send SUBMIT=0 "$@" | sed -n 's/^Signed operation \(.*\.json\)$/\1/p'; }
O1=$(signed TO="$RECIPIENT" VALUE=0.01); O2=$(signed LOCAL_KEY="$K2" TO="$RECIPIENT" VALUE=0.01)
[ -n "$O1" ] && [ -n "$O2" ] || fail "an operation was not signed"
H=$(head_); NEXT=$(next_)
ok batch relay OPS="$O1 $O2"
says "of ${VAULT,,} succeeded"
says "of ${A2,,} succeeded"
eq "$(grep -c ' succeeded$' "$LAST")" 3 "the operations that succeeded, the vault's funding one included"
eq "$(bal "$H")" 0 "what the relay's head kept"
eq "$(bal "$NEXT")" $FUND "the next head's fund"
pass "one relay carries two holders' operations and the vault's funding operation"

K5=$(key pq5); A5=$(account_of "$K5"); fund "$A5" 0.5ether; H=$(head_); B=$(bal "$H")
set_bal "$H" 1000000000000
# At 10 gwei of base fee even the lowest fee the relay would try costs more than the head holds; on a quiet chain the
# base fee decays until 0.000001 ether is enough for a relay at its floor.
rpc anvil_setNextBlockBaseFeePerGas "$(cast to-hex 10000000000)"; mine
refused short-ep send LOCAL_KEY="$K5" TO="$RECIPIENT" VALUE=0.01
says 'this relay needs 0\.[0-9]+ Ether up front'
says 'Send it 0\.[0-9]+ more, from any wallet'
eq "$(nonce "$H")" 0 "the head's nonce after a refusal"
set_bal "$H" "$B"
pass "an EntryPoint relay the head cannot pay for is refused with the shortfall, and nothing sent"

echo "A batch past 128 KiB of calldata: twelve accounts created in one relay ..."
OPS=
for i in $(seq 12); do
  k=$(key "batch$i"); fund "$(account_of "$k")" 0.1ether
  o=$(signed LOCAL_KEY="$k" TO="$RECIPIENT" VALUE=0.001); [ -n "$o" ] || fail "batch operation $i was not signed"
  OPS="$OPS $o"
done
H=$(head_); fund "$H" 0.2ether
ok big-batch relay OPS="$OPS"
eq "$(grep -c ' succeeded$' "$LAST")" 13 "the operations that succeeded"
eq "$(bal "$H")" 0 "what the relay's head kept"
pass "twelve creations and the funding operation, in one transaction"

echo "A fixed submitter, outside the relay chain ..."
K6=$(key pq6); A6=$(account_of "$K6"); fund "$A6" 0.5ether
ok fixed-create send LOCAL_KEY="$K6" RELAY_SEED_FILE= TO="$RECIPIENT" VALUE=0.01
says '^Path: the EntryPoint\.$'
says "of ${A6,,} succeeded"
ok fixed-send send LOCAL_KEY="$K6" RELAY_SEED_FILE= TO="$RECIPIENT" VALUE=0.01
eq "$(ep_nonce "$A6")" 2 "the account's EntryPoint nonce"
pass "the EntryPoint path from a fixed submitter creates and moves an account"

echo "Rotation, by the direct path ..."
K1B=$(key pq1b); H=$(head_)
ok rotate rotate NEW_PQ_KEY="$K1B"
says '^Path: direct'
eq "$(bal "$H")" 0 "what the rotation's head kept (its calldata floor)"
N0=$(direct_nonce "$VAULT")
ok rotated-send send LOCAL_KEY="$K1B" PQ_ACCOUNT="$VAULT" TO="$RECIPIENT" VALUE=0.01
eq "$(direct_nonce "$VAULT")" $((N0 + 1)) "the direct nonce under the new key"
H=$(head_)
refused old-key send TO="$RECIPIENT" VALUE=0.01 PQ_ACCOUNT="$VAULT"
says 'would fail; nothing was sent'
eq "$(nonce "$H")" 0 "the head's nonce after the old key's refusal"
pass "a rotation leaves its head nothing; the new key moves the vault and the old is refused unsent"

echo "Without LOCAL=1, as on a public chain ..."
# The holder's own settings, as .env would give them, with this chain as the
# node: the seed made by make relay-seed, no development account to fund the
# first head, and the relay seed refused once others may read it.
NL=$DIR/public
mkdir -p -m 700 "$NL"
p () { make --no-print-directory -s L1_RPC="$ETH_RPC_URL" RELAY_SEED="$NL/relay.seed" PQ_KEY="$NL/pq.key" \
  PQ_ACCOUNT= RELAY_FUND=0.01 RELAY_TIP=100000000 RELAY_WAIT=300 "$@"; }
prun () { local name=$1; shift; LAST=$OUT/$name.out; if p "$@" > "$LAST" 2>&1; then RC=0; else RC=$?; fi; }
target/release/pqsa keygen "$NL/pq.key" >/dev/null
prun public-seed relay-seed; [ "$RC" = 0 ] || fail "relay-seed exited $RC"
eq "$(stat -c %a "$NL/relay.seed")" 600 "the seed's mode"
prun public-seed-again relay-seed; [ "$RC" != 0 ] || fail "relay-seed replaced a seed"
says 'exists; it is not replaced'
prun public-address relay-address; [ "$RC" = 0 ] || fail "relay-address exited $RC"
says 'Send the head 0.01 Ether once'
PH=$(sed -n 's/^ *head \(0x[0-9a-fA-F]\{40\}\) .*/\1/p' "$LAST")
PA=$(p address | sed -n 's/^ *account \(0x[0-9a-fA-F]\{40\}\)$/\1/p')
fund "$PA" 0.5ether
prun public-unfunded send TO="$RECIPIENT" VALUE=0.01; [ "$RC" != 0 ] || fail "a send from an unfunded head succeeded"
says 'holds nothing\. Send it 0\.01 Ether once'
eq "$(nonce "$PH")" 0 "the unfunded head's nonce"
fund "$PH" 0.01ether
prun public-create send TO="$RECIPIENT" VALUE=0.01; [ "$RC" = 0 ] || fail "public-create exited $RC"
says '^Path: the EntryPoint, since the account is not deployed yet'
eq "$(bal "$PH")" 0 "what the creating head kept"
prun public-direct send TO="$RECIPIENT" VALUE=0.01; [ "$RC" = 0 ] || fail "public-direct exited $RC"
says '^Path: direct, from the relay chain to the vault'
says 'the call succeeded'
chmod 644 "$NL/relay.seed"
prun public-readable send TO="$RECIPIENT" VALUE=0.01; [ "$RC" != 0 ] || fail "a world-readable seed was used"
says 'others may read .*relay\.seed; chmod 600 it'
chmod 600 "$NL/relay.seed"
[ ! -e "$NL/relay.seed.pending" ] || fail "$NL/relay.seed.pending remains"
pass "without LOCAL=1: a seed made private, the first head funded by hand, then creation and a direct send"

echo "All $PASSED relay checks passed."
