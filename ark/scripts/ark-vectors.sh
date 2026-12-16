#!/usr/bin/env bash
# Golden vectors for ark-core, read from the deployed contracts themselves: the
# factory's account address, the EntryPoint v0.9's operation hash, and an
# account's EIP-712 digests; and from forge, the hashes of typed data. Run against a local chain on which
# `make demo` (or `make local-up`) deployed the contracts, with a deployed
# account; writes wallet/core/tests/vectors.json and typed.json.
#
#   scripts/ark-vectors.sh http://127.0.0.1:18545 0x<deployed account>
set -euo pipefail
cd "$(dirname "$0")/.."
export ETH_RPC_URL=$1 FOUNDRY_DISABLE_NIGHTLY_WARNING=1
ACCOUNT=$2
EP=0x433709009B8330FDa32311DF1C2AFA402eD8D009
FACTORY=0x000000000679e95F81F4a492806BE8A5877D2878
VERIFIER=0x0000000037C0099ec03Cb4C16968170062c90ad2
TO=0x90F79bf6EB2c4f870365E785982E1f101E93b906
NEXT=0x4D9401E9be3e06016B4B06FFF93d16f7410a193A

# A public key from a fixed secret, by the signer.
KEY=$(mktemp); trap 'rm -f "$KEY"' EXIT; chmod 600 "$KEY"; echo 0x$(printf '5e%.0s' {1..32}) > "$KEY"
PK=$(target/release/pqsa pubkey "$KEY")
SEED=0x${PK:2:40}$(printf '0%.0s' {1..24}); ROOT=0x${PK:42:40}$(printf '0%.0s' {1..24})
SENDER=$(cast call $FACTORY 'getAddress(address,bytes32,bytes32)(address)' $VERIFIER $SEED $ROOT)

INIT=$FACTORY$(cast calldata 'createAccount(address,bytes32,bytes32)' $VERIFIER $SEED $ROOT | cut -c3-)
INNER=$(cast calldata 'execute(address,uint256,bytes)' $TO 10000000000000000 0x)
CALLDATA=$(cast calldata 'executeBatch((address,uint256,bytes)[])' "[($SENDER,0,$INNER),($NEXT,10000000000000000,0x)]")
AGL=$(cast to-uint256 $(( (400000 << 64) )) | cut -c3-); AGL=0x$(printf '%032x%032x' 400000 300000)
FEES=0x$(printf '%032x%032x' 100000000 2100000000)
PVG=123456
OP="($SENDER,0,$INIT,$CALLDATA,$AGL,$PVG,$FEES,0x,0x)"
OPHASH=$(cast call $EP 'getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))(bytes32)' "$OP")
HANDLEOPS=$(cast calldata 'handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)' "[($SENDER,0,$INIT,$CALLDATA,$AGL,$PVG,$FEES,0x,0x0102)]" $ACCOUNT)

CALLS="[($TO,10000000000000000,0x),($ACCOUNT,0,0xdeadbeef),($NEXT,10000000000000000,0x)]"
DIRECT=$(cast call $ACCOUNT 'directDigest((address,uint256,bytes)[],uint256,address)(bytes32)' "$CALLS" 7 $NEXT)
SIGNED=$(cast calldata 'executeSigned((address,uint256,bytes)[],address,bytes)' "$CALLS" $NEXT 0x0a0b0c)
H=0x$(printf 'ab%.0s' {1..32})
MESSAGE=$(cast call $ACCOUNT 'messageDigest(bytes32)(bytes32)' $H)
ROTATION=$(cast call $ACCOUNT 'rotationDigest(address,bytes32,bytes32)(bytes32)' $VERIFIER $SEED $ROOT)
ROTATE=$(cast calldata 'rotate(address,bytes32,bytes32,bytes)' $VERIFIER $SEED $ROOT 0x0a0b0c)
DOMAIN=$(cast call $ACCOUNT 'domainSeparator()(bytes32)')

jq -n --arg chainId "$(cast chain-id)" --arg publicKey "$PK" --arg sender "$SENDER" --arg initCode "$INIT" \
  --arg callData "$CALLDATA" --arg inner "$INNER" --arg opHash "$OPHASH" --arg handleOps "$HANDLEOPS" \
  --arg account "$ACCOUNT" --arg direct "$DIRECT" --arg executeSigned "$SIGNED" --arg message "$MESSAGE" \
  --arg rotation "$ROTATION" --arg rotate "$ROTATE" --arg domain "$DOMAIN" \
  '{chainId: ($chainId | tonumber), publicKey: $publicKey, sender: $sender, initCode: $initCode, inner: $inner,
    callData: $callData, opHash: $opHash, handleOps: $handleOps, account: $account, directDigest: $direct,
    executeSigned: $executeSigned, messageDigest: $message, rotationDigest: $rotation, rotate: $rotate,
    domainSeparator: $domain}' > wallet/core/tests/vectors.json
cat wallet/core/tests/vectors.json | jq 'map_values(if type == "string" and (length > 80) then .[0:40] + "..." else . end)'

# EIP-712 typed data, hashed by forge (contracts/script/TypedDataVectors.s.sol).
CASES=wallet/core/tests/typed-cases.json
COUNT=$(jq length $CASES)
ENVS=(TYPED_COUNT=$COUNT)
for i in $(seq 0 $((COUNT - 1))); do ENVS+=("TYPED_DATA_$i=$(jq -c ".[$i].document" $CASES)"); done
HASHES=$(cd contracts && env "${ENVS[@]}" forge script script/TypedDataVectors.s.sol:TypedDataVectors 2>&1 | grep -oE '0x[0-9a-f]{64}')
jq --argjson hashes "$(echo "$HASHES" | jq -R . | jq -s .)" '[to_entries[] | .value + {hash: $hashes[.key]}]' $CASES \
  > wallet/core/tests/typed.json
jq -r '.[] | "\(.hash)  \(.name)"' wallet/core/tests/typed.json
