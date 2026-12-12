#!/bin/sh
# ark-genesis.sh <reth image> <entrypoint json> <out>: the chain specification `make ark-up` starts its chain from.
# It is reth's development chain (chain 1337, the development mnemonic's twenty accounts funded, every fork through
# Osaka at genesis) with the ERC-4337 EntryPoint v0.9 and its SenderCreator at their canonical addresses, the code
# Ark's own local chain puts there with anvil_setCode. reth has no such call, so the code is in the genesis.
set -eu
image=$1 entrypoint=$2 out=$3
dump=$(docker run --rm "$image" dump-genesis --chain dev 2>/dev/null | sed -n '/^{/,$p')
echo "$dump" | jq --slurpfile ep "$entrypoint" '
  .config = {
    chainId: 1337, homesteadBlock: 0, eip150Block: 0, eip155Block: 0, eip158Block: 0, byzantiumBlock: 0,
    constantinopleBlock: 0, petersburgBlock: 0, istanbulBlock: 0, muirGlacierBlock: 0, berlinBlock: 0,
    londonBlock: 0, arrowGlacierBlock: 0, grayGlacierBlock: 0, mergeNetsplitBlock: 0,
    terminalTotalDifficulty: 0, terminalTotalDifficultyPassed: true,
    shanghaiTime: 0, cancunTime: 0, pragueTime: 0, osakaTime: 0,
    depositContractAddress: "0x0000000000000000000000000000000000000000",
    blobSchedule: {
      cancun: {target: 3, max: 6, baseFeeUpdateFraction: 3338477},
      prague: {target: 6, max: 9, baseFeeUpdateFraction: 5007716},
      osaka: {target: 6, max: 9, baseFeeUpdateFraction: 5007716}
    }
  }
  | .alloc[$ep[0].entryPoint] = {balance: "0x0", code: $ep[0].entryPointCode}
  | .alloc[$ep[0].senderCreator] = {balance: "0x0", code: $ep[0].senderCreatorCode}
  | .baseFeePerGas = "0x3b9aca00" | .excessBlobGas = "0x0" | .blobGasUsed = "0x0"' > "$out"
