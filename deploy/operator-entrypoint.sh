#!/bin/sh
# The operator in its container. Its settings come from the environment:
#   ETH_RPC_URL        the node to ask (required)
#   HUB, HUB_BLOCK     the hub to serve, and the block it was deployed in (required)
#   CONFIRMATIONS      blocks to stay behind the chain's head (default 2)
#   POLL_MS            how often the chain is read (default 4000)
#   LOG_RANGE          blocks of logs asked for at once (default 2000)
#   WS_LISTEN          where pages ask (default 0.0.0.0:18591)
#   HTTP_LISTEN        its own state, for this container alone (default 127.0.0.1:18590)
set -eu

# The prover was built for a CPU with these instructions, and would stop at the first one this CPU lacks.
for flag in $OPERATOR_CPU_FLAGS; do
  grep -qw "$flag" /proc/cpuinfo || {
    echo "operator: this CPU has no $flag. This image's prover was built to use: $OPERATOR_CPU_FLAGS." >&2
    echo "operator: run it on a CPU that has them, or build the image for this one (OPERATOR_TARGET_CPU, OPERATOR_TARGET_FEATURES)." >&2
    exit 1
  }
done

: "${ETH_RPC_URL:?ETH_RPC_URL names the node to ask}"
: "${HUB:?HUB names the hub to serve}"
: "${HUB_BLOCK:?HUB_BLOCK names the block the hub was deployed in}"

exec huboperator --hub "$HUB" --from-block "$HUB_BLOCK" \
  --listen "${HTTP_LISTEN:-127.0.0.1:18590}" --ws "${WS_LISTEN:-0.0.0.0:18591}" \
  --data /pcs/artifacts/operator --contracts /pcs/contracts --web /pcs/web \
  --confirmations "${CONFIRMATIONS:-2}" --poll-ms "${POLL_MS:-4000}" --log-range "${LOG_RANGE:-2000}"
