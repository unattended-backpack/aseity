#!/bin/sh
# The operator in its container. Its settings come from the environment:
#   ETH_RPC_URL        the node to ask (required)
#   HUB, HUB_BLOCK     the hub to serve, and the block it was deployed in (required)
#   CONFIRMATIONS      blocks to stay behind the chain's head (default 2)
#   POLL_MS            how often the chain is read (default 4000)
#   LOG_RANGE          blocks of logs asked for at once (default 2000)
#   SEAL_MS            how often the pool is sealed into the runs (default 2000; 0 only when a settlement is asked)
#   WS_LISTEN          where pages ask (default 0.0.0.0:18591)
#   HTTP_LISTEN        its own server (default 127.0.0.1:18590; the Compose file opens it to Caddy, which
#                      passes on a wallet's /api/state and /api/submit alone)
#   P2P_PORT           the gossip network's port, TCP and UDP (default 18592; empty joins no network)
#   P2P_EXTERNAL       where peers reach it, as a multiaddr (/dns4/<domain>/tcp/<port>)
#   P2P_BOOTSTRAP      the peers it asks first, multiaddrs comma separated
#   PUBLIC_RPC         the node pages are told of, one a browser may ask (empty tells them of none)
#   PUBLIC_RPC_LOG_RANGE, PUBLIC_RPC_RATE  how pages ask it: blocks one eth_getLogs may span, requests a second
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

set -- --hub "$HUB" --from-block "$HUB_BLOCK" \
  --listen "${HTTP_LISTEN:-127.0.0.1:18590}" --ws "${WS_LISTEN:-0.0.0.0:18591}" \
  --data /pcs/artifacts/operator --contracts /pcs/contracts --web /pcs/web \
  --confirmations "${CONFIRMATIONS:-2}" --poll-ms "${POLL_MS:-4000}" --log-range "${LOG_RANGE:-2000}" \
  --seal-ms "${SEAL_MS:-2000}"
[ -z "${PUBLIC_RPC:-}" ] || set -- "$@" --public-rpc "$PUBLIC_RPC"
[ -z "${PUBLIC_RPC_LOG_RANGE:-}" ] || set -- "$@" --public-rpc-log-range "$PUBLIC_RPC_LOG_RANGE"
[ -z "${PUBLIC_RPC_RATE:-}" ] || set -- "$@" --public-rpc-rate "$PUBLIC_RPC_RATE"
port="${P2P_PORT-18592}"
if [ -n "$port" ]; then
  set -- "$@" --p2p "/ip4/0.0.0.0/tcp/$port,/ip4/0.0.0.0/udp/$port/quic-v1"
  [ -z "${P2P_EXTERNAL:-}" ] || set -- "$@" --p2p-external "$P2P_EXTERNAL"
  [ -z "${P2P_BOOTSTRAP:-}" ] || set -- "$@" --bootstrap "$P2P_BOOTSTRAP"
fi
exec huboperator "$@"
