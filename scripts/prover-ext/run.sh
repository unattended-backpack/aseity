#!/bin/sh
# run.sh <threads> <port>: the client's prover inside a Chrome MV3 extension, in an offscreen document whose page is
# cross-origin isolated, so that the threaded build runs. Needs `make prover` first; copies the loader and both
# modules in (they are generated, and gitignored here).
cd "$(dirname "$0")"
cp ../../web/prover/prover.js ../../web/prover/dispatcher.js ../../web/prover/thread.js ../../web/prover/wasi.js ext/
cp ../../web/prover/pkg/*.wasm ext/
printf 'var PORT = %s, THREADS = %s;\n' $2 $1 > ext/config.js
node server.mjs ext $2 & srv=$!
P=$(mktemp -d)
chromium --headless=new --user-data-dir=$P --disable-extensions-except=$PWD/ext --load-extension=$PWD/ext about:blank >/dev/null 2>&1 & br=$!
wait $srv; kill $br 2>/dev/null; wait $br 2>/dev/null; sleep 1; rm -rf $P 2>/dev/null; true
