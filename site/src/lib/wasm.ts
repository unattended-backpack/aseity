// The WebAssembly module (crates/replica-wasm): the replica, and the wallet's keys and signatures. `make wasm` builds
// it into web/pkg, and the site's build takes it from there.
import init from '../../../web/pkg/replica.js';
export { Replica, brainfuckMessage, commitMessage, mintMessage, pinCalldata, postCalldata, privateCommitment, publicKey, selftest, transferPayload, withdrawPayload, appendedCall } from '../../../web/pkg/replica.js';

export const load = () => init();
