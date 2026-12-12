// The WebAssembly module (crates/replica-wasm): the replica, and the wallet's keys and signatures. `make wasm` builds
// it into web/pkg, and the site's build takes it from there.
import init from '../../../web/pkg/replica.js';
export { Replica, hollowCommitment, mintMessage, pinCalldata, postCalldata, privateCommitment, publicKey, selftest, transferMessage } from '../../../web/pkg/replica.js';

export const load = () => init();
