# Ark

> By faith Noah, being warned of God of things not seen as yet, moved with fear, prepared an ark to the saving of his house.
>
> Hebrews 11:7

Ark is the wallet of the post-quantum smart account: a browser extension, for Chrome and Firefox, that holds a leanSPHINCS key, runs the holder's relay chain by itself, and presents the vault to applications as an ordinary Ethereum wallet. This file is the plan for building it. Work it milestone by milestone; each milestone ends in a gate, and the next does not start until the gate passes. A decision below that proves wrong at implementation time is changed here, in the open, and never silently.

## Decisions

1. **A browser extension, not a site, a PWA or a desktop app.** An application finds a wallet without the application's own cooperation only through a provider injected into its page (EIP-1193) and announced (EIP-6963), and only an extension can inject. An extension's code is also packaged, signed and versioned, where a site's code is served afresh on every visit by whoever controls the server. A desktop signer may come later, reached from the extension by native messaging; the extension stays the face applications see.

2. **No WalletConnect.** It is closed, locked down, and litigious. Ark reaches applications by injection alone.

3. **No shared relayer.** Every holder's extension runs that holder's own relay chain, exactly as `pqsa-relay` does: a seed, a head that has never sent, `RELAY_FUND` in each head, the direct path once the account exists and the EntryPoint before. We operate nothing that a holder's transactions pass through.

4. **Other wallets are not a goal.** Ark is the vault's interface and its provider. Persuading wallet vendors to adopt leanSPHINCS accounts is not part of this plan.

5. **The first audience is our colleagues on a testnet; the goal is everyone.** The first release is an unlisted build on Sepolia. Nothing in it is a shortcut that a public release must undo.

6. **One Rust core, shared by `pqsa-relay` and the extension.** The relay chain's decisions, the Ethereum encoding, the operation building and the keystore live in one crate with no I/O. The command line and the extension are two shells around it. We do not rewrite the relay chain in TypeScript.

7. **The core computes everything that is signed or shown.** The node is untrusted. It supplies state (nonces, balances, the base fee, code sizes, receipts) and estimates; the core computes every hash, address and calldata itself, from the chain id and the canonical addresses. An address shown to the holder is never one a node reported.

8. **Clear signing from the first release.** The extension builds every operation itself and decodes it into plain terms before the key signs: the recipient and the amount, a rotation and the new key, the payment to the next relay head, a contract call and its calldata. The key never signs a hash it did not compute from what the holder approved.

9. **Post-quantum encryption of the key at rest, and only symmetric.** The key and the relay seed are sealed with XChaCha20-Poly1305 under a 256-bit key derived from the password by Argon2id. No public-key cryptography takes part, so no quantum attack on public-key schemes applies; Grover's search leaves a 256-bit key some 128 bits of strength. The password, not the cipher, is the limit, and the onboarding says so. The parameters start at 256 MiB of memory and three passes (about half a second to unlock, measured in WebAssembly) and are stored beside the ciphertext, so that they can be raised without a migration.

10. **The worker is disposable; the relay is resumable; the holder sets every fee.** A browser stops an idle background worker within some 30 seconds, so a relay cannot wait in one call. Every transaction is recorded, with the time it was sent, before it is sent. An alarm and every opening of the popup resume the relay: they report what has landed and nothing more. The extension never raises a fee by itself. It shows what is pending, and the holder may choose to sign a stalled transaction again at a fee of the holder's choosing, which replaces it at the same nonce. `pqsa-relay` keeps its automatic replacement after `RELAY_WAIT`: it has no one to ask.

11. **One owner of relay state.** Only the background worker sends, under a lock; the popup and the provider ask it. `chrome.storage` has no transactions, and two senders at one nonce is the failure this design exists to prevent.

12. **Structure and tooling from Paraclete** (`~/mempool-extension`): WXT, pnpm, TypeScript, Vitest, a Rust core built by `wasm-pack`, Playwright for Chrome and its devtools-protocol harness for Firefox. Its libp2p, bridge and bundler parts are not carried over. As Paraclete, the Chrome build is MV3, with a service worker, and the Firefox build MV2, with a persistent background page; Firefox's background therefore never stops, and decision 10 matters on Chrome alone, though the code is written for both. The core's `.wasm` is a file of the package (`public/core_bg.wasm`), fetched by its extension URL.

13. **Sigil's look**, as the pcs site wears it (`~/ef/pcs/site/src/styles/site.css`): Geist Mono alone, Bone White by day and Madness Black by night, Sigil Red and Gold for what acts, square corners everywhere, one stylesheet and no styles in markup.

14. **The signer's build is untouched.** The root Cargo workspace and its lockfile, which the signer's image is built and verified from, gain nothing. The new crates live in a workspace of their own, as `relay/` does now.

## Layout

    PLAN.md                  this file
    package.json             the pnpm workspace's root: build, test, format
    pnpm-workspace.yaml
    tsconfig.base.json
    wallet/                  a Cargo workspace of its own (relay/ moves here)
      core/                  ark-core: encoding, relay decisions, operations, keystore; no I/O
      relay/                 pqsa-relay: the command line, ark-core over a blocking node client
      wasm/                  ark-wasm: ark-core and leanSPHINCS for the extension, by wasm-bindgen
    packages/ark/            the extension (WXT)
      src/entrypoints/       background, popup, approval window, content script, page provider
      src/lib/               the worker's relay runner, the keystore's storage, the provider's routing
      src/styles/ark.css     every style
    tests/e2e/               Playwright, Chrome and Firefox, on a local chain of their own

## Milestones

### M1: the shell (done)

The pnpm workspace, WXT and the extension's entry points, taken from Paraclete and renamed. `ark-wasm` exposes leanSPHINCS key generation, signing and verification; the worker loads it. A popup in Sigil's look shows that the core answers.

Gate: `make ark` builds `chrome-mv3` and Firefox. In each browser the worker generates a key from a fixed seed and signs a message, and both equal what `pqsa` produces for the same seed and message.

### M2: one core (done)

`relay/` became `wallet/relay`, and what it decides moved into `wallet/core` (`ark-core`). The node interface is asynchronous, so that the extension can serve it with `fetch`; the command line serves it with its blocking client. A record carries the time its transaction was sent. Sending and waiting are separate steps, so that a shell that cannot wait (the extension) sends, and finds what landed when it next looks. What happens to a transaction unlanded is the shell's choice: the command line replaces it automatically after `RELAY_WAIT`; the extension refuses to send another at its nonce, and replaces it only at a fee the holder chose (decision 10).

Gate: the unit tests (now 29, among them a holder never bid up by waking and a holder's chosen fee refused when too low to replace), and `make test-relay` unchanged, all pass.

### M3: forge's work, in the core (done)

What `make` asks of `Op.s.sol` for a holder's own vault is in `ark-core`: Solidity's ABI (`abi`); the account's address (the factory's CREATE2 of a Solady clone), its `initCode`, the operation and its EntryPoint v0.9 hash, `directDigest`, `messageDigest`, `rotationDigest`, and the calldata of `executeSigned`, `execute`, `executeBatch`, `rotate` and `handleOps` (`account`); and the wallet's send, composed of the relay's steps without waiting (`wallet`). The vectors are read from the deployed contracts themselves by `scripts/ark-vectors.sh`. `relay()`'s checks of other holders' operations stay in forge: Ark relays only its own vault's.

The wallet keeps the plan of each transaction it sends, so that a new fee needs no new leanSPHINCS signature. A vault's address is fixed by its first key and kept through every rotation; the key it answers to is read from the vault.

Gate: every vector matches; `make test-wallet` runs the core's wallet on the local chain, signing natively with leanSPHINCS: the vault created through the EntryPoint, a direct call, a rotation, a call under the new key (the old one refused), and a stall the holder resolves by signing again (a fee too low refused). The WebAssembly signer, byte-identical to the native one since M1, signs the same flow in M5's gate.

### M4: the keystore (done)

Onboarding makes a key and a relay seed, or imports a backup; the password seals both (decision 9). Argon2id runs in the page the password is typed into, never in the background: its 256 MiB of WebAssembly memory are never returned while a module lives, and a page's are freed when it closes. The background keeps the derived key, which seals the keystore again when a rotation adds a key, and the secrets, in session storage, with an automatic lock after thirty idle minutes (0 keeps them until the browser closes). While locked, the relay settles and reports; it does not sign, and so neither sweeps nor sends. The backup is the sealed keystore itself.

Gate: the keystore's unit tests (a wrong password, a changed byte, a lowered or out-of-bounds parameter, a stronger one that opens), and a backup exported in Chrome opening in Firefox to the same vault, whose rotated key then signs there.

### M5: the vault (done)

The popup: the vault's address and balance, receive, send, history, rotation, the relay head and what it holds, and how to fund it; settings for the node's URL, the chain and the lock; connected pages; the backup. Every send goes through the clear-signing view, which `ark-core`'s `clear` module writes from the calls. The worker runs every wallet operation under one lock; it creates the vault on the first send and takes the direct path after. The core keeps each transaction's plan before it sends it, so that one whose send went unanswered is still in the history, pending, and can be signed again. A transfer stalled behind the head blocks nothing but the head's own funding. A pending transaction is shown with its fee and can be signed again at a fee the holder types, no lower than the least a node takes as a replacement. A look at the chain each minute, and every few seconds while the popup is open, settles what landed and returns what a used relay address kept to the vault.

Gate: in both browsers against the local chain, onboarding, creation, two direct sends, a rotation, a send under the new key, and one stall that nothing resolves until the holder signs it again (a fee below the least refused), with the chain's state checked at each step; the lock, and a wrong password refused; a send whose answer the node lost (a node in front of the chain cuts the connection) shown as pending, blocking the next, and signed again from the plan kept before it was sent; and in Chrome, the popup's own markup driven from onboarding to a send, the history, the settings and the lock.

### M6: the provider (done)

As planned, with these choices. Chrome runs the provider in the page's world from a content script; Firefox's MV2 has no such world, so its content script injects the same code. The page's origin is the browser's account of the port its requests come on. `eth_sendTransaction` answers with the relay transaction's hash; `wallet_sendCalls` answers with an id that follows every re-sign. Signatures for applications need the vault on chain (ERC-1271), and are refused before it is. EIP-712 hashing is in `ark-core`'s `typed` module, checked against forge's `vm.eip712HashTypedData`.

Gate: a test page in both browsers finds Ark by EIP-6963, is refused before it connects, connects, sends, batches two calls and follows them to their receipt, has a message and typed data signed whose ERC-1271 checks pass on chain, and is refused when the holder declines.

### M7: release to colleagues (in part)

`make ark-release` builds Chrome's zip, Firefox's, and Firefox's sources; the README opens with the verse. What remains is Tim's: signing the Firefox build as an unlisted add-on (it needs the AMO account's keys), deploying the contracts on Sepolia, and, if he wishes, adding Sepolia RPC URLs to `packages/ark/public/suggestions.json`. Ark connects to no node by default (as Sigil's pages do): the holder gives an RPC URL in a box, which Ark checks for the chain and its contracts before keeping it. The build is not yet byte-for-byte reproducible: the zips carry timestamps.

Gate: a colleague installs from the README alone, onboards, and sends on Sepolia.

## Open, and decided when reached

- The session's automatic lock defaults to thirty idle minutes, which the holder can change. Tim confirmed it (2026-12-11).
- Whether a top-up of the relay head is offered from the vault itself (a vault operation paying the head) or only from another wallet.
- What chains beyond Sepolia and the local chain Ark offers, and when.
