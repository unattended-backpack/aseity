# Ark

> By faith Noah, being warned of God of things not seen as yet, moved with fear, prepared an ark to the saving of his house; by the which he condemned the world, and became heir of the righteousness which is by faith.
>
> Hebrews 11:7

Ark is the wallet of the [PQ Smart Account](../../README.md), as a browser extension for Chrome and Firefox. It holds a vault that answers only to a leanSPHINCS key, sends from it through its relay chain, and presents it to web pages as a wallet provider. Nothing in it rests on ECDSA but the relay chain's throwaway addresses, which hold a fixed sum and never anything of the vault's.

The quantum computer that breaks ECDSA is not here. The accounts it will empty are here now. Ark is for moving into one that it cannot touch, and living there.

## What It Does

- **Makes the vault.** A leanSPHINCS key and a relay seed, made in the browser and sealed under a password. The vault's address is the same on every chain Ark offers, before it exists on any.
- **Sends.** The first send creates the vault through the EntryPoint; every send after takes the direct path, `executeSigned`. Each is submitted by the head of the relay chain, an ordinary address used once, which the vault pays to fund the next. There is no bundler and no shared relayer: the holder's own chain submits, and the vault repays it.
- **Shows what it signs.** Every send passes through the clear-signing view: Ark's core reads the calls themselves (an ether transfer, a token transfer, an approval, a rotation) and says what they do. A call it cannot read is shown as one, with a warning. Nothing shown comes from the page that asked.
- **Never raises a fee by itself.** A transaction that has not landed stays pending, and nothing else is sent from its relay address until it lands or the holder signs it again at a fee they choose. A re-sign is the same calls under the same leanSPHINCS signature, at a new fee; the core refuses one too low for a node to take as a replacement, and names the least that would be.
- **Asks no node it was not given.** Ark ships with no node for any chain. Until its holder gives one an RPC URL, it reads nothing at all, and the vault shows a box for the URL in place of its balance. Ark uses a URL only once the node behind it answers from the chain set and holds Ark's contracts; Forget lets it go. A few URLs are suggested to copy into the box, and Ark asks none of them anything until one is put there.
- **Rotates.** A new key, made in the browser, signs its own adoption; the old key signs the rotation. The new key is sealed into the keystore before the rotation is sent, and the old one is kept, so that neither a crash nor a rotation that never lands loses the key the vault answers to. On each chain Ark signs with whichever key the vault answers to there.
- **Serves web pages.** An EIP-1193 provider, announced by EIP-6963, and set as `window.ethereum` only where no other wallet set one: `eth_requestAccounts`, `eth_sendTransaction`, `wallet_sendCalls` with `wallet_getCallsStatus` and `wallet_getCapabilities` (EIP-5792), `personal_sign` and `eth_signTypedData_v4` through the vault's ERC-1271 check, `wallet_switchEthereumChain`, and the read methods, passed to the node. Each page connects only with the holder's approval, and every send and signature opens Ark's approval window.

## Its Cryptography

The vault's authority is leanSPHINCS: hash-based, stateless, resting on Keccak-256 alone. Ark signs with the same Rust as the signer `pqsa`, compiled to WebAssembly, and its end-to-end tests check that its public keys and signatures match the signer's byte for byte.

The keystore is symmetric throughout. Argon2id stretches the password into a 256-bit key (256 MiB, three passes, one lane: about half a second), and XChaCha20-Poly1305 seals the secrets under it. Grover's search at best halves a key's strength; 128 bits remain. No public-key step is anywhere in it. The header, Argon2id's cost and salt, is the seal's associated data: a file whose parameters were changed does not open, and one asking for less than OWASP's floor or more than 2 GiB is refused before any work.

Argon2id runs in the page the password is typed into, never in the background, so that its 256 MiB are returned to the browser when that page closes. The background keeps the derived key and the unlocked secrets in session storage, which both browsers clear when they close, and locks them away after thirty idle minutes unless the holder sets otherwise.

Three things are classical, and we name them. The relay chain's addresses are ECDSA; each holds 0.01 ether for one transaction and is never used again. The link to the node is TLS, which a future quantum computer could read: it carries what the node sees anyway. And the node is trusted for what it reports, a balance or a receipt, but never for what Ark signs: every address, digest and calldata the key signs is computed by Ark's core from the chain id, the canonical addresses and the key.

## Installing

Build both from the repository's root; `make help` lists every goal.

```sh
make ark            # Chrome: packages/ark/.output/chrome-mv3
make ark-firefox    # Firefox: packages/ark/.output/firefox-mv2
make ark-release    # both as zips, with Firefox's sources
```

Chrome: open `chrome://extensions`, turn on developer mode, and load `packages/ark/.output/chrome-mv3` unpacked. Firefox: open `about:debugging`, choose This Firefox, and load `packages/ark/.output/firefox-mv2/manifest.json` as a temporary add-on; a signed unlisted build installs for good.

Building needs Rust (the toolchain the repository pins), `wasm-pack`, Node 22 and `pnpm`.

## First Use

1. Open Ark and make a vault with a password of at least twelve characters. It alone guards the keystore.
2. Give Ark an RPC URL in the box the vault shows, after choosing the chain in the settings if it is not Sepolia. The node sees every address the vault asks about: choose it as you would choose who reads your mail.
3. Export a backup. It is the keystore, sealed under the same password; keep the two apart. A rotation adds a key: export again after one.
4. Send the vault ether from any wallet or faucet; it need not exist yet. Send the relay chain's head, which Ark shows, 0.01 ether once; the vault funds every head after it.
5. Send. The first send creates the vault.

## Limits

- A signature for an application (`personal_sign`, `eth_signTypedData_v4`) is checked by the vault's ERC-1271, so the vault must exist on that chain first. Ark refuses before then rather than sign what nothing could check.
- `eth_sendTransaction` answers with the hash of the relay chain's transaction. If the holder signs it again at a higher fee, the hash a page holds may never land; `wallet_sendCalls` follows every re-sign, and pages should prefer it.
- On Firefox the provider is injected into the page as an inline script, which a page's strict Content Security Policy may block. Chrome runs it in the page's own world, which no page policy blocks.
- A vault cannot deploy a contract: Ark makes calls to addresses only.

## Development

```sh
make test-ark      # types, unit tests, the core's wallet on the local chain, and both browsers end to end
make test-wallet   # the core's wallet alone, on the local chain
```

The end-to-end tests run against the local chain `make up` deploys, in a real Chromium and a real Firefox under `xvfb`. In each browser they take a vault from onboarding through creation, two direct sends, a rotation and a stall resolved by the holder's re-sign; open Chrome's backup in Firefox to the same vault; drive the popup's own markup; and have a web page connect, send, batch two calls, sign a message and typed data whose ERC-1271 checks pass on chain, and be refused when the holder declines.

The extension is in [`src`](./src): the background in `background/` and `entrypoints/background.ts`, the popup and the approval window in `entrypoints/`, and the provider in `lib/inpage.ts` and `entrypoints/bridge.content.ts`. Its core is Rust, in [`wallet`](../../wallet): `ark-core` decides everything the relay chain and the vault do, and `ark-wasm` gives it to the extension. [`PLAN.md`](../../PLAN.md) records why it is built as it is.
