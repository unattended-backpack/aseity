# Posted batches: notes for colleagues

The shared doc for colleagues (https://claude.ai/artifact/3jHrFHjGezt98FFdW4i4ky) describes plan v4 as adopted. This
account can no longer reach it. What was built differs from it in these points, as of 2026-12-15 on branch `posted`.

- **The header is logged.** `postMessages(nonce, header cells, words)` logs the aggregate's header cells, and the hub
  keeps their hash; the L1 judge pins session 1's statement to them, never to the opener (build log item 21).
- **A stranger's batch lands from chain data alone.** An operator that never saw a batch's entries reads the upload
  and the entries back from calldata, rebuilds the aggregate, and lands it. The race checks it with a third operator.
- **Nothing expires (Tim, 2026-12-15).** Entries carry no expiry, markers no time, and the standard reads no clock.
  A wallet cancels a handed-over entry by spending the same tag or note first, as an Ethereum account replaces a
  transaction by its nonce. Shielded records an anchor at genesis and at each deposit as well as at each batch end,
  so no machine ever needs a batch to end before a spend (build log item 49).
- **No staged runs.** The hub keeps none. A shielded reveal is a posted entry of kind 2, proven by the payer's wallet,
  that claims the escrow entry of its commitment or is refused with a proven reason. Brainfuck and Coins keep commit
  and cancel through the vault with no reveal (build log item 46).
- **Optimistic anchoring is opt-in.** A wallet spends only notes a decided batch end holds unless told otherwise
  (decision 17; build log item 47).
