// Posted entries (docs/posted-batches.md): a message with its credential's proof, handed to the operator, which pools
// it until a batch carries it; and the operator's pool posted as one batch from this page's account.
import { account } from './account.svelte';
import { link } from './link.svelte';
import { groupsOf } from './groups';
import type { Hex } from './types';

/** An entry and its credential's proof, as an operator's `entry` frame takes them. */
export interface EntryBody {
  entry: { machine: number; kind: number; pid: string; outputs: string; payload: string };
  proof: string;
}

/** Hand an entry to the operator: it answers with the entry's message word. */
export function handEntry(body: EntryBody): Promise<string> {
  return new Promise((done, fail) => {
    const stop = link.hear((f) => {
      if (f.type === 'entry') (stop(), done(String(f.word)));
      else if (f.type === 'error' && f.about === 'entry') (stop(), fail(new Error(String(f.message))));
    });
    setTimeout(() => (stop(), fail(new Error('the operator did not answer'))), 120_000);
    if (!link.say({ type: 'entry', entry: body.entry, proof: body.proof })) (stop(), fail(new Error('no operator is connected')));
  });
}

/**
 * Post the operator's pooled entries as one batch, from this page's account: the operator proves the aggregate and
 * answers `post-entries` with the transactions (the upload in parts, each entry, the close, the post), sent here in
 * order. Any account may post; one that posts its own entries needs no operator's account (the escape hatch).
 * Returns how many entries the batch carried.
 */
export async function postPool(progress: (text: string) => void): Promise<number> {
  const type = 'post-entries';
  const batch = await new Promise<{ entries: number; transactions: { to: Hex; data: Hex }[] }>((done, fail) => {
    const stop = link.hear((f) => {
      if (f.type === 'batch') (stop(), done(f as never));
      else if (f.type === 'error' && f.about === type) (stop(), fail(new Error(String(f.message))));
    });
    setTimeout(() => (stop(), fail(new Error('the operator did not answer'))), 600_000);
    if (!link.say({ type })) (stop(), fail(new Error('no operator is connected')));
  });
  // On one approval: the calls in as few transactions as each fits, in order (a wallet that sends EIP-5792 calls in
  // sequence, Ark's grouped). A wallet that does not takes them one by one.
  const groups = groupsOf(batch.transactions);
  progress(`Asking ${account.using?.name ?? 'the wallet'} to send the batch: ${batch.transactions.length} calls in ${groups.length} transactions`);
  const id = await account.sendCalls(batch.transactions, groups);
  if (id !== null) {
    for (;;) {
      const status = await account.callsStatus(id).catch(() => null);
      if (status) {
        const landed = status.receipts.filter((r) => Number(r.status) === 1).length;
        progress(`Sending the batch: ${landed} of its transactions landed`);
        if (status.status === 200) return batch.entries;
        if (status.status >= 400) throw new Error(status.error ?? 'the wallet stopped sending (EIP-5792 status ' + status.status + ')');
      }
      await new Promise((done) => setTimeout(done, 1500));
    }
  }
  let last: Hex | null = null;
  for (const [k, tx] of batch.transactions.entries()) {
    progress(`Sending the batch: transaction ${k + 1} of ${batch.transactions.length}`);
    last = await account.send(tx);
  }
  if (last) await account.mined(last, () => false);
  return batch.entries;
}
