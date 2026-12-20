<!-- What a machine is on the chain, the same for every kind, each value with what it is for. -->
<script lang="ts">
  import { escrow } from '../lib/escrow.svelte';
  import { etherExact, number } from '../lib/format';
  import type { Machine } from '../lib/survey';
  import Skeleton from './Skeleton.svelte';

  let { machine: m }: { machine: Machine } = $props();

  interface Row {
    label: string;
    /** None while it is read. */
    value: string | null;
    words?: string;
  }
  const rows = $derived.by(() => {
    const held = escrow.of[m.index];
    const out: Row[] = [
      { label: 'Program', value: m.id, words: "The hash of this machine's compiled leanVM program." },
      { label: 'Created', value: m.created.tx, words: 'Created in block ' + number(m.created.block) + '.' },
      { label: 'Escrow', value: m.creator, words: "The address of this machine's escrow contract for deposits and withdrawals." },
      { label: 'Balance', value: held === undefined ? null : etherExact(held) + ' Ether', words: "All Ether held in this machine's escrow." },
      { label: 'Genesis', value: m.genesis, words: "The machine's state at genesis." },
      { label: 'Domain', value: m.domain, words: 'The signature domain unique to this specific machine.' },
      { label: 'State', value: m.settled.configuration, words: "The machine's state as settled to Ethereum." },
    ];
    if (m.tip) {
      out.push(
        { label: 'Pending State', value: m.tip.configuration, words: "The machine's state including proofs not yet settled to Ethereum." },
        { label: 'Inbox', value: m.tip.inbox, words: 'The hash of all machine inbox messages from Ethereum.' },
        { label: 'Outbox', value: m.tip.outbox ?? null, words: 'The hash of all machine outbox messages to Ethereum.' },
      );
    } else if (m.settled.inbox) {
      // A machine this page does not run: the inbox the hub holds, as far as it has settled.
      out.push({ label: 'Inbox', value: m.settled.inbox, words: 'The hash of all machine inbox messages from Ethereum, as settled to Ethereum.' });
    }
    return out;
  });
</script>

<section class="folded machine-details">
  <details>
    <summary><h2>Details</h2></summary>
  <dl class="details">
    {#each rows as { label, value, words } (label)}
      <dt>{label}</dt>
      <dd>{#if value === null}<Skeleton chars={14} />{:else}{value}{/if}{#if words}<p>{words}</p>{/if}</dd>
    {/each}
  </dl>
  </details>
</section>
