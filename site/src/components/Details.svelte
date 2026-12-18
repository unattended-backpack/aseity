<!-- What a machine is on the chain, the same for every kind, each value with what it is for. -->
<script lang="ts">
  import { escrow } from '../lib/escrow.svelte';
  import { etherExact, number, plural, seconds } from '../lib/format';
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
    const settled = m.messages.filter((e) => e.settled).length;
    const proven = m.heads.find((h) => h.name === 'proven')?.head ?? null;
    const pooled = m.pending?.entries?.length ?? 0;
    const held = escrow.of[m.index];
    const out: Row[] = [
      { label: 'Messages', value: plural(m.posted, 'message') + ' posted', words: number(settled) + ' of them settled on the hub.' },
      { label: 'Held in Escrow', value: held === undefined ? null : etherExact(held) + ' Ether', words: 'The Ether its vault holds: all the Ether posted to it and not yet paid out as an exit.' },
      { label: 'Vault', value: m.creator, words: 'The contract that created it: every message to it goes through this vault, which holds its Ether and pays its exits.' },
      { label: 'Program', value: m.id, words: (m.kind ? m.name + '. ' : '') + 'The hash of the program that proves this machine: the hub takes no proof of another.' },
      { label: 'Created', value: 'Block ' + number(m.created.block), words: m.created.tx },
    ];
    if (m.prover && m.kind) {
      out.push({
        label: 'Prover',
        value: m.prover.broken ? 'Stopped: ' + m.prover.broken : proven === null ? 'No message proven yet' : 'Proven through message ' + number(proven) + (m.prover.held === null ? '' : ', with ' + plural(m.prover.held, 'proof') + ' waiting to settle'),
        words: m.prover.leaves ? plural(m.prover.leaves, 'leaf', 'leaves') + ' proven by this operator since it started, in ' + seconds(m.prover.seconds) + '.' : undefined,
      });
    }
    out.push({
      label: 'Settled State',
      value: m.settled.configuration,
      words: "The machine's whole state, hashed, as far as the hub has verified it: after " + plural(settled, 'message') + '.',
    });
    if (m.tip) {
      out.push(
        {
          label: 'Pending State',
          value: m.tip.configuration,
          words: 'The same after every message posted, run in this page: after ' + plural(m.posted, 'message') + (pooled ? ', not counting ' + plural(pooled, 'pooled entry', 'pooled entries') : '') + (m.tip.configuration === m.settled.configuration ? '. All of it is settled.' : '.'),
        },
        { label: 'Inbox', value: m.tip.inbox, words: 'Every message taken, hashed in order.' },
      );
    }
    out.push(
      { label: 'Genesis', value: m.genesis, words: 'The state it started from.' },
      { label: 'Domain', value: m.domain, words: "This chain, this hub and this machine's number, hashed: a proof or a signature made for another machine does nothing here." },
    );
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
