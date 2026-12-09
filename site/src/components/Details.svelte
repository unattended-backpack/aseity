<!-- What a machine is on the chain, each value with what it is for. -->
<script lang="ts">
  import { number, plural, seconds } from '../lib/format';
  import type { Machine } from '../lib/survey';

  let { machine: m }: { machine: Machine } = $props();

  interface Row {
    label: string;
    value: string;
    words?: string;
  }
  const rows = $derived.by(() => {
    const unit = m.app.unit;
    const out: Row[] = [
      { label: 'Type', value: m.id, words: (m.kind ? m.name + '. ' : '') + 'The hash of the program that proves this machine: the hub takes no proof of another.' },
      { label: 'Created', value: 'Block ' + number(m.created.block), words: m.created.tx },
    ];
    if (m.prover && m.kind) {
      out.push({
        label: 'Prover',
        value: m.prover.broken ? 'Stopped: ' + m.prover.broken : 'Proven to ' + unit(m.prover.proven) + (m.prover.held === null ? '' : ', with ' + plural(m.prover.held, 'proof') + ' waiting to settle'),
        words: m.prover.leaves ? plural(m.prover.leaves, 'leaf', 'leaves') + ' proven by this operator since it started, in ' + seconds(m.prover.seconds) + '.' : undefined,
      });
    }
    out.push({
      label: 'Settled configuration',
      value: m.settled.configuration,
      words: "The machine's whole state, hashed, as far as the hub has verified it" + (m.settled.position === null ? '.' : ': after ' + unit(m.settled.position) + '.'),
    });
    if (m.tip) {
      out.push(
        {
          label: 'Configuration at the tip',
          value: m.tip.configuration,
          words: 'The same for every message posted, run in this page: after ' + unit(m.tip.position) + (m.tip.configuration === m.settled.configuration ? '. All of it is settled.' : '.'),
        },
        { label: 'Inbox', value: m.tip.inbox, words: 'Every message taken, hashed in order.' },
      );
    }
    out.push(
      { label: 'Genesis', value: m.genesis, words: 'The configuration it started from.' },
      { label: 'Domain', value: m.domain, words: "This chain, this hub and this machine's number, hashed: a proof or a signature made for another machine does nothing here." },
    );
    return out;
  });
</script>

<section class="folded">
  <details>
    <summary><h2>Details</h2></summary>
  <dl class="details">
    {#each rows as { label, value, words } (label)}
      <dt>{label}</dt>
      <dd>{value}{#if words}<p>{words}</p>{/if}</dd>
    {/each}
  </dl>
  </details>
</section>
