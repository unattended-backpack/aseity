<!-- What is wrong, if anything is. -->
<script lang="ts">
  import { number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { link } from '../lib/link.svelte';
  import { reads } from '../lib/reads.svelte';
  import { route } from '../lib/route.svelte';
  import type { Machine } from '../lib/survey';

  let { machine }: { machine: Machine | null } = $props();

  const alarms = $derived([
    hub.op?.alarm,
    hub.op?.chain.error ? 'The operator cannot read the chain: ' + hub.op.chain.error : null,
    hub.ethereumTrouble && !hub.trouble && hub.state?.settlements.length
      ? 'The chain does not say which of its blocks are safe or finalized, so what has settled shows as landed: ' + hub.ethereumTrouble : null,
    hub.trouble && !(reads.from === 'wallet' && !hub.state) ? 'The chain cannot be read: ' + hub.trouble + (hub.state ? '. What is shown is as of block ' + number(hub.head) + '.' : '') : null,
    ...(machine ? [machine] : route.machine === null ? (hub.model?.machines ?? []) : []).flatMap((m) =>
      [m.alarm, m.prover?.broken ? 'the prover stopped: ' + m.prover.broken : null].filter(Boolean).map((words) => 'Machine ' + m.index + ': ' + words)),
  ].filter((words) => !!words));
  // What cannot be done from here now, and what would let it.
  const notice = $derived(
    !hub.state || hub.op || !link.chosen || link.phase === 'connecting' ? null
    : (link.problem ?? 'The operator does not answer.') + ' What is shown is read from the chain alone, and nothing can be settled until an operator answers.');
</script>

<div id="alarm">
  {#each alarms as words}<div class="alarm">{words}</div>{/each}
  {#if notice}<div class="notice">{notice}</div>{/if}
</div>
