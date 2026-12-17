<!-- The chain, then how things stand on the hub, or how far along a machine's messages are, in one line. Until the chain
     is read what it will say is skeleton, each part in the box it will fill: `chips` stand for a machine's. -->
<script lang="ts">
  import { number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { reads } from '../lib/reads.svelte';
  import { rowsOf } from '../lib/rows.svelte';
  import { session } from '../lib/session.svelte';
  import type { Machine } from '../lib/survey';
  import Copy from './Copy.svelte';
  import Skeleton from './Skeleton.svelte';
  import SkChips from './loading/SkChips.svelte';
  import StatusChips from './StatusChips.svelte';

  let { machine, chips = 0 }: { machine: Machine | null; chips?: number } = $props();

  const cfg = $derived(hub.cfg);
  const away = $derived(hub.failed ? 'not loaded' : !reads.from ? 'not connected' : hub.trouble ? 'chain unreachable' : !hub.state ? (cfg ? 'reading the chain' : 'loading') : null);
  const good = $derived(reads.from !== null && hub.state !== null && !hub.trouble && !hub.failed);
  // Read, or about to be: the reader has connected and nothing has gone wrong yet.
  const reading = $derived(session.connected && !hub.state && !hub.trouble && !hub.failed);
</script>

<div class="status">
  <span class="chain" id="chain" title={away ?? 'In step with the chain, read ' + (reads.from === 'url' ? 'through your RPC URL' : 'through your wallet') + ', at block ' + number(hub.head)}>
    <span class="dot {reading ? '' : good ? 'ok' : 'bad'}"></span>{#if reading}<Skeleton chars={14} />{:else}<span class="said">{good ? 'Connected.' : 'Not connected.'}</span>{/if}
  </span>
  <span class="contents" id="pulse">
    {#if machine}
      <StatusChips heads={machine.heads} onpick={(index) => rowsOf('machine ' + machine.index).reveal(machine.rows, index)} />
    {:else if chips}
      <SkChips count={chips} />
    {/if}
  </span>
  <span class="hub" id="hub">
    {#if cfg}<span class="mono">{cfg.hub}</span><Copy value={cfg.hub} icon />{:else}<span class="mono"><Skeleton chars={42} /></span><span class="sk icon-sk"></span>{/if}
  </span>
</div>
