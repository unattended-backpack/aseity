<!-- The chain, then how things stand on the hub, or how far along a machine's messages are, in one line. -->
<script lang="ts">
  import { number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { reads } from '../lib/reads.svelte';
  import { rowsOf } from '../lib/rows.svelte';
  import type { Machine } from '../lib/survey';
  import Copy from './Copy.svelte';
  import StatusChips from './StatusChips.svelte';

  let { machine }: { machine: Machine | null } = $props();

  const cfg = $derived(hub.cfg);
  const away = $derived(hub.failed ? 'not loaded' : !reads.from ? 'not connected' : hub.trouble ? 'chain unreachable' : !hub.state ? (cfg ? 'reading the chain' : 'loading') : null);
  const good = $derived(reads.from !== null && hub.state !== null && !hub.trouble && !hub.failed);
</script>

<div class="status">
  <span class="chain" id="chain" title={away ?? 'In step with the chain, read ' + (reads.from === 'url' ? 'through your RPC URL' : 'through your wallet') + ', at block ' + number(hub.head)}><span class="dot {good ? 'ok' : 'bad'}"></span>{good ? 'Connected.' : 'Not connected.'}</span>
  <span class="contents" id="pulse">
    {#if machine}
      <StatusChips heads={machine.heads} onpick={(index) => rowsOf('machine ' + machine.index).reveal(machine.messages, index)} />
    {/if}
  </span>
  {#if cfg}<span class="hub" id="hub"><span class="mono">{cfg.hub}</span><Copy value={cfg.hub} icon /></span>{/if}
</div>
