<!-- The chain, then how things stand on the hub, or how far along a machine's messages are, in one line. Until the chain
     is read what it will say is skeleton, each part in the box it will fill: `chips` stand for a machine's. -->
<script lang="ts">
  import { noOperator, setOperator } from '../lib/cog';
  import { connection } from '../lib/connect.svelte';
  import { number } from '../lib/format';
  import { link } from '../lib/link.svelte';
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
  // The operator, beside the chain: the one place the page says whether it has one. Asking the wallet which, or reaching
  // the one chosen, is skeleton; a page not yet connected has none. Its link is always laid out, shown only when it acts.
  const opReading = $derived(session.connected && (!connection.checked || link.phase === 'connecting'));
  const opWhy = $derived(
    link.phase === 'open' ? 'Connected to the operator at ' + link.at
    : link.phase === 'away' ? (link.problem ?? 'The operator does not answer.') + ' Nothing can be posted or settled until an operator answers.'
    : (connection.problem ? connection.problem.replace(/\.$/, '') + '. ' : '') + 'Nothing can be posted or settled without an operator.');
  const opCanSet = $derived(session.connected && !opReading && noOperator());
</script>

<div class="status">
  <span class="chain" id="chain" title={away ?? 'In step with the chain, read ' + (reads.from === 'url' ? 'through your RPC URL' : 'through your wallet') + ', at block ' + number(hub.head)}>
    <span class="dot {reading ? '' : good ? 'ok' : 'bad'}"></span>{#if reading}<Skeleton chars={14} />{:else}<span class="said">{good ? 'Connected.' : 'Not connected.'}</span>{/if}
  </span>
  <span class="chain operator" id="operator" title={opReading ? '' : opWhy}>
    <span class="dot {opReading ? '' : link.phase === 'open' ? 'ok' : 'bad'}"></span>{#if opReading}<Skeleton chars={23} />{:else}<span class="said">{link.phase === 'open' ? 'Operator connected.' : link.phase === 'away' ? 'Operator not answering.' : 'No operator.'}</span>{/if}<button type="button" class="link" class:off={!opCanSet} tabindex={opCanSet ? 0 : -1} onclick={setOperator}>Set Operator</button>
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
