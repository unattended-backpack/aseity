<!-- The chain, then how things stand on the hub, or how far along a machine's messages are, in one line. Until the chain
     is read what it will say is skeleton, each part in the box it will fill: `chips` stand for a machine's. -->
<script lang="ts">
  import { noOperator, setNode, setOperator } from '../lib/cog';
  import { connection } from '../lib/connect.svelte';
  import { number } from '../lib/format';
  import { link } from '../lib/link.svelte';
  import { hub } from '../lib/hub.svelte';
  import { reads } from '../lib/reads.svelte';
  import { rowsOf } from '../lib/rows.svelte';
  import { session } from '../lib/session.svelte';
  import type { Machine } from '../lib/survey';
  import Skeleton from './Skeleton.svelte';
  import SkChips from './loading/SkChips.svelte';
  import StatusChips from './StatusChips.svelte';

  let { machine, chips = 0 }: { machine: Machine | null; chips?: number } = $props();

  // The node the page reads the chain through, chosen in the wallet: none until the reader connects or once it is
  // disconnected there; skeleton while the wallet is asked and while the chain is first read; its trouble said in the
  // tooltip. Its link opens the wallet, which asks for a node when it has none.
  const seen = $derived<'none' | 'reading' | 'ok' | 'away'>(
    !session.connected ? 'none'
    : !reads.from ? (connection.checked ? 'none' : 'reading')
    : hub.trouble || hub.failed ? 'away'
    : !hub.state ? 'reading'
    : 'ok');
  // A connected page says it has no node only once that has held a moment: between the wallet's answer and the node it
  // names, it would say so for an instant, and the line beside it would jump.
  let held = $state(false);
  $effect(() => {
    if (seen !== 'none' || !session.connected) return void (held = false);
    const timer = setTimeout(() => (held = true), 500);
    return () => clearTimeout(timer);
  });
  const node = $derived(seen === 'none' && session.connected && !held ? 'reading' : seen);
  const nodeWhy = $derived(
    node === 'ok' ? 'In step with the chain, read ' + (reads.from === 'url' ? 'through your RPC URL' : 'through your wallet') + ', at block ' + number(hub.head) + '.'
    : node === 'away' ? (hub.failed ?? hub.trouble ?? '').replace(/\.$/, '') + '.' + (hub.state ? ' What is shown is as of block ' + number(hub.head) + '.' : '')
    : node === 'none' ? 'Nothing is read from the chain without a node.' : '');
  const nodeCanSet = $derived(node === 'none' || node === 'away');
  // The operator, beside the chain: the one place the page says whether it has one. Asking the wallet which, or reaching
  // the one chosen, is skeleton; a page not yet connected has none. Its link is always laid out, shown only when it acts.
  const asking = $derived(session.connected && (!connection.checked || link.phase === 'connecting'));
  // As the node's: a connected page says it has no operator only once that has held a moment.
  let opHeld = $state(false);
  $effect(() => {
    if (asking || link.phase === 'open' || !session.connected) return void (opHeld = false);
    const timer = setTimeout(() => (opHeld = true), 500);
    return () => clearTimeout(timer);
  });
  const opReading = $derived(asking || (session.connected && link.phase !== 'open' && !opHeld));
  const opWhy = $derived(
    link.phase === 'open' ? 'Connected to the operator at ' + link.at
    : link.phase === 'away' ? (link.problem ?? 'The operator does not answer.') + ' Nothing can be posted or settled until an operator answers.'
    : (connection.problem ? connection.problem.replace(/\.$/, '') + '. ' : '') + 'Nothing can be posted or settled without an operator.');
  const opCanSet = $derived(!opReading && noOperator());
</script>

<div class="status">
  <span class="chain node" id="chain" title={nodeWhy}>
    <span class="dot {node === 'reading' ? '' : node === 'ok' ? 'ok' : 'bad'}"></span>{#if node === 'reading'}<Skeleton chars={15} />{:else if nodeCanSet}<button type="button" class="link said" id="set-node-status" onclick={setNode}>{node === 'away' ? 'Node not answering.' : 'No node.'}</button>{:else}<span class="said">{node === 'ok' ? 'Node connected.' : node === 'away' ? 'Node not answering.' : 'No node.'}</span>{/if}
  </span>
  <span class="chain operator" id="operator" title={opReading ? '' : opWhy}>
    <span class="dot {opReading ? '' : link.phase === 'open' ? 'ok' : 'bad'}"></span>{#if opReading}<Skeleton chars={19} />{:else if opCanSet}<button type="button" class="link said" id="set-operator" onclick={setOperator}>{link.phase === 'away' ? 'Operator not answering.' : 'No operator.'}</button>{:else}<span class="said">{link.phase === 'open' ? 'Operator connected.' : link.phase === 'away' ? 'Operator not answering.' : 'No operator.'}</span>{/if}
  </span>
  <span class="contents" id="pulse">
    {#if machine}
      <StatusChips heads={machine.heads} onpick={(index) => rowsOf('machine ' + machine.index).reveal(machine.rows, index)} />
    {:else if chips}
      <SkChips count={chips} />
    {/if}
  </span>
</div>
