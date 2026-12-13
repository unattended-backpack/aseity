<!-- The page: its heading, how things stand, the ways between machines, and whichever view the address names. -->
<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { messageOf } from '../lib/format';
  import { account } from '../lib/account.svelte';
  import { hub } from '../lib/hub.svelte';
  import { link } from '../lib/link.svelte';
  import { proofs } from '../lib/proofs.svelte';
  import { reads } from '../lib/reads.svelte';
  import { route } from '../lib/route.svelte';
  import { settling } from '../lib/settling.svelte';
  import Account from './Account.svelte';
  import Confirm from './Confirm.svelte';
  import EmbeddedWallets from './EmbeddedWallets.svelte';
  import Alarms from './Alarms.svelte';
  import OperatorUrl from './OperatorUrl.svelte';
  import HubView from './HubView.svelte';
  import MachineView from './MachineView.svelte';
  import Rpc from './Rpc.svelte';
  import Settings from './Settings.svelte';
  import StatusBar from './StatusBar.svelte';
  import Theme from './Theme.svelte';

  const model = $derived(hub.model);
  const at = $derived(route.machine);
  const machine = $derived(at === null ? null : (model?.machines[at] ?? null));
  const title = $derived(at === null ? 'Aseity' : 'Machine ' + at + (machine ? ': ' + machine.name : ''));
  const about = $derived(at === null ? 'ontological execution' : machine?.app.about);

  // The page asks for a way to read the chain and for an operator, until it has both or the operator is skipped.
  const reading = $derived(reads.from === 'url' || (reads.from === 'wallet' ? !!hub.state || !hub.trouble : account.pending));
  const setup = $derived(!!hub.cfg && !(reading && (link.settled || link.skipped)));

  onMount(() => {
    void hub.start();
    void proofs.read();
  });
  // What was begun on the last visit, once the hub is known.
  $effect(() => {
    if (!hub.cfg) return;
    untrack(() => settling.restore());
  });
  // What the chain has said may end a settlement, and a proof's use.
  $effect(() => {
    void hub.state;
    untrack(() => settling.look());
  });
  $effect(() => {
    if (model) untrack(() => proofs.tidy(model));
  });

  // A fault in drawing shows at the top and goes to the console, and what failed is drawn again at the next turn.
  let drawing = $state<string | null>(null);
  let again: (() => void)[] = [];
  function failed(error: unknown, reset: () => void) {
    console.error(error);
    drawing = messageOf(error);
    again.push(reset);
  }
  $effect(() => {
    void hub.turn;
    const resets = again;
    again = [];
    if (resets.length) drawing = null;
    for (const reset of resets) reset();
  });
  const fault = $derived(hub.fault ?? drawing);
</script>

<svelte:head><title>{at === null ? 'Aseity' : title}</title></svelte:head>

<header class="top">
  <h1 id="title">{title}{#if about}<small>{about}</small>{/if}</h1>
  <div class="tools">
    <svelte:boundary onerror={failed}><Settings /></svelte:boundary>
    <Theme />
    <svelte:boundary onerror={failed}><Account /></svelte:boundary>
  </div>
</header>
<svelte:boundary onerror={failed}>
  <StatusBar {machine} />
  <Alarms {machine} />
</svelte:boundary>
<div id="fault">
  {#if hub.failed}<div class="alarm">The page could not start: {hub.failed}. Reloading it may help.</div>{/if}
  {#if fault}<div class="alarm">This page could not draw what it read: {fault}. What it shows may be stale.</div>{/if}
</div>
{#if hub.cfg}<svelte:boundary onerror={failed}><EmbeddedWallets /></svelte:boundary>{/if}
<Confirm />
{#if at !== null && !setup}<nav class="back"><a href="#/">← All machines</a></nav>{/if}
<svelte:boundary onerror={failed}>
  <div id="view">
    {#if setup}
      <section class="reading"><Rpc /></section>
      <section class="reading"><OperatorUrl /></section>
    {:else if model}
      {#if at === null}
        <HubView {model} />
      {:else if machine}
        {#key machine.index + ' ' + machine.name}<MachineView {model} {machine} />{/key}
      {:else}
        <section><span class="soft">This hub has no machine of that number yet. If one is created it will show up here.</span> <a href="#/">All machines</a></section>
      {/if}
    {/if}
  </div>
</svelte:boundary>
