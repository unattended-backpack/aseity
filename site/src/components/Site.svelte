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
  import WalletDrawer from './WalletDrawer.svelte';
  import Alarms from './Alarms.svelte';
  import HubView from './HubView.svelte';
  import MachineView from './MachineView.svelte';
  import { connection } from '../lib/connect.svelte';
  import { drawer } from '../lib/drawer.svelte';
  import { session } from '../lib/session.svelte';
  import StatusBar from './StatusBar.svelte';
  import Theme from './Theme.svelte';

  const model = $derived(hub.model);
  const at = $derived(route.machine);
  const machine = $derived(at === null ? null : (model?.machines[at] ?? null));
  const title = $derived(at === null ? 'Aseity' : 'Machine ' + at + (machine ? ': ' + machine.name : ''));
  const about = $derived(at === null ? 'ontological execution' : machine?.app.about);

  // Until a wallet gives the page a node to read through, the page asks nothing of any node or operator: it says how to
  // choose them, in the wallet.
  const setup = $derived(!!hub.cfg && !reads.from);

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
{#if hub.cfg}<svelte:boundary onerror={failed}><WalletDrawer /></svelte:boundary>{/if}
{#if !setup && hub.cfg && !connection.decided && connection.problem}
  <div class="alarm">No operator is chosen for this hub: {connection.problem.replace(/\.$/, "")}. The page reads the chain and talks to no operator.
    <button type="button" class="copy" onclick={() => void connection.openWallet()}>{account.chosen === account.embeddedId || account.chosen === account.arkId ? 'Open Ark' : 'Choose in the wallet'}</button></div>
{/if}
{#if at !== null && !setup}<nav class="back"><a href="#/">← All machines</a></nav>{/if}
<svelte:boundary onerror={failed}>
  <div id="view">
    {#if setup && session.connected}
      <!-- Connected before, in this browser: the wallet chosen then is the one, but it gives the page no way to read yet. -->
      <section class="welcome">
        {#if account.pending}
          <p class="soft">Connecting to the Ark extension …</p>
        {:else}
          <h2>Waiting on the wallet</h2>
          {#if account.chosen === account.arkId}
            <p>
              You connected with the Ark extension, which shows the page no account: it is locked, or no longer lets this
              page connect. The page reads nothing until it does.
            </p>
          {:else}
            <p>
              You connected with Ark, in this page, which has no node chosen for this hub's chain: the page reads nothing
              until you choose one in it.
            </p>
          {/if}
          <div class="row"><button type="button" class="primary" onclick={() => void connection.openWallet()}>Open Ark</button></div>
        {/if}
      </section>
    {:else if setup}
      <section class="welcome">
        <h2>Connect to this hub</h2>
        <p>
          This page reads the hub's machines through an Ethereum node, and hands your payments to operators, services
          outside the protocol. You choose both in your wallet, and the page asks nothing of either until you do: each
          sees what you ask of it.
        </p>
        <p>
          Make a wallet in this page (Ark, kept in this browser under your password){#if account.ark}, or use the Ark
          extension{/if}; it then shows you the node and the operators this page suggests, none of them chosen.
        </p>
        <div class="row"><button type="button" class="primary" id="connect" onclick={() => { session.connected = true; drawer.show(true); void hub.tick(); void connection.check(); }}>Choose how to connect</button></div>
      </section>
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
