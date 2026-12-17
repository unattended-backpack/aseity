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
  import { wallets } from '../lib/embedded/wallets.svelte';
  import StatusBar from './StatusBar.svelte';
  import Theme from './Theme.svelte';
  import Loading from './loading/Loading.svelte';
  import Skeleton from './Skeleton.svelte';
  import { appOf } from '../apps';
  import { known } from '../lib/known.svelte';
  import { CAP, keepShape, lastShape, machineShape, shapeOf } from '../lib/shape';
  import { wallets as coins } from '../lib/wallets.svelte';

  const model = $derived(hub.model);
  const at = $derived(route.machine);
  const machine = $derived(at === null ? null : (model?.machines[at] ?? null));
  const title = $derived(at === null ? 'Aseity' : 'Machine ' + at + (machine ? ': ' + machine.name : ''));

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

  // A fault in drawing shows at the foot of the window and goes to the console, and what failed is drawn again at the next turn.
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

  // What the view is. The first visit's choice once the page knows its hub, and its skeleton until then; once the reader
  // has connected, the hub's view or a machine's, in skeleton until the chain is read and the operator chosen has
  // answered (or has had three seconds to), then drawn whole; the shape it had kept for the next visit's skeleton.
  const shape = lastShape();
  const welcome = $derived(setup && known.wallet);
  const welcomeSoon = $derived(!session.connected && !hub.cfg && !hub.failed && !hub.trouble);
  let patient = $state(false);
  const read = $derived(!!model);
  $effect(() => {
    if (!read || patient) return;
    const wait = setTimeout(() => (patient = true), 3000);
    return () => clearTimeout(wait);
  });
  let drawn = false;
  const ready = $derived.by(() => {
    if (model && !setup && (known.operator || patient)) drawn = true;
    return drawn && !!model && !setup;
  });
  const kind = $derived(at === null ? null : machineShape(shape, at));
  $effect(() => {
    // Kept once the wallet has read its accounts too: the coin keys' rows are theirs.
    if (!ready || !model || wallets.state === null) return;
    const cards = [...model.machines].sort((a, b) => b.posted - a.posted || b.index - a.index).slice(0, CAP.cards)
      .map((m) => model.machines.length > 6 && !m.messages.length);
    keepShape(shapeOf(model, cards, model.machines.length > CAP.cards, coins.list.length));
  });
  // The choice pressed, at work until the wallet answers.
  let choosing = $state<'embedded' | 'injected' | null>(null);
  const choose = async (which: 'embedded' | 'injected') => {
    choosing = which;
    try {
      await (which === 'embedded' ? connection.useEmbedded() : connection.useInjected());
    } finally {
      choosing = null;
    }
  };
  let opening = $state(false);
  const openWallet = async () => {
    opening = true;
    try {
      await connection.openWallet();
    } finally {
      opening = false;
    }
  };
</script>

<svelte:head><title>{at === null ? 'Aseity' : title}</title></svelte:head>

<header class="top">
  <!-- A machine's name is read from the chain: until then it is skeleton, and what its app is, the app it ran last time. -->
  <h1 id="title">
    {#if at === null}Aseity<small>ontological execution</small>
    {:else if ready}{title}{#if machine}<small>{machine.app.about}</small>{/if}
    {:else}Machine {at}: <Skeleton chars={10} /><small>{appOf(kind?.kind ?? null).about}</small>{/if}
  </h1>
  <div class="tools">
    <Theme />
    <svelte:boundary onerror={failed}><Account /></svelte:boundary>
  </div>
</header>
<svelte:boundary onerror={failed}>
  <StatusBar {machine} chips={!ready && at !== null ? (kind?.chips ?? 1) : 0} />
</svelte:boundary>
{#if hub.cfg}<svelte:boundary onerror={failed}><WalletDrawer /></svelte:boundary>{/if}
{#if at !== null && !welcome && !welcomeSoon}<nav class="back"><a href="#/">← All machines</a></nav>{/if}
<svelte:boundary onerror={failed}>
  <div id="view">
    {#if welcome}
      <section class="welcome signers">
        <button type="button" class="primary" id="use-embedded" class:busy={choosing === 'embedded'} disabled={choosing !== null} onclick={() => void choose('embedded')}>Use Embedded Signer</button>
        <button type="button" class="primary" id="use-injected" class:busy={choosing === 'injected'} disabled={!account.ark || choosing !== null} title={account.ark ? '' : 'No wallet extension in this browser'} onclick={() => void choose('injected')}>Use Injected Signer</button>
        <p class="note slot bad">{connection.problem && !account.using ? connection.problem : ''}</p>
      </section>
    {:else if welcomeSoon}
      <Loading at="welcome" {shape} />
    {:else if ready && model}
      {#if at === null}
        <HubView {model} />
      {:else if machine}
        {#key machine.index + ' ' + machine.name}<MachineView {model} {machine} />{/key}
      {:else}
        <section><span class="soft">This hub has no machine of that number yet. If one is created it will show up here.</span> <a href="#/">All machines</a></section>
      {/if}
    {:else if !hub.failed}
      <Loading at={at === null ? 'hub' : 'machine'} {shape} machine={kind ?? undefined} />
    {/if}
  </div>
</svelte:boundary>
<!-- What is wrong, and what the page cannot do now: held to the foot of the window, over the page and not in it, so
     that one said or gone moves nothing. At the end of the page it stands in its own place, over nothing. -->
<div class="alarms">
  <div id="fault">
    {#if hub.failed}<div class="alarm">The page could not start: {hub.failed}. Reloading it may help.</div>{/if}
    {#if fault}<div class="alarm">This page could not draw what it read: {fault}. What it shows may be stale.</div>{/if}
  </div>
  <svelte:boundary onerror={failed}><Alarms {machine} /></svelte:boundary>
  {#if !setup && hub.cfg && !connection.decided && connection.problem}
    <div class="alarm">No operator is chosen for this hub: {connection.problem.replace(/\.$/, "")}. The page reads the chain and talks to no operator.
      <button type="button" class="copy" class:busy={opening} onclick={() => void openWallet()}>{account.chosen === account.embeddedId ? 'Open the Embedded Signer' : account.chosen === account.arkId ? 'Open the Injected Signer' : 'Choose in the wallet'}</button></div>
  {/if}
</div>
