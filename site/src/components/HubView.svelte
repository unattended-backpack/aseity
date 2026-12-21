<!-- The hub: what it is; posting and settling; every machine's messages and the settlements; then every machine found on
     it, in a list of its own height. -->
<script lang="ts">
  import Hero from './Hero.svelte';
  import { HUB_COLUMNS } from '../lib/columns';
  import { number, plural } from '../lib/format';
  import { kept } from '../lib/kept';
  import type { Model } from '../lib/survey';
  import { readEscrows } from '../lib/escrow.svelte';
  import { hub } from '../lib/hub.svelte';
  import MachineRow from './MachineRow.svelte';
  import MessageTable from './MessageTable.svelte';
  import PostPool from './PostPool.svelte';
  import Settle from './Settle.svelte';
  import Settlements from './Settlements.svelte';

  let { model }: { model: Model } = $props();

  // The directory: searched by number, name or type, and shown a page at a time, so that a hub of thousands stays usable.
  const PAGE = 12;
  const look = kept('directory', () => ({ words: '', shown: PAGE }));
  let words = $state(look.words);
  let shown = $state(look.shown);
  $effect(() => {
    look.words = words;
    look.shown = shown;
  });
  const found = $derived.by(() => {
    const asked = words.trim().toLowerCase();
    if (!asked) return model.machines;
    const number = /^#?\d+$/.test(asked) ? Number(asked.replace('#', '')) : null;
    return model.machines.filter((m) => m.index === number || m.name.toLowerCase().includes(asked) || (m.kind ?? '').includes(asked) || m.id.toLowerCase().startsWith(asked));
  });
  // The busiest first, then the newest.
  const order = $derived([...found].sort((a, b) => b.posted - a.posted || b.index - a.index));
  const page = $derived(order.slice(0, shown));

  const columns = HUB_COLUMNS;

  // The Ether each machine holds, read again as the chain moves on.
  $effect(() => {
    void hub.head;
    void readEscrows(model.machines.map((m) => m.index));
  });
</script>

<section class="intro">
  <Hero />
  <div class="intro-text">
  <p>Aseity is a hub on Ethereum for machines: programs whose every step is proven with leanVM and settled on L1. Anyone creates a machine, and anyone posts a message to its inbox. An operator proves what each machine did with its messages, aggregates every proof into one recursive STARK, and offers the transactions that land it. Anyone settles by sending them, and the hub verifies that one proof for every machine at once.</p>
  <p>The operator holds no keys and can settle nothing on its own: it proves only what the chain already holds. A machine's state is whatever its inbox makes it, and this page rebuilds it from the chain's logs, in your browser. You post from a smart account under a post-quantum leanSPHINCS key, kept by the signer at the top right.</p>
  </div>
</section>
<div class="stack"><PostPool /></div>
<div class="stack across"><Settle {model} /></div>
<div class="tables">
  <MessageTable view="hub" {columns} messages={model.rows} />
  <Settlements {model} />
</div>
<!-- Every machine on the hub, a box like the rest: its heading and search at the top, then its rows, as tall as they
     are up to a limit, past which they scroll. -->
<section class="machines-box">
  <div class="lead">
    <h2>Machines</h2>
    <span>{model.machines.length ? (words.trim() ? number(found.length) + ' of ' + plural(model.machines.length, 'machine') : plural(model.machines.length, 'machine')) + ' found' : ''}</span>
    <!-- Always there, so that the line keeps its height: with one machine or none there is nothing to search. -->
    <input type="text" class="search" placeholder="search by name, number or type" aria-label="Search the machines" spellcheck="false" autocomplete="off" disabled={model.machines.length < 2} bind:value={words} oninput={() => (shown = PAGE)} />
  </div>
<div class="machine-list" id="machines">
  {#each page as machine (machine.index)}
    <MachineRow {machine} />
  {:else}
    <p class="soft machine-none">{model.machines.length ? 'No machine matches.' : 'No machine has been created on this hub yet. One shows up here as soon as it is.'}</p>
  {/each}
  {#if order.length > shown}<div class="more-machines"><button type="button" onclick={() => (shown += PAGE * 2)}>Show More ({number(order.length - shown)} Left)</button></div>{/if}
</div>
</section>
