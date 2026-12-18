<!-- The hub's view (HubView.svelte) before the hub is read: as many machines and rows as it had when last drawn. -->
<script lang="ts">
  import Hero from '../Hero.svelte';
  import type { Shape } from '../../lib/shape';
  import Skeleton from '../Skeleton.svelte';
  import SkMachineRow from './SkMachineRow.svelte';
  import SkPostPool from './SkPostPool.svelte';
  import SkSettle from './SkSettle.svelte';
  import SkTable from './SkTable.svelte';
  import { HUB_COLUMNS, settlementColumns } from '../../lib/columns';
  import { every } from './every';

  let { shape }: { shape: Shape } = $props();
  const all = every();
</script>

<section class="intro">
  <Hero />
  <div class="intro-text">
  <p>Aseity is a hub on Ethereum for machines: programs whose every step is proven with leanVM and settled on L1. Anyone creates a machine, and anyone posts a message to its inbox. An operator proves what each machine did with its messages, aggregates every proof into one recursive STARK, and offers the transactions that land it. Anyone settles by sending them, and the hub verifies that one proof for every machine at once.</p>
  <p>The operator holds no keys and can settle nothing on its own: it proves only what the chain already holds. A machine's state is whatever its inbox makes it, and this page rebuilds it from the chain's logs, in your browser. You post from a smart account under a post-quantum leanSPHINCS key, kept by the signer at the top right.</p>
  </div>
</section>
<div class="stack"><SkPostPool /></div>
<div class="stack across"><SkSettle /></div>
<div class="tables">
  <SkTable title="Messages" list="rows" rows={shape.rows} columns={HUB_COLUMNS} />
  {#if shape.costs || all}<div class="contents" data-sk-if="costs"><SkTable title="Settlements" list="settlements" rows={shape.settlements} wide columns={settlementColumns(true)} /></div>{/if}
  {#if !shape.costs || all}<div class="contents" data-sk-unless="costs"><SkTable title="Settlements" list="settlements" rows={shape.settlements} wide columns={settlementColumns(false)} /></div>{/if}
</div>
<section class="machines-box">
  <div class="lead">
    <h2>Machines</h2>
    <span><Skeleton chars={16} /></span>
    <input type="text" class="search" placeholder="search by name, number or type" aria-label="Search the machines" disabled />
  </div>
<div class="machine-list" data-sk-list="cards">
  {#each shape.cards as _}<SkMachineRow />{/each}
  {#if !shape.cards.length || all}<p class="machine-none" data-sk-unless="cards"><Skeleton chars={60} /></p>{/if}
  {#if shape.more || all}<div class="more-machines" data-sk-if="more"><button type="button" class="sk" disabled>Show More</button></div>{/if}
</div>
</section>
