<!-- The hub's view (HubView.svelte) before the hub is read: as many cards and rows as it had when last drawn. -->
<script lang="ts">
  import type { Shape } from '../../lib/shape';
  import Skeleton from '../Skeleton.svelte';
  import SkCard from './SkCard.svelte';
  import SkPostPool from './SkPostPool.svelte';
  import SkSettle from './SkSettle.svelte';
  import SkTable from './SkTable.svelte';
  import { HUB_COLUMNS, settlementColumns } from '../../lib/columns';
  import { every } from './every';

  let { shape }: { shape: Shape } = $props();
  const all = every();
</script>

<div class="lead">
  <h2>Machines</h2>
  <span><Skeleton chars={62} /></span>
  <input type="text" class="search" placeholder="search by name, number or type" aria-label="Search the machines" disabled />
</div>
<div class="cards" data-sk-list="cards">
  {#each shape.cards as small}<SkCard {small} />{/each}
  {#if !shape.cards.length || all}<section data-sk-unless="cards"><Skeleton chars={60} /></section>{/if}
</div>
{#if shape.more || all}<div class="more-machines" data-sk-if="more"><button type="button" class="sk" disabled>Show more</button></div>{/if}
<div class="stack"><SkPostPool /></div>
<div class="stack across"><SkSettle /></div>
<div class="tables">
  <SkTable title="Messages" list="rows" rows={shape.rows} columns={HUB_COLUMNS} />
  {#if shape.costs || all}<div class="contents" data-sk-if="costs"><SkTable title="Settlements" list="settlements" rows={shape.settlements} wide columns={settlementColumns(true)} /></div>{/if}
  {#if !shape.costs || all}<div class="contents" data-sk-unless="costs"><SkTable title="Settlements" list="settlements" rows={shape.settlements} wide columns={settlementColumns(false)} /></div>{/if}
</div>
