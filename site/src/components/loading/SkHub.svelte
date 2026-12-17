<!-- The hub's view (HubView.svelte) before the hub is read: as many cards and rows as it had when last drawn. -->
<script lang="ts">
  import type { Shape } from '../../lib/shape';
  import Skeleton from '../Skeleton.svelte';
  import SkCard from './SkCard.svelte';
  import SkPostPool from './SkPostPool.svelte';
  import SkSettle from './SkSettle.svelte';
  import SkTable from './SkTable.svelte';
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
  <SkTable title="Messages" list="rows" rows={shape.rows}
    heads={[['Block', 6, true], ['Machine', 12], ['#', 3, true], ['Status', 8], ['Message', 36], ['Result', 24]]} />
  <SkTable title="Settlements" list="settlements" rows={shape.settlements} wide
    heads={[['#', 2, true], ['Status', 8], ['Machines', 16], ['Transaction', 13], ['Block', 6, true]]} />
</div>
