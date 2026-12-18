<!-- A machine in the hub's list, the same for every kind: its number and name, Use Machine; how far along its messages
     are, every rung shown; what it is, on one line; how many messages, and the Ether it holds in escrow. -->
<script lang="ts">
  import { escrow } from '../lib/escrow.svelte';
  import { etherExact, plural } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { RUNGS } from '../lib/ladder';
  import { hrefOf } from '../lib/route.svelte';
  import type { Machine } from '../lib/survey';
  import Skeleton from './Skeleton.svelte';
  import StatusChips from './StatusChips.svelte';

  let { machine }: { machine: Machine } = $props();

  // Every rung, whether or not this page can speak for it: none where nothing stands on it.
  const heads = $derived(RUNGS.map((name) => machine.heads.find((h) => h.name === name) ?? { name, head: null }));
  const held = $derived(escrow.of[machine.index]);
</script>

<a class="machine-row" href={hrefOf(machine.index)}>
  <div class="mr-line">
    <h3>{machine.index}: {machine.name}{#if hub.opened !== null && machine.created.block > hub.opened}<span class="badge new">new</span>{/if}</h3>
    <span class="use">Use Machine</span>
  </div>
  <div class="mr-chips"><StatusChips {heads} whole /></div>
  <p class="mr-about">{machine.app.about}</p>
  <div class="mr-line mr-low">
    <span>{plural(machine.posted, 'message')}</span>
    <span class="mr-held">{#if held === undefined}<Skeleton chars={12} />{:else}{etherExact(held)} Ether{/if}</span>
  </div>
</a>
