<script lang="ts">
  import type { Machine } from '../../lib/survey';
  import { wallets } from '../../lib/wallets.svelte';
  import type { CoinsTip } from './app';
  import { slotsOf } from './slots';
  import SlotCell from './SlotCell.svelte';

  let { machine }: { machine: Machine } = $props();

  // The newest few coins, and the empty slots after them.
  const tip = $derived(machine.tip as CoinsTip);
  const from = $derived(Math.max(0, tip.count - 5));
</script>

{#each slotsOf(tip, from, from + 13, wallets.of) as slot (slot.slot)}<SlotCell {slot} />{/each}
