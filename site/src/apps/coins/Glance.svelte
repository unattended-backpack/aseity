<script lang="ts">
  import type { Machine } from '../../lib/survey';
  import { wallets } from '../../lib/wallets.svelte';
  import type { CoinsTip } from './app';
  import CoinCell from './CoinCell.svelte';
  import { cellsOf } from './held';

  let { machine }: { machine: Machine } = $props();

  // A few coins: this browser's wallets' first, then the largest.
  const tip = $derived(machine.tip as CoinsTip);
</script>

{#each cellsOf(tip.coins, wallets.of).slice(0, 13) as cell (cell.id)}<CoinCell {cell} />{/each}
