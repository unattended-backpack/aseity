<!-- The coins of a coins machine that are not spent. -->
<script lang="ts">
  import { etherExact, number, plural } from '../../lib/format';
  import { wallets } from '../../lib/wallets.svelte';
  import type { CoinsTip } from './app';
  import CoinCell from './CoinCell.svelte';
  import { cellsOf } from './held';

  let { tip }: { tip: CoinsTip } = $props();

  const cells = $derived(cellsOf(tip.coins, wallets.of));
</script>

<section>
  <div class="tape-head">
    <h2>Coins</h2>
    <span class="in-view">{etherExact(tip.held ?? '0')} Ether in {plural(tip.live, 'coin')}</span>
  </div>
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div class="coinstrip" role="region" tabindex="0" aria-label="The coins not spent, this browser's first; scroll sideways">
    {#each cells as cell (cell.id)}<CoinCell {cell} />{:else}<div class="coin free"><i></i><b></b><u>no coins yet</u></div>{/each}
    {#if tip.coins.length < tip.live}<div class="coin unknown"><i>and</i><b>{number(tip.live - tip.coins.length)}</b><u>more</u></div>{/if}
  </div>
</section>
