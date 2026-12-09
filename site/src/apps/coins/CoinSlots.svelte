<!-- The slots of a coins machine, the newest in view. -->
<script lang="ts">
  import { number, plural } from '../../lib/format';
  import { wallets } from '../../lib/wallets.svelte';
  import type { CoinsTip } from './app';
  import { SLOTS, slotsOf } from './slots';
  import SlotCell from './SlotCell.svelte';

  let { tip }: { tip: CoinsTip } = $props();

  const from = $derived(Math.max(0, tip.count - 300));
  const slots = $derived(slotsOf(tip, from, Math.min(SLOTS, tip.count + 16), wallets.of));

  let strip = $state<HTMLElement>();
  let newest: number | null = null;
  // The newest slots stay in view, unless someone has scrolled away from them.
  $effect(() => {
    if (!strip) return;
    const atEnd = newest === null || newest - strip.scrollLeft < 100;
    newest = Math.max(0, (tip.count - from + 1 + (from ? 1 : 0)) * 96 + 10 - strip.clientWidth + 96);
    if (atEnd) strip.scrollLeft = newest;
  });
</script>

<section>
  <div class="tape-head">
    <h2>Coins</h2>
    <span class="in-view">{number(tip.supply)} in {plural(tip.live, 'coin')}; {plural(tip.count, 'slot')} used of {number(SLOTS)}</span>
  </div>
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div class="slots" role="region" tabindex="0" aria-label="The slots, oldest first; scroll sideways" bind:this={strip}>
    {#if from}<div class="coin unknown"><i>before</i><b>{number(from)}</b><u>slots</u></div>{/if}
    {#each slots as slot (slot.slot)}<SlotCell {slot} />{/each}
  </div>
  <p class="note">Coins fill slots in order. Spending one empties its slot for good and makes new coins in the next slots, so the same transfer never counts twice. Coins of this browser's wallets are outlined.</p>
</section>
