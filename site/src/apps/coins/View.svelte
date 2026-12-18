<script lang="ts">
  import type { Machine, Model } from '../../lib/survey';
  import type { CoinsTip } from './app';
  import CoinKeys from './CoinKeys.svelte';
  import CoinStrip from './CoinStrip.svelte';
  import Holders from './Holders.svelte';
  import Pay from './Pay.svelte';

  let { machine }: { model: Model; machine: Machine } = $props();

  // As it will be once the entries the operator holds are posted: what a payment spends from, and what it shows.
  const tip = $derived((machine.pending?.tip ?? machine.tip) as CoinsTip);
</script>

<CoinStrip {tip} />
<div class="actions">
  <CoinKeys machine={machine.index} />
  <Holders {tip} />
</div>
<div class="stack">
  <Pay machine={machine.index} />
</div>
