<script lang="ts">
  import Settle from '../../components/Settle.svelte';
  import type { Machine, Model } from '../../lib/survey';
  import type { CoinsTip } from './app';
  import CoinStrip from './CoinStrip.svelte';
  import Holders from './Holders.svelte';
  import Pay from './Pay.svelte';
  import Private from './Private.svelte';
  import Wallets from './Wallets.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  const tip = $derived(machine.tip as CoinsTip);
</script>

<CoinStrip {tip} />
<div class="actions">
  <Wallets machine={machine.index} />
  <Holders {tip} />
</div>
<div class="actions">
  <Pay machine={machine.index} />
  <Settle {model} />
</div>
<div class="actions">
  <Private {machine} />
</div>
