<script lang="ts">
  import PostPool from '../../components/PostPool.svelte';
  import Settle from '../../components/Settle.svelte';
  import type { Machine, Model } from '../../lib/survey';
  import type { CoinsTip } from './app';
  import CoinKeys from './CoinKeys.svelte';
  import CoinStrip from './CoinStrip.svelte';
  import Holders from './Holders.svelte';
  import Pay from './Pay.svelte';
  import PendingNote from '../../components/PendingNote.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  // As it will be once the entries the operator holds are posted: what a payment spends from, and what it shows.
  const tip = $derived((machine.pending?.tip ?? machine.tip) as CoinsTip);
</script>

<PendingNote {machine} />
<CoinStrip {tip} />
<div class="actions">
  <CoinKeys machine={machine.index} />
  <Holders {tip} />
</div>
<div class="actions">
  <Pay machine={machine.index} />
  <div class="side">
    <PostPool />
    <Settle {model} />
  </div>
</div>
