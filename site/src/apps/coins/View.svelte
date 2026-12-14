<script lang="ts">
  import PostPool from '../../components/PostPool.svelte';
  import Settle from '../../components/Settle.svelte';
  import type { Machine, Model } from '../../lib/survey';
  import type { CoinsTip } from './app';
  import CoinKeys from './CoinKeys.svelte';
  import CoinStrip from './CoinStrip.svelte';
  import Holders from './Holders.svelte';
  import Pay from './Pay.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  const tip = $derived(machine.tip as CoinsTip);
</script>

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
