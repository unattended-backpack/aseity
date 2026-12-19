<script lang="ts">
  import type { Machine, Model } from '../../lib/survey';
  import type { CoinsTip } from './app';
  import Account from './Account.svelte';
  import CoinStrip from './CoinStrip.svelte';
  import Holders from './Holders.svelte';

  let { machine }: { model: Model; machine: Machine } = $props();

  // As it will be once the entries the operator holds are posted: what a payment spends from, and what it shows.
  const tip = $derived((machine.pending?.tip ?? machine.tip) as CoinsTip);
</script>

<CoinStrip {tip} />
<Account machine={machine.index} />
<Holders {tip} />
