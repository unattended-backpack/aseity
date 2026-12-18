<script lang="ts">
  import { etherExact, plural } from '../../lib/format';
  import type { Machine } from '../../lib/survey';
  import type { ShieldedTip } from './app';

  let { machine }: { machine: Machine } = $props();

  const tip = $derived(machine.tip as ShieldedTip);
</script>

<p>{etherExact(tip.held)} Ether held, in {plural(tip.notes, 'note')}; {plural(tip.spent, 'nullifier')} recorded</p>
