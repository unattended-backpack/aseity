<script lang="ts">
  import { number } from '../../lib/format';
  import type { Slot } from './slots';

  let { slot }: { slot: Slot } = $props();
</script>

<div class="coin {slot.kind}" title={slot.title}><i>{number(slot.slot)}</i><b>{slot.value}</b><u>{slot.owner}</u></div>
