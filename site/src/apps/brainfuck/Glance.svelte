<script lang="ts">
  import type { Machine } from '../../lib/survey';
  import type { BrainfuckTip } from './app';
  import { reader, ring } from './tape';
  import TapeCell from './TapeCell.svelte';

  let { machine }: { machine: Machine } = $props();

  const tip = $derived(machine.tip as BrainfuckTip);
  const value = $derived(reader(tip));
  // The pointer is in view, and cell 0 too when the pointer is near it.
  const from = $derived(tip.dp < 8 ? 0 : tip.dp - 6);
</script>

{#each { length: 26 }, k}
  {@const i = ring(from + k)}
  <TapeCell {i} value={value(i)} pointer={i === tip.dp} />
{/each}
