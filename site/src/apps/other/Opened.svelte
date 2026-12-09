<script lang="ts">
  import Fact from '../../components/Fact.svelte';
  import { plural, text } from '../../lib/format';
  import type { Message, RawEntry } from '../../lib/survey';

  let { message: e }: { message: Message<RawEntry> } = $props();

  const parts = $derived([
    { label: 'First part, ', data: e.first },
    { label: 'Second part, ', data: e.second },
  ]);
</script>

{#each parts as { label, data } (label)}
  {@const size = (data.length - 2) / 2}
  <Fact label={label + plural(size, 'byte') + ', as text'} value={size ? text(data.slice(0, 4098)) + (size > 2048 ? ' …' : '') : 'none'} />
  {#if size}<Fact label="In hex" value={data.slice(0, 514) + (size > 256 ? ' …' : '')} />{/if}
{/each}
