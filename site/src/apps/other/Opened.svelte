<script lang="ts">
  import Fact from '../../components/Fact.svelte';
  import { plural, text } from '../../lib/format';
  import type { Message, RawEntry } from '../../lib/survey';
  import { standardReading } from './standard';

  let { message: e }: { message: Message<RawEntry> } = $props();

  const size = $derived((e.message.length - 2) / 2);
  const reading = $derived(standardReading(e.message));
</script>

{#if reading}<Fact label="Under the standard" value={reading.long} />{/if}
<Fact label={'Message, ' + plural(size, 'byte') + ', as text'} value={size ? text(e.message.slice(0, 4098)) + (size > 2048 ? ' …' : '') : 'none'} />
{#if size}<Fact label="In hex" value={e.message.slice(0, 514) + (size > 256 ? ' …' : '')} />{/if}
