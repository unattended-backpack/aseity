<script lang="ts">
  import Fact from '../../components/Fact.svelte';
  import { clipped, number, plural, text } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import type { Message } from '../../lib/survey';
  import type { Program } from './app';

  let { message: e }: { message: Message<Program> } = $props();

  // A message whole; a batch's entry is in its row already, and the batch's marker holds no program of its own.
  const all = $derived(e.entry === undefined ? hub.whole(e.machine, e.id) : null);
</script>

<Fact label={'Program, ' + plural(e.program_len, 'byte')} value={!e.program_len ? 'none' : all ? text(all.first) : clipped(e.program, e.program_len)} />
<Fact label={'Input, ' + plural(e.input_len, 'byte')} value={!e.input_len ? 'none' : all ? text(all.second) : clipped(e.input, e.input_len)} />
<Fact label={'Output, ' + plural(e.output_len, 'byte') + ', run in this page'} value={!e.output_len ? 'none' : all?.output ? text(all.output) : clipped(e.output, e.output_len)} />
<Fact label="How it ended" value={e.end + ' after ' + plural(e.steps, 'micro-step') + ', from micro-step ' + number(e.start)} />
