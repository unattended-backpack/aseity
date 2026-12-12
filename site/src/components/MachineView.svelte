<!-- One machine: its app's own view, then its messages, its settlements, and what it is on the chain. -->
<script lang="ts">
  import { viewsOf } from '../apps/views';
  import type { Machine, Model } from '../lib/survey';
  import Details from './Details.svelte';
  import Exits from './Exits.svelte';
  import MachineFacts from './MachineFacts.svelte';
  import MessageTable from './MessageTable.svelte';
  import Settlements from './Settlements.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  const { View } = $derived(viewsOf(machine.kind));
</script>

<Details {machine} />
<View {model} {machine} />
<Exits {machine} />
<MachineFacts {machine} />
<div class="tables">
  <MessageTable view={'machine ' + machine.index} columns={machine.app.columns} messages={machine.messages} />
  <Settlements {model} only={machine.index} />
</div>
