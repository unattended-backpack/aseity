<!-- One machine. Its standard parts, the same for every kind: its details; posting and settling; its outbox; facts about it;
     its messages and settlements. Between the details and posting, its app's own view, the one part each kind draws. -->
<script lang="ts">
  import { viewsOf } from '../apps/views';
  import { readEscrows } from '../lib/escrow.svelte';
  import { hub } from '../lib/hub.svelte';
  import type { Machine, Model } from '../lib/survey';
  import { MACHINE_COLUMNS } from '../lib/columns';
  import Details from './Details.svelte';
  import MachineFacts from './MachineFacts.svelte';
  import MessageTable from './MessageTable.svelte';
  import Outbox from './Outbox.svelte';
  import PinnedStates from './PinnedStates.svelte';
  import PostPool from './PostPool.svelte';
  import Settle from './Settle.svelte';
  import Settlements from './Settlements.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  const { View } = $derived(viewsOf(machine.kind));

  // The Ether its vault holds, read again as the chain moves on.
  $effect(() => {
    void hub.head;
    void readEscrows([machine.index]);
  });
</script>

<Details {machine} />
<View {model} {machine} />
<div class="stack"><PostPool /></div>
<div class="stack across"><Settle {model} /></div>
<div class="stack"><PinnedStates {machine} /></div>
<div class="stack"><Outbox {machine} /></div>
<div class="stack"><MachineFacts {machine} /></div>
<div class="tables">
  <MessageTable view={'machine ' + machine.index} columns={MACHINE_COLUMNS} messages={machine.rows} />
  <Settlements {model} only={machine.index} />
</div>
