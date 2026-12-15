<!-- A machine in the directory: how far along it is, a glance at its state, and its last message. -->
<script lang="ts">
  import { viewsOf } from '../apps/views';
  import { plural } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { hrefOf } from '../lib/route.svelte';
  import type { Machine } from '../lib/survey';
  import { wallets } from '../lib/wallets.svelte';
  import StatusChips from './StatusChips.svelte';

  let { machine, small }: { machine: Machine; small: boolean } = $props();

  // The last message on the chain, a batch's last entry as its own row (`rowsOf`): not one pooled.
  const last = $derived(machine.rows.filter((r) => !r.pooled).at(-1));
  const { Glance } = $derived(viewsOf(machine.kind));
</script>

<a class="card" href={hrefOf(machine.index)}>
  <div class="line top-line">
    <h3>Machine {machine.index}: {machine.name}{#if hub.opened !== null && machine.created.block > hub.opened}<span class="badge new">new</span>{/if}</h3>
    <span class="pulse">{#if machine.messages.length}<StatusChips heads={machine.heads} />{/if}<span class="use">Use Machine</span></span>
  </div>
  {#if !small}<div class="glance"><Glance {machine} /></div>{/if}
  <div class="line low">
    <span>{#if last}Last message: <b>{machine.app.asks(last, wallets.who)}</b> → <b>{machine.app.did(last)}</b>{:else}{machine.app.about}{/if}</span>
    <span>{plural(machine.posted, 'message')}</span>
  </div>
</a>
