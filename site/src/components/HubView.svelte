<!-- The hub: every machine found on it, settling, and every machine's messages. -->
<script lang="ts">
  import type { Column } from '../apps/app';
  import { appOf } from '../apps';
  import { number, plural } from '../lib/format';
  import { kept } from '../lib/kept';
  import type { Model } from '../lib/survey';
  import MachineCard from './MachineCard.svelte';
  import MessageTable from './MessageTable.svelte';
  import PostPool from './PostPool.svelte';
  import Settle from './Settle.svelte';
  import Settlements from './Settlements.svelte';

  let { model }: { model: Model } = $props();

  // The directory: searched by number, name or type, and shown a page at a time, so that a hub of thousands stays usable.
  const PAGE = 12;
  const look = kept('directory', () => ({ words: '', shown: PAGE }));
  let words = $state(look.words);
  let shown = $state(look.shown);
  $effect(() => {
    look.words = words;
    look.shown = shown;
  });
  const found = $derived.by(() => {
    const asked = words.trim().toLowerCase();
    if (!asked) return model.machines;
    const number = /^#?\d+$/.test(asked) ? Number(asked.replace('#', '')) : null;
    return model.machines.filter((m) => m.index === number || m.name.toLowerCase().includes(asked) || (m.kind ?? '').includes(asked) || m.id.toLowerCase().startsWith(asked));
  });
  // The busiest first, then the newest.
  const order = $derived([...found].sort((a, b) => b.posted - a.posted || b.index - a.index));
  const page = $derived(order.slice(0, shown));

  const columns: Column[] = [
    { head: 'Block', kind: 'num', text: (e) => (e.pooled ? '' : number(e.at.block)), none: 'pooled' },
    { head: 'Machine', kind: 'machine' },
    { head: '#', kind: 'num', text: (e) => number(e.index) },
    { head: 'Status', kind: 'status' },
    { head: 'Message', kind: 'line', text: (e, who) => appOf(e.kind).asks(e, who) },
    { head: 'Result', kind: 'line', text: (e) => appOf(e.kind).did(e) },
  ];
</script>

<div class="lead">
  <h2>Machines</h2>
  <span>{model.machines.length ? (words.trim() ? number(found.length) + ' of ' + plural(model.machines.length, 'machine') : plural(model.machines.length, 'machine')) + " found in the hub's logs; a new one shows up here by itself" : ''}</span>
  <!-- Always there, so that the line keeps its height: with one machine or none there is nothing to search. -->
  <input type="text" class="search" placeholder="search by name, number or type" aria-label="Search the machines" spellcheck="false" autocomplete="off" disabled={model.machines.length < 2} bind:value={words} oninput={() => (shown = PAGE)} />
</div>
<div class="cards" id="machines">
  {#each page as machine (machine.index)}
    <MachineCard {machine} small={model.machines.length > 6 && !machine.messages.length} />
  {:else}
    <section><span class="soft">{model.machines.length ? 'No machine matches.' : 'No machine has been created on this hub yet. One shows up here as soon as it is.'}</span></section>
  {/each}
</div>
{#if order.length > shown}<div class="more-machines"><button type="button" onclick={() => (shown += PAGE * 2)}>Show more ({number(order.length - shown)} left)</button></div>{/if}
<div class="stack"><PostPool /></div>
<div class="stack across"><Settle {model} /></div>
<div class="tables">
  <MessageTable view="hub" {columns} messages={model.rows} />
  <Settlements {model} />
</div>
