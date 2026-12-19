<!-- A table of messages, newest first, that opens a message where it stands. -->
<script lang="ts">
  import { appOf } from '../apps';
  import type { Column } from '../apps/app';
  import { viewsOf } from '../apps/views';
  import { number, plural } from '../lib/format';
  import { hrefOf } from '../lib/route.svelte';
  import { rowId, rowsOf } from '../lib/rows.svelte';
  import type { Message } from '../lib/survey';
  import { wallets } from '../lib/wallets.svelte';
  import Badge from './Badge.svelte';
  import Fact from './Fact.svelte';
  import Private from './Private.svelte';
  import Proof from './Proof.svelte';
  import { widthOf } from '../lib/columns';

  let { view, columns, messages }: { view: string; columns: Column[]; messages: Message[] } = $props();

  const rows = $derived(rowsOf(view));
  const newest = $derived(messages.slice(-Math.min(rows.most, messages.length)).reverse());

  function pressed(event: MouseEvent, id: string) {
    if (!(event.target as Element).closest('a')) rows.toggle(id);
  }
</script>

{#snippet cell(c: Column, e: Message)}
  {#if c.kind === 'status'}
    <td class="status" data-head={c.head}><Badge name={e.badge} title={e.pooled ? 'Handed to the operator; no batch has carried it yet' : e.landed ? 'Its proof landed in block ' + number(e.landed.at.block) : undefined} /></td>
  {:else if c.kind === 'machine'}
    <td class="nowrap" data-head={c.head}><a href={hrefOf(e.machine)}>{e.machine} {appOf(e.kind).name}</a></td>
  {:else}
    {@const words = c.text?.(e, wallets.who)}
    <td class={c.kind} data-head={c.head} title={c.kind === 'line' ? words : undefined}>{#if words}{words}{:else}<span class="soft">{c.none}</span>{/if}</td>
  {/if}
{/snippet}

<section>
  <h2>Messages</h2>
  <div class="scroll">
    <table class="fixed stack-lg">
      <colgroup>{#each columns as c}<col style:width={widthOf(c)} />{/each}</colgroup>
      <thead><tr>{#each columns as c}<th class={c.kind === 'num' ? 'num' : c.kind === 'status' ? 'status' : ''}>{c.head}</th>{/each}</tr></thead>
      <tbody>
        <!-- A list only grows, so a message's place in it is its own. -->
        {#each newest as e, k (messages.length - k)}
          {@const id = rowId(e)}
          <!-- svelte-ignore a11y_click_events_have_key_events -->
          <tr class="msg" {id} onclick={(event) => pressed(event, id)}>{#each columns as c}{@render cell(c, e)}{/each}</tr>
          {#if rows.open.has(id)}
            {@const { Opened } = viewsOf(e.kind)}
            <tr class="open">
              <td colspan={columns.length}>
                {#if e.pooled}
                  <Opened message={e} />
                  <Fact label="Where it is" value="Pooled by the operator: no batch has carried it to the chain yet. What it shows is what it would do posted after every message above it." />
                {:else}
                  <Private message={e} />
                  <Opened message={e} />
                  {#if e.entry !== undefined}<Fact label="In its batch" value={'Entry ' + number(e.entry) + " of the machine's entries of the batch"} />{/if}
                  <Fact label="Inbox accumulator after it" value={e.accumulator} />
                  <Fact label={'Posted in block ' + number(e.at.block)} value={e.at.tx} />
                  <Proof message={e} />
                  {#if e.landed}<Fact label={'Proof landed in block ' + number(e.landed.at.block)} value={e.landed.at.tx} />{/if}
                {/if}
              </td>
            </tr>
          {/if}
        {:else}
          <tr class="empty-row"><td colspan={columns.length} class="empty">No message posted yet.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if messages.length > rows.most}
    <button type="button" class="more" onclick={() => (rows.most = Infinity)}>Show All {plural(messages.length, 'Message')}</button>
  {/if}
</section>
