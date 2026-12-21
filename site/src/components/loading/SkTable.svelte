<!-- A table's skeleton (MessageTable.svelte, Settlements.svelte): its columns, known, as wide as the table's own
     (lib/columns.ts), and a row of skeleton for each row it had when last drawn, or its empty row. `list` names the
     count for the page as it loads (index.astro). -->
<script lang="ts">
  import { skeletonChars, widthOf } from '../../lib/columns';
  import Skeleton from '../Skeleton.svelte';
  import { every } from './every';

  interface Props {
    title: string;
    columns: { head: string; kind?: string; chars?: number }[];
    rows: number;
    list: string;
    wide?: boolean;
  }
  let { title, columns, rows, list, wide = false }: Props = $props();
  const all = every();
</script>

<section>
  <h2>{title}</h2>
  <div class="scroll">
    <table class="fixed {wide ? 'stack-md' : 'stack-lg'}" class:wide>
      <colgroup>{#each columns as c}<col style:width={widthOf(c)} />{/each}</colgroup>
      <thead><tr>{#each columns as c}<th class={c.kind === 'num' || c.kind === 'status' ? c.kind : ''}>{c.head}</th>{/each}</tr></thead>
      <tbody data-sk-list={list}>
        {#each { length: rows }}
          <tr data-sk-item>{#each columns as c}<td class={c.kind === 'num' || c.kind === 'status' ? c.kind : ''} data-head={c.head}><Skeleton chars={skeletonChars(c)} /></td>{/each}</tr>
        {/each}
        {#if !rows || all}<tr class="empty-row" data-sk-unless={list}><td colspan={columns.length} class="empty"><Skeleton chars={24} /></td></tr>{/if}
      </tbody>
    </table>
  </div>
</section>
