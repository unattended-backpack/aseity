<!-- A table's skeleton (MessageTable.svelte, Settlements.svelte): its heads, known, and a row of skeleton for each row
     it had when last drawn, or its empty row. `list` names the count for the page as it loads (index.astro). -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';
  import { every } from './every';

  interface Props {
    title: string;
    /** Each column's head, and how many characters its cells are, about. */
    heads: [head: string, chars: number, num?: boolean][];
    rows: number;
    list: string;
    wide?: boolean;
  }
  let { title, heads, rows, list, wide = false }: Props = $props();
  const all = every();
</script>

<section>
  <h2>{title}</h2>
  <div class="scroll">
    <table class:wide>
      <thead><tr>{#each heads as [head, , num]}<th class={num ? 'num' : head === 'Status' ? 'status' : ''}>{head}</th>{/each}</tr></thead>
      <tbody data-sk-list={list}>
        {#each { length: rows }}
          <tr data-sk-item>{#each heads as [head, chars, num]}<td class={num ? 'num' : head === 'Status' ? 'status' : ''}><Skeleton {chars} /></td>{/each}</tr>
        {/each}
        {#if !rows || all}<tr class="empty-row" data-sk-unless={list}><td colspan={heads.length} class="empty"><Skeleton chars={24} /></td></tr>{/if}
      </tbody>
    </table>
  </div>
</section>
