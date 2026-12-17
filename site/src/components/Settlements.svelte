<!-- The settlements, all of them or those that moved one machine. -->
<script lang="ts">
  import { listed, number, plural, seconds, short } from '../lib/format';
  import { HINT } from '../lib/ladder';
  import { hrefOf } from '../lib/route.svelte';
  import type { Model } from '../lib/survey';
  import Badge from './Badge.svelte';

  let { model, only = null }: { model: Model; only?: number | null } = $props();

  const groups = $derived(model.settlements.filter((g) => only === null || g.moves.some((v) => v.machine === only)).reverse());
  // What each cost is the operator's to say: without one, the transaction stands there.
  const costs = $derived(groups.some((g) => g.stats));
  const heads = $derived(['#', 'Status', 'Machines', ...(costs ? ['Messages', 'Leaves', 'Transactions', 'Gas', 'Joins and root', 'Landing'] : ['Transaction']), 'Block']);
  const words = new Set(['Status', 'Machines', 'Transaction']);
</script>

<section>
  <h2>Settlements</h2>
  <div class="scroll">
    <table class="wide">
      <thead><tr>{#each heads as head}<th class={head === 'Status' ? 'status' : words.has(head) ? '' : 'num'}>{head}</th>{/each}</tr></thead>
      <tbody>
        {#each groups as g (g.tx)}
          {@const moved = g.moves.flatMap((v) => model.machines[v.machine] ?? [])}
          <tr>
            <td class="num">{g.number}</td>
            <td class="status"><Badge name={g.rung} title={HINT[g.rung]} /></td>
            <td class="nowrap">
              {#if moved.length > 4}
                <span title={listed(moved.map((m) => m.index + ' ' + m.name))}>{plural(moved.length, 'machine')}</span>
              {:else}
                {#each moved as m, i (m.index)}{i ? ', ' : ''}<a href={hrefOf(m.index)}>{m.index} {m.name}</a>{/each}
              {/if}
            </td>
            {#if !costs}
              <td class="mono" title={g.tx}>{short(g.tx)}</td>
            {:else if g.stats}
              <td class="num">{number(g.stats.messages)}</td>
              <td class="num">{number(g.stats.leaves)}</td>
              <td class="num">{number(g.stats.transactions)}</td>
              <td class="num">{number(g.stats.gas)}</td>
              <td class="num">{seconds(g.stats.prove_seconds)}</td>
              <td class="num">{seconds(g.stats.land_seconds)}</td>
            {:else}
              <td colspan="6" class="soft">landed from elsewhere</td>
            {/if}
            <td class="num">{number(g.block)}</td>
          </tr>
        {:else}
          <tr class="empty-row">
            <td colspan={heads.length} class="empty">{only === null ? 'Nothing settled yet.' : 'Nothing settled yet: the hub holds the configuration this machine started from.'}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</section>
