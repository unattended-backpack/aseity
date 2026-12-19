<!-- The settlements, all of them or those that moved one machine. -->
<script lang="ts">
  import { brief, listed, number, plural, seconds } from '../lib/format';
  import CopyText from './CopyText.svelte';
  import { HINT } from '../lib/ladder';
  import { hrefOf } from '../lib/route.svelte';
  import type { Model } from '../lib/survey';
  import Badge from './Badge.svelte';
  import { settlementColumns, widthOf } from '../lib/columns';

  let { model, only = null }: { model: Model; only?: number | null } = $props();

  const groups = $derived(model.settlements.filter((g) => only === null || g.moves.some((v) => v.machine === only)).reverse());
  // What each cost is the operator's to say: without one, the transaction stands there.
  const costs = $derived(groups.some((g) => g.stats));
  const columns = $derived(settlementColumns(costs));
  const heads = $derived(columns.map((c) => c.head));
</script>

<section>
  <h2>Settlements</h2>
  <div class="scroll">
    <table class="wide fixed">
      <colgroup>{#each columns as c}<col style:width={widthOf(c)} />{/each}</colgroup>
      <thead><tr>{#each columns as c}<th class={c.kind ?? ''}>{c.head}</th>{/each}</tr></thead>
      <tbody>
        {#each groups as g (g.tx)}
          {@const moved = g.moves.flatMap((v) => model.machines[v.machine] ?? [])}
          <tr>
            <td class="num">{number(g.block)}</td>
            <td class="status"><Badge name={g.rung} title={HINT[g.rung]} /></td>
            <td class="nowrap">
              {#if moved.length > 4}
                <span title={listed(moved.map((m) => m.index + ' ' + m.name))}>{plural(moved.length, 'machine')}</span>
              {:else}
                {#each moved as m, i (m.index)}{i ? ', ' : ''}<a href={hrefOf(m.index)}>{m.index} {m.name}</a>{/each}
              {/if}
            </td>
            {#if !costs}
              <td class="one-line"><CopyText value={g.tx} text={brief(g.tx)} /></td>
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
