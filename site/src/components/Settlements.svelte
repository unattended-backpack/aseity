<!-- The settlements, all of them or those that moved one machine: what the chain says of each, one line a row. -->
<script lang="ts">
  import { brief, number } from '../lib/format';
  import { HINT } from '../lib/ladder';
  import { hrefOf } from '../lib/route.svelte';
  import type { Model } from '../lib/survey';
  import Badge from './Badge.svelte';
  import CopyText from './CopyText.svelte';
  import SettledMachines from './SettledMachines.svelte';
  import { SETTLEMENT_COLUMNS, widthOf } from '../lib/columns';

  let { model, only = null }: { model: Model; only?: number | null } = $props();

  const groups = $derived(model.settlements.filter((g) => only === null || g.moves.some((v) => v.machine === only)).reverse());
  const columns = SETTLEMENT_COLUMNS;
  /** The settlements whose machines are listed whole under their row. */
  let opened = $state<Record<string, boolean>>({});
</script>

<section>
  <h2>Settlements</h2>
  <div class="scroll">
    <table class="wide fixed stack-md">
      <colgroup>{#each columns as c}<col style:width={widthOf(c)} />{/each}</colgroup>
      <thead><tr>{#each columns as c}<th class={c.kind ?? ''}>{c.head}</th>{/each}</tr></thead>
      <tbody>
        {#each groups as g (g.tx)}
          {@const moved = g.moves.flatMap((v) => model.machines[v.machine] ?? [])}
          <tr>
            <td class="num" data-head="Block">{number(g.block)}</td>
            <td class="status" data-head="Status"><Badge name={g.rung} title={HINT[g.rung]} /></td>
            <td class="one-line" data-head="Machines"><SettledMachines {moved} open={!!opened[g.tx]} toggle={() => (opened[g.tx] = !opened[g.tx])} /></td>
            <td class="one-line" data-head="Transaction"><CopyText value={g.tx} text={brief(g.tx)} /></td>
          </tr>
          {#if opened[g.tx]}
            <tr class="settled-list">
              <td colspan={columns.length}>{#each moved as m, i (m.index)}{i ? ', ' : ''}<a href={hrefOf(m.index)}>{m.index} {m.name}</a>{/each}</td>
            </tr>
          {/if}
        {:else}
          <tr class="empty-row">
            <td colspan={columns.length} class="empty">{only === null ? 'Nothing settled yet.' : 'Nothing settled yet: the hub holds the configuration this machine started from.'}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</section>
