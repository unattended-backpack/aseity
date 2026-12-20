<!-- The states pinned on the hub for this machine, newest first, which a withdrawal or a fact reads for good, and the
     state it is settled at if that is not pinned; and the pin, which pins the state it is settled at. The standard's. -->
<script lang="ts">
  import { brief, number } from '../lib/format';
  import { factAt } from '../lib/factat.svelte';
  import { hub } from '../lib/hub.svelte';
  import { kept } from '../lib/kept';
  import { Note } from '../lib/note.svelte';
  import { canPost } from '../lib/posting';
  import { sendNoted } from '../lib/send';
  import type { Machine } from '../lib/survey';
  import type { At, Hex } from '../lib/types';
  import { pinCalldata } from '../lib/wasm';
  import CopyText from './CopyText.svelte';

  let { machine: m }: { machine: Machine } = $props();

  const note = $derived(kept('machine ' + m.index + ' pins', () => new Note()));
  const pinnedHere = $derived(m.pins.some((p) => p.configuration === m.settled.configuration));
  // The block the machine came to the state it is settled at: its last settlement's, or its creation's.
  const settledAt = $derived(m.settlements.at(-1)?.at.block ?? m.created.block);
  const rows = $derived<{ configuration: Hex; block: number; at: At | null }[]>([
    ...(pinnedHere ? [] : [{ configuration: m.settled.configuration, block: settledAt, at: null }]),
    ...[...m.pins].reverse().map((p) => ({ configuration: p.configuration, block: p.at.block, at: p.at })),
  ]);

  const pin = () => sendNoted(note, 'Pinned', { to: hub.cfg!.hub, data: pinCalldata(m.index) });
  // A row pressed gives its state to Verify a Fact, which the page shows for a machine it runs.
  function pressed(event: MouseEvent, configuration: Hex) {
    if (!m.tip || (event.target as Element).closest('button')) return;
    factAt.of[m.index] = configuration;
    document.getElementById('fact-at')?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
</script>

<section>
  <h2>Pinned States</h2>
  <p class="about">
    A pin records on the hub, for good, that this machine stood at a state. A withdrawal and a fact can read the state
    the machine is settled at with no pin, until a settlement moves it on; a pinned state stays readable forever. A pin
    pins the state the machine is settled at.{#if m.tip} Press a row to look up a fact at its state.{/if}
  </p>
  <div class="scroll window">
    <table class="fixed stack-md">
      <colgroup><col style:width="calc(10ch + 16px)" /><col /><col style:width="calc(20ch + 16px)" /></colgroup>
      <thead><tr><th class="num">Block</th><th>State</th><th>Transaction</th></tr></thead>
      <tbody data-pins>
        {#each rows as r (r.configuration)}
          <!-- svelte-ignore a11y_click_events_have_key_events -->
          <tr class:pick={!!m.tip} onclick={(event) => pressed(event, r.configuration)}>
            <td class="num" data-head="Block">{number(r.block)}</td>
            <td class="one-line" data-head="State"><CopyText value={r.configuration} text={brief(r.configuration)} /></td>
            <td class="one-line" data-head="Transaction">{#if r.at}<CopyText value={r.at.tx} text={brief(r.at.tx)} />{:else}<span class="soft">settled, not pinned</span>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="field pin-tool">
    <button type="button" class="pin" class:busy={note.busy} disabled={!canPost() || note.busy || pinnedHere} onclick={pin}>
      {pinnedHere ? 'State Pinned' : 'Pin the State'}
    </button>
  </div>
</section>
