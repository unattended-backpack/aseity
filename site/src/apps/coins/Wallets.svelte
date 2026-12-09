<!-- The keys kept in this browser, and what each holds on one coins machine. -->
<script lang="ts" module>
  import { Note } from '../../lib/note.svelte';

  class Draft {
    name = $state('');
    note = new Note();
  }
</script>

<script lang="ts">
  import Copy from '../../components/Copy.svelte';
  import { messageOf, number, plural, short } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import { kept } from '../../lib/kept';
  import { wallets } from '../../lib/wallets.svelte';
  import { worth } from './slots';

  let { machine }: { machine: number } = $props();

  const draft = $derived(kept('machine ' + machine + ' wallets', () => new Draft()));

  function make() {
    try {
      const made = wallets.make(draft.name.trim());
      draft.name = '';
      draft.note.say(made.name + ' is ready.', 'good');
    } catch (error) {
      draft.note.say('No wallet made: ' + messageOf(error), 'bad');
    }
  }
</script>

<section>
  <h2>Wallets</h2>
  <div class="field">
    <div>
      <input type="text" id="wallet-name" placeholder="name of a new wallet" aria-label="Name of a new wallet" maxlength="40" spellcheck="false" bind:value={draft.name}
        onkeydown={(event) => { if (event.key === 'Enter') make(); }} />
    </div>
    <button type="button" id="wallet-new" onclick={make}>New wallet</button>
  </div>
  <p class="note {draft.note.kind}">{draft.note.text}</p>
  {#if wallets.list.length}
    <div class="scroll tight" style="margin-top:12px">
      <table id="wallets">
        <thead><tr><th>Name</th><th>Public Key</th><th class="num">Balance</th></tr></thead>
        <tbody>
          {#each wallets.list as w}
            {@const owned = hub.coinsOf(machine, w.key)}
            <tr>
              <td class="line">{w.name}</td>
              <td class="nowrap"><span class="copyable"><span class="mono" title={w.key}>{short(w.key)}</span><Copy value={w.key} icon /></span></td>
              <td class="num">{number(worth(owned))}<span class="soft">{' in ' + plural(owned.length, 'coin')}</span></td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <p class="note low-note">leanSPHINCS keys made in this browser and kept only here.</p>
</section>
