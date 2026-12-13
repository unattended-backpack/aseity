<!-- The coin keys of the embedded wallets, and what each holds on this machine: a payer pays one by its key. -->
<script lang="ts">
  import Copy from '../../components/Copy.svelte';
  import { number, plural, short } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import { wallets } from '../../lib/wallets.svelte';
  import { worth } from './held';

  let { machine }: { machine: number } = $props();
</script>

<section>
  <h2>Coin keys</h2>
  {#if wallets.list.length}
    <div class="scroll tight">
      <table id="coin-keys">
        <thead><tr><th>Wallet</th><th>Coin key</th><th class="num">Balance</th></tr></thead>
        <tbody>
          {#each wallets.list as w (w.key)}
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
  {:else}
    <p class="note">Each embedded wallet holds a coin key: make one in Embedded wallets.</p>
  {/if}
  <p class="note low-note">leanSPHINCS keys, one for each embedded wallet, derived from its secret. A payer pays one by its key; signing for its coins needs its wallet unlocked.</p>
</section>
