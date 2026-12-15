<!-- The coin keys of the wallet's accounts, and what each holds on this machine: a payer pays one by its key. -->
<script lang="ts">
  import Copy from '../../components/Copy.svelte';
  import { number, plural, short } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import { wallets } from '../../lib/wallets.svelte';
  import { drawer } from '../../lib/drawer.svelte';
  import { worth } from './held';

  let { machine }: { machine: number } = $props();
  // Each wallet's key on this machine, learned when it is unlocked here.
  const here = $derived(wallets.on(machine));
  let failed = $state('');
  const learn = async (id: string) => {
    failed = '';
    try {
      await wallets.learn(id, machine);
    } catch (error) {
      failed = String((error as Error).message ?? error);
    }
  };
</script>

<section>
  <h2>Coin keys</h2>
  {#if here.length}
    <div class="scroll tight">
      <table id="coin-keys">
        <thead><tr><th>Wallet</th><th>Coin key</th><th class="num">Balance</th></tr></thead>
        <tbody>
          {#each here as w (w.id)}
            {@const owned = w.key ? hub.coinsOf(machine, w.key) : []}
            <tr>
              <td class="line">{w.name}</td>
              {#if w.key}
                <td class="nowrap"><span class="copyable"><span class="mono" title={w.key}>{short(w.key)}</span><Copy value={w.key} icon /></span></td>
                <td class="num">{number(worth(owned))}<span class="soft">{' in ' + plural(owned.length, 'coin')}</span></td>
              {:else}
                <td colspan="2"><button type="button" class="copy" onclick={() => learn(w.id)}>Learn its key here: it must be unlocked</button></td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="note">Each of the wallet's accounts holds a coin key: <button type="button" class="copy" onclick={() => drawer.show(true)}>make one in the wallet</button>.</p>
  {/if}
  {#if failed}<p class="note">{failed}</p>{/if}
  <p class="note low-note">Each embedded wallet's key on this machine, disclosed from its coin secret: one per machine, so no key links a wallet's coins across machines. A payer pays one by its key; spending its coins needs its wallet unlocked.</p>
</section>
