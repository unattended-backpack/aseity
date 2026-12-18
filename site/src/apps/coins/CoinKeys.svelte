<!-- The coin keys of the wallet's accounts, and what each holds on this machine: a payer pays one by its key. -->
<script lang="ts">
  import { toast } from '../../lib/toasts.svelte';
  import Copy from '../../components/Copy.svelte';
  import { etherExact, number, plural, short } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import { wallets } from '../../lib/wallets.svelte';
  import { connection } from '../../lib/connect.svelte';
  import { worth } from './held';
  import { wallets as embedded } from '../../lib/embedded/wallets.svelte';
  import { lastShape } from '../../lib/shape';
  import CoinKeysSkeleton from './CoinKeysSkeleton.svelte';

  let { machine }: { machine: number } = $props();
  // Each wallet's key on this machine, learned when it is unlocked here.
  const here = $derived(wallets.on(machine));
  // Until the wallet has read its accounts, a row of skeleton stands for each it had last time.
  const listed = $derived(embedded.state !== null);
  const rows = lastShape().keys;
  let failed = $state('');
  let learning = $state<string | null>(null);
  const learn = async (id: string) => {
    failed = '';
    learning = id;
    try {
      await wallets.learn(id, machine);
    } catch (error) {
      failed = String((error as Error).message ?? error);
    }
    learning = null;
  };

  // What went wrong, in a toast.
  $effect(() => {
    if (failed) toast(failed, 'bad');
  });
</script>

<section>
  <h2>Coin keys</h2>
  {#if !listed && rows}
    <CoinKeysSkeleton {rows} />
  {:else if here.length}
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
                <td class="num">{etherExact(worth(owned))} Ether<span class="soft">{' in ' + plural(owned.length, 'coin')}</span></td>
              {:else}
                <td colspan="2"><button type="button" class="copy" class:busy={learning === w.id} disabled={learning !== null} onclick={() => learn(w.id)}>Learn Its Key Here: It Must Be Unlocked</button></td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="note">Each of the wallet's accounts holds a coin key: <button type="button" class="copy" onclick={() => connection.showWallet()}>make one in the wallet</button>.</p>
  {/if}
  <p class="note low-note">Each embedded wallet's key on this machine, disclosed from its coin secret: one per machine, so no key links a wallet's coins across machines. A payer pays one by its key; spending its coins needs its wallet unlocked.</p>
</section>
