<!-- Who holds the coins. -->
<script lang="ts">
  import { etherExact, number, plural, short } from '../../lib/format';
  import { wallets } from '../../lib/wallets.svelte';
  import type { CoinsTip } from './app';

  let { tip }: { tip: CoinsTip } = $props();

  const holders = $derived.by(() => {
    const owners = new Map<string, { owner: string; coins: number; sum: bigint }>();
    for (const coin of tip.coins) {
      const held = owners.get(coin.owner) ?? { owner: coin.owner, coins: 0, sum: 0n };
      held.coins += 1;
      held.sum += BigInt(coin.value);
      owners.set(coin.owner, held);
    }
    return [...owners.values()].sort((a, b) => (b.sum > a.sum ? 1 : b.sum < a.sum ? -1 : 0));
  });
  // Each holder's share of what the vault holds for the coins, in percent.
  const share = (sum: bigint) => (BigInt(tip.held ?? '0') > 0n ? Number((sum * 10000n) / BigInt(tip.held)) / 100 : 0);
</script>

<section>
  <div class="tape-head">
    <h2>Holders</h2>
    <span class="in-view">{etherExact(tip.held ?? '0')} Ether in {plural(tip.live, 'coin')}</span>
  </div>
  <div class="scroll holders">
    <table class="stack-sm">
      <thead><tr><th>Owner</th><th class="num">Coins</th><th class="num">Balance</th><th>Share</th></tr></thead>
      <tbody>
        {#each holders as { owner, coins, sum } (owner)}
          {@const mine = wallets.of(owner)}
          <tr>
            <td class="nowrap" data-head="Owner" title={owner}>{#if mine}{mine.name}{:else}<span class="mono">{short(owner)}</span>{/if}</td>
            <td class="num" data-head="Coins">{number(coins)}</td>
            <td class="num" data-head="Balance">{etherExact(sum)} Ether</td>
            <td data-head="Share"><div class="share" title="{share(sum).toFixed(1)}%"><div style:width="{share(sum)}%"></div></div></td>
          </tr>
        {:else}
          <tr class="empty-row"><td colspan="4" class="empty">No coins yet.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  <p class="note slot">{tip.coins.length < tip.live ? 'Counted over the first ' + number(tip.coins.length) + ' coins of ' + number(tip.live) + '.' : ''}</p>
</section>
