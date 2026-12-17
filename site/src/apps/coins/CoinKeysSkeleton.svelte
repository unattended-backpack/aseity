<!-- The coin keys' table before the wallet has read its accounts: a row of skeleton for each it had last time. -->
<script lang="ts">
  import Skeleton from '../../components/Skeleton.svelte';

  let { rows }: { rows: number } = $props();
</script>

<div class="scroll tight">
  <table>
    <thead><tr><th>Wallet</th><th>Coin key</th><th class="num">Balance</th></tr></thead>
    <tbody data-sk-list="keys">
      {#each { length: rows }}
        <tr data-sk-item><td class="line"><Skeleton chars={10} /></td><td class="nowrap"><span class="copyable"><Skeleton chars={13} /><span class="sk icon-sk"></span></span></td><td class="num"><Skeleton chars={12} /></td></tr>
      {/each}
    </tbody>
  </table>
</div>
