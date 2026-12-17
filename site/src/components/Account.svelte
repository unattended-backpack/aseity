<!-- The wallet's button, at the page's top right: it opens and shuts the wallet drawer (WalletDrawer.svelte), and
     shows the account the page sends from, once one is unlocked; skeleton while the wallet of the last visit answers. -->
<script lang="ts">
  import { blo } from 'blo';
  import { account } from '../lib/account.svelte';
  import { drawer } from '../lib/drawer.svelte';
  import { known } from '../lib/known.svelte';
  import Skeleton from './Skeleton.svelte';

  const using = $derived(account.using);
  const brief = (address: string) => address.slice(0, 6) + '…' + address.slice(-4);
</script>

<div class="panel-of">
  <button type="button" id="account" class:connected={!!using} aria-expanded={drawer.open} aria-controls="wallet-drawer"
    title={using ? using.name + ': ' + using.address : 'Open the wallet'} onclick={() => drawer.toggle()}>
    {#if using}
      <img class="face" src={blo(using.address as `0x${string}`, 20)} alt="" width="20" height="20" />
      <span>{brief(using.address)}</span>
    {:else if !known.wallet}
      <Skeleton chars={11} />
    {:else}
      <span>Connect</span>
    {/if}
  </button>
</div>
