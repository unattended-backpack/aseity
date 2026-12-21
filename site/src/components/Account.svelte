<!-- The wallet's button, at the page's top right, beside the signer switch: it says where the signer in use stands and
     shows the account the page sends from, once one is unlocked; skeleton while the signer of the last visit answers.
     With the page's own Ark it opens and shuts the drawer (WalletDrawer.svelte); with the extension, it opens Ark's own
     window (or its side panel), or, not connected, asks Ark to connect the page. -->
<script lang="ts">
  import { blo } from 'blo';
  import { account } from '../lib/account.svelte';
  import { connection } from '../lib/connect.svelte';
  import { drawer } from '../lib/drawer.svelte';
  import { wallets } from '../lib/embedded/wallets.svelte';
  import Skeleton from './Skeleton.svelte';

  const using = $derived(account.using);
  const injected = $derived(account.chosen === account.arkId);
  // The address's first six hex digits and its last six: the whole of it is in the title, and in the wallet.
  const brief = (address: string) => address.slice(0, 8) + '…' + address.slice(-6);
  // What the button says without an account: null while the signer has not answered yet.
  const said = $derived(
    injected ? (account.pending ? null : 'Connect')
    : !wallets.state ? null
    : wallets.state.stage === 'locked' ? 'Unlock'
    : 'Create Account');
  let asking = $state(false);
  async function press() {
    if (!injected || using) return connection.showWallet(true);
    asking = true;
    try {
      await connection.openWallet();
    } finally {
      asking = false;
    }
  }
</script>

<div class="panel-of">
  <button type="button" id="account" class:connected={!!using} class:busy={asking} aria-expanded={injected ? undefined : drawer.open} aria-controls={injected ? undefined : "wallet-drawer"}
    title={using ? using.name + ': ' + using.address : injected ? 'Ask Ark to connect this page' : 'Open the wallet'} onclick={() => void press()}>
    {#if using}
      <img class="face" src={blo(using.address as `0x${string}`, 24)} alt="" width="24" height="24" />
      <span>{brief(using.address)}</span>
    {:else if said === null}
      <Skeleton chars={17} />
    {:else}
      <span>{said}</span>
    {/if}
  </button>
</div>
