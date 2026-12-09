<!-- The wallet this page sends from, as Vigil has it: a button that connects, and then shows the account and opens its panel. -->
<script lang="ts">
  import { blo } from 'blo';
  import { account, Declined } from '../lib/account.svelte';
  import { messageOf } from '../lib/format';
  import Copy from './Copy.svelte';
  import Panel from './Panel.svelte';

  let asking = $state(false);
  let refused = $state('');
  let timer: ReturnType<typeof setTimeout> | undefined;

  const using = $derived(account.using);
  const brief = (address: string) => address.slice(0, 6) + '…' + address.slice(-4);

  async function connect() {
    clearTimeout(timer);
    refused = '';
    asking = true;
    try {
      await account.connect();
    } catch (error) {
      // Whoever declined knows it.
      if (!(error instanceof Declined)) {
        refused = messageOf(error);
        timer = setTimeout(() => (refused = ''), 6000);
      }
    }
    asking = false;
  }
</script>

{#snippet face(address: string)}<img class="face" src={blo(address as `0x${string}`, 20)} alt="" width="20" height="20" />{/snippet}

{#if using}
  <Panel name="The account this page sends from" id="account" look="connected">
    {#snippet button()}{@render face(using.address)}<span>{brief(using.address)}</span>{/snippet}
    <h2>Signer</h2>
    <div class="signer">{@render face(using.address)}<span class="mono" title={using.address}>{using.address.slice(0, 10)}…{using.address.slice(-8)}</span><Copy value={using.address} icon /></div>
    <button type="button" id="account-leave" onclick={() => account.leave()}>Disconnect</button>
  </Panel>
{:else}
  <div class="panel-of">
    <button type="button" id="account" disabled={asking} onclick={connect}>{asking ? 'Connecting' : 'Connect'}</button>
    {#if refused}<div class="panel" role="alert"><p class="note bad">{refused}</p></div>{/if}
  </div>
{/if}
