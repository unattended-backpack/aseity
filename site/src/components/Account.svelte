<!-- The wallet this page sends from, as Vigil has it: the account and its panel, or the way to Embedded wallets. -->
<script lang="ts">
  import { blo } from 'blo';
  import { account } from '../lib/account.svelte';
  import Copy from './Copy.svelte';
  import Panel from './Panel.svelte';

  const using = $derived(account.using);
  const brief = (address: string) => address.slice(0, 6) + '…' + address.slice(-4);
</script>

{#snippet face(address: string)}<img class="face" src={blo(address as `0x${string}`, 20)} alt="" width="20" height="20" />{/snippet}

{#if using}
  <Panel name="The account this page sends from" id="account" look="connected">
    {#snippet button()}{@render face(using.address)}<span>{brief(using.address)}</span>{/snippet}
    <h2>Signer</h2>
    <p class="soft">{using.name}</p>
    <div class="signer">{@render face(using.address)}<span class="mono" title={using.address}>{using.address.slice(0, 10)}…{using.address.slice(-8)}</span><Copy value={using.address} icon /></div>
    <p class="note">Choose another in <a href="#embedded" onclick={(e) => { e.preventDefault(); document.getElementById('embedded')?.scrollIntoView({ behavior: 'smooth' }); }}>Embedded wallets</a>.</p>
    <button type="button" id="account-leave" onclick={() => account.leave()}>Disconnect</button>
  </Panel>
{:else}
  <div class="panel-of">
    <button type="button" id="account" onclick={() => document.getElementById('embedded')?.scrollIntoView({ behavior: 'smooth' })}>Choose a wallet</button>
  </div>
{/if}
