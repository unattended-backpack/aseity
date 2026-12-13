<!-- How this page reads the chain: the wallet, or an RPC URL. The same in the page and in the settings. -->
<script lang="ts">
  import { account, Declined } from '../lib/account.svelte';
  import { messageOf } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { reads } from '../lib/reads.svelte';
  import { suggestions } from '../lib/suggestions.svelte';
  import Suggested from './Suggested.svelte';

  let typed = $state(reads.url);
  let refused = $state('');
  let busy = $state<'' | 'wallet' | 'url'>('');

  const good = $derived(reads.from !== null && hub.state !== null && !hub.trouble);
  // The wallet is connected, and to the wrong chain.
  const lost = $derived(reads.from === 'wallet' && hub.trouble !== null);

  async function attempt(what: 'wallet' | 'url', go: () => Promise<void>) {
    refused = '';
    busy = what;
    try {
      await go();
    } catch (error) {
      if (!(error instanceof Declined)) refused = messageOf(error);
    }
    busy = '';
    void hub.tick();
  }
  const connect = () => attempt('wallet', () => (account.using ? account.arrive() : account.connect()));
  const use = (url: string) => attempt('url', async () => {
    await reads.use(url);
    typed = reads.url;
  });
</script>

<h2>Ethereum RPC</h2>
<p class="note">This page reads Ethereum through Ark, when it is in this browser, or an RPC URL that you specify explicitly.</p>
<!-- Ark reads through its own node; an embedded wallet reads through the page's, so it is no way to read. -->
{#if (account.ark && !account.using) || (lost && account.chosen === 'box.sigil.ark')}
  <button type="button" class="primary wide-button" disabled={busy !== ''} onclick={connect}>{busy === 'wallet' ? 'Connecting' : lost ? 'Switch to chain ' + hub.cfg?.chain : 'Read through Ark'}</button>
{/if}
<form class="field" onsubmit={(event) => { event.preventDefault(); void use(typed); }}>
  <div><input type="text" aria-label="An Ethereum RPC URL" placeholder="https://" spellcheck="false" autocomplete="off" bind:value={typed} /></div>
  <button type="submit" disabled={busy !== ''}>{busy === 'url' ? 'Checking' : 'Use'}</button>
</form>
<Suggested list={suggestions.rpc} />
<p class="note standing"><span class="dot {good ? 'ok' : 'bad'}"></span>{good ? 'Connected.' : 'Not connected.'}{#if reads.url}<button type="button" class="copy" onclick={() => use('')}>Forget</button>{/if}</p>
<p class="note bad">{refused || (lost ? hub.trouble : '')}</p>
