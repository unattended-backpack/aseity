<!-- The operator this browser uses. The same in the page and in the settings. -->
<script lang="ts">
  import { messageOf } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { link } from '../lib/link.svelte';
  import { suggestions } from '../lib/suggestions.svelte';
  import Suggested from './Suggested.svelte';

  let typed = $state(link.chosen);
  let refused = $state('');

  function use(address: string) {
    refused = '';
    try {
      link.use(address);
      typed = link.chosen;
      void hub.tick();
    } catch (error) {
      refused = messageOf(error);
    }
  }

  const good = $derived(link.phase === 'open');
  const network = $derived(hub.op?.network);
  const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
</script>

<h2>Operator</h2>
<p class="note">An operator proves messages and makes settlements ready for your signer to send. This page uses only the one that you specify explicitly.</p>
<form class="field" onsubmit={(event) => { event.preventDefault(); use(typed); }}>
  <div><input type="text" class="operator-address" aria-label="The operator's address" placeholder="wss://" spellcheck="false" autocomplete="off" bind:value={typed} /></div>
  <button type="submit">Use</button>
</form>
<Suggested list={suggestions.operator} />
<p class="note standing"><span class="dot {good ? 'ok' : 'bad'}"></span>{good ? 'Connected.' : 'Not connected.'}{#if link.chosen}<button type="button" class="copy" onclick={() => use('')}>Forget</button>{/if}{#if !link.skipped && !link.settled}<button type="button" class="copy" onclick={() => { link.skip(); typed = ''; }}>Skip</button>{/if}</p>
<p class="note bad">{refused || (link.phase === 'away' ? link.problem : '')}</p>
{#if good && hub.op}
  <p class="note">{network
    ? `It hears ${plural(network.peers, 'other operator')}: a message you hand it reaches theirs. It has relayed ${plural(network.relayed, 'message')}, refused ${network.refused}, taken ${plural(network.fetched, 'proof')} and ${plural(network.spans, 'span')} from peers, and given ${network.served} proofs.`
    : 'It is on no gossip network: a message you hand it reaches no other operator.'}</p>
{/if}
