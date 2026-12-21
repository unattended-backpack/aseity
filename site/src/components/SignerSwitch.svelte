<!-- Which signer the page uses, beside the wallet's button: the page's own Ark (embedded, in the drawer) or the Ark
     extension (injected). One side is always the one in use, the embedded until the reader chooses the other; pressing
     the other side switches to it, and pressing the side in use does nothing. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { connection } from '../lib/connect.svelte';

  const injected = $derived(account.chosen === account.arkId);
  let switching = $state(false);
  async function use(which: 'embedded' | 'injected') {
    if ((which === 'injected') === injected || switching) return;
    switching = true;
    try {
      await (which === 'embedded' ? connection.useEmbedded() : connection.useInjected());
    } finally {
      switching = false;
    }
  }
</script>

<div class="signer-switch" role="group" aria-label="Signer">
  <button type="button" id="use-embedded" class:on={!injected} aria-pressed={!injected} title="Embedded: Ark runs in this page, in the drawer on the right; its keys are kept in this browser for this site" onclick={() => void use('embedded')}>
    <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="1.75" y="2.75" width="12.5" height="10.5" /><path d="M9.75 2.75v10.5" /></svg>Embedded</button>
  <button type="button" id="use-injected" class:on={injected} aria-pressed={injected} disabled={!injected && !account.ark}
    title={account.ark || injected ? 'Injected: your Ark browser extension; each request opens in its own window' : 'No Ark extension in this browser'} onclick={() => void use('injected')}>
    <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"><path d="M2.75 5.25h3a1.75 1.75 0 1 1 3.5 0h3v3a1.75 1.75 0 1 1 0 3.5v2.5h-9.5v-2.5a1.75 1.75 0 1 0 0-3.5z" /></svg>Injected</button>
</div>
