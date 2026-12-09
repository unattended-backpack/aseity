<!-- The proof of a message, in this browser if it is kept here, or to be asked of the operator. -->
<script lang="ts">
  import { number } from '../lib/format';
  import { setOperator } from '../lib/cog';
  import { link } from '../lib/link.svelte';
  import { proofs } from '../lib/proofs.svelte';
  import type { Message } from '../lib/survey';

  let { message: e }: { message: Message } = $props();

  const key = $derived(proofs.key(e.machine, e.index));
  const bytes = $derived(proofs.held.get(key));
  const none = $derived(proofs.none.get(key));
</script>

{#if bytes !== undefined || none || e.rung === 'proven' || e.rung === 'posted'}
  <p class="fact">
    <b>Proof</b>
    <span>
      {#if bytes !== undefined}{number(bytes)} bytes, kept in this browser{' '}<button type="button" class="copy" onclick={() => proofs.save(e.machine, e.index)}>save</button>
      {:else if none}{none}
      {:else if proofs.asked.has(key)}asked for
      {:else if link.phase !== 'open'}<button type="button" class="copy" onclick={setOperator}>Set Operator</button>
      {:else if e.rung !== 'proven'}not proven yet
      {:else}<button type="button" class="copy" onclick={() => proofs.ask(e.machine, e.index)}>keep it in this browser</button>{/if}
    </span>
  </p>
{/if}
