<!-- Said above a machine's own view: whether the operator holds entries for it that no batch has carried, and so
     whether the view shows the machine as it will be once they are posted or as the chain has it. Always said, in
     two lines kept for it, so that entries pooled or posted move nothing below. -->
<script lang="ts">
  import { plural } from '../lib/format';
  import type { Machine } from '../lib/survey';

  let { machine }: { machine: Machine } = $props();

  const count = $derived(machine.pending?.entries?.length ?? 0);
</script>

<p class="note slot2 pending-note">
  {#if count}
    Shown with {plural(count, 'pooled entry', 'pooled entries')} applied, as the machine will be once a batch posts
    {count === 1 ? 'it' : 'them'}; the chain does not have {count === 1 ? 'it' : 'them'} yet. Exits and settling go by the chain.
  {:else}
    Shown as the chain has it: no pooled entry waits for a batch.
  {/if}
</p>
