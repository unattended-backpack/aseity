<!-- Said above a machine's own view while the operator holds entries for it that no batch has carried: the view shows
     the machine as it will be once they are posted, not as the chain has it. With none, nothing is said. -->
<script lang="ts">
  import { plural } from '../lib/format';
  import type { Machine } from '../lib/survey';

  let { machine }: { machine: Machine } = $props();

  const count = $derived(machine.pending?.entries?.length ?? 0);
</script>

{#if count}
  <p class="note pending-note">
    Shown with {plural(count, 'pooled entry', 'pooled entries')} applied, as the machine will be once a batch posts
    {count === 1 ? 'it' : 'them'}; the chain does not have {count === 1 ? 'it' : 'them'} yet. Exits and settling go by the chain.
  </p>
{/if}
