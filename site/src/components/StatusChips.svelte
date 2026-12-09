<!-- How far along a machine's messages are: Vigil's chips, telescoped. With `onpick`, each is a button that goes to the
     last message on its rung. -->
<script lang="ts">
  import { number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { says, telescope, type Head } from '../lib/ladder';
  import Badge from './Badge.svelte';

  let { heads, onpick }: { heads: Head[]; onpick?: (index: number) => void } = $props();

  const chips = $derived(telescope(heads));
  const title = (h: Head) => says(h, hub.ethereum, hub.ethereumTrouble);
</script>

{#snippet chip(h: Head)}<Badge name={h.name} />·<b>{h.head === null ? 'none' : number(h.head)}</b>{/snippet}

{#if onpick}
  <span class="heads">
    {#each chips as h (h.name)}
      <button type="button" disabled={h.head === null} title={title(h)} onclick={() => onpick(h.head!)}>{@render chip(h)}</button>
    {/each}
  </span>
{:else}
  {#each chips as h (h.name)}<span title={title(h)}>{@render chip(h)}</span>{/each}
{/if}
