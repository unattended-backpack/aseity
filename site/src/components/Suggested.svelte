<!-- Addresses to copy into the box above. -->
<script lang="ts">
  import Copy from './Copy.svelte';

  let { list }: { list: string[] } = $props();
</script>

{#if list.length}
  <div class="suggested">
    {#each list as address (address)}<div><span class="mono">{address}</span><Copy value={address} icon /></div>{/each}
  </div>
{/if}
