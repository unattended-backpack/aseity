<script lang="ts">
  let { value, icon = false }: { value: string; icon?: boolean } = $props();

  let label = $state('copy');
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      label = 'copied';
    } catch {
      label = 'not copied';
    }
    setTimeout(() => (label = 'copy'), 1500);
  }
</script>

{#if icon}
  <button type="button" class="icon copy-icon" title={label} aria-label={label} onclick={copy}>
    <svg aria-hidden="true" viewBox="0 0 20 20" fill="none">
      {#if label === 'copied'}<path d="M12.78 7.28a.75.75 0 0 0-1.06-1.06l-6.97 6.97-3.47-3.47a.75.75 0 0 0-1.06 1.06l4 4a.75.75 0 0 0 1.06 0l7.5-7.5Z" fill="currentColor" />
      {:else}<path d="M8.597 3H1.228C.55 3 0 3.57 0 4.273v8.909h1.228v-8.91h7.369V3Zm1.842 2.545H3.684c-.678 0-1.228.57-1.228 1.273v8.91c0 .702.55 1.272 1.228 1.272h6.755c.678 0 1.228-.57 1.228-1.273V6.818c0-.703-.55-1.273-1.228-1.273Zm0 10.182H3.684V6.818h6.755v8.91Z" fill="currentColor" stroke="currentColor" stroke-width=".3" />{/if}
    </svg>
  </button>
{:else}
  <button type="button" class="copy" onclick={copy}>{label}</button>
{/if}
