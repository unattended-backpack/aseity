<!-- What an embedded wallet asks before it does anything. -->
<script lang="ts">
  import { confirm } from '../lib/embedded/confirm.svelte';
  const asking = $derived(confirm.asking);
</script>

{#if asking}
  <div class="confirm-shade">
    <div class="confirm" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
      <h2 id="confirm-title">{asking.title}</h2>
      <p class="soft">From {asking.wallet}, an embedded wallet</p>
      <div class="lines">
        {#each asking.lines as line}<p class="line" class:warning={line.warning}>{line.warning ? '⚠ ' : ''}{line.text}</p>{/each}
      </div>
      <div class="row">
        <button type="button" class="primary" onclick={() => confirm.answer(true)}>{asking.button}</button>
        <button type="button" onclick={() => confirm.answer(false)}>Decline</button>
      </div>
    </div>
  </div>
{/if}
