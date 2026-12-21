<!-- The page's toasts (lib/toasts.svelte.ts): at the bottom left, over the page, the newest lowest; each said in place
     as its work goes on, and dismissed by a press. -->
<script lang="ts">
  import { dismiss, toasts } from '../lib/toasts.svelte';
  import Copy from './Copy.svelte';
</script>

<div class="toasts" aria-live="polite">
  {#each toasts.list as t (t.id)}
    <!-- A press anywhere on it dismisses it, but on its copy button. -->
    <div class="toast {t.kind}" role="button" tabindex="0" title="Dismiss" onclick={() => dismiss(t.id)} onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && dismiss(t.id)}>
      <span class="toast-text">{t.text}</span>
      {#if t.tx}
        <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
        <span class="toast-tx" onclick={(e) => e.stopPropagation()}><span class="mono">{t.tx}</span><Copy value={t.tx} icon /></span>
      {/if}
    </div>
  {/each}
</div>
