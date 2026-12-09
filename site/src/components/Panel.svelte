<!-- A button at the top of the page with a panel under it. A click outside the two, or Escape, shuts it. -->
<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    /** What the panel is, for whoever cannot see the button. */
    name: string;
    id: string;
    look?: string;
    /** Told when it opens. */
    opened?: () => void;
    button: Snippet;
    children: Snippet;
  }
  let { name, id, look = '', opened, button, children }: Props = $props();

  let open = $state(false);
  let within = $state<HTMLElement>();
  let toggle = $state<HTMLButtonElement>();

  function pressed() {
    open = !open;
    if (open) opened?.();
  }
</script>

<svelte:document
  onclick={(event) => { if (open && within && !event.composedPath().includes(within)) open = false; }}
  onkeydown={(event) => { if (open && event.key === 'Escape') { open = false; toggle?.focus(); } }} />

<div class="panel-of" bind:this={within}>
  <button type="button" class={look} {id} title={name} aria-label={name} aria-expanded={open} bind:this={toggle} onclick={pressed}>{@render button()}</button>
  {#if open}<div class="panel" role="group" aria-label={name}>{@render children()}</div>{/if}
</div>
