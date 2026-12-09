<script lang="ts">
  import PostForm from '../../components/PostForm.svelte';
  import { listed } from '../../lib/format';
  import type { Machine, Model } from '../../lib/survey';
  import { APPS } from '..';

  let { machine }: { model: Model; machine: Machine } = $props();
</script>

<section>
  <h2>{machine.name}</h2>
  <p class="about">
    {#if machine.foreign}
      Anyone can create a machine on the hub, of any type. This page runs {listed(Object.values(APPS).map((app) => app.name))}; this machine runs something else, so what follows is what the hub
      itself knows: the messages posted to it, as bytes, and how far it has settled.
    {:else}
      This machine is of a type the page runs, but starts from a state of its own rather than that type's first one, so the page cannot say what its messages did. What follows is what the hub itself
      knows of it.
    {/if}
  </p>
</section>
<div class="stack">
  <PostForm machine={machine.index} first="First part" firstHint="the message's first string of bytes" second="Second part" secondHint="its second"
    note="What they mean is up to the machine's app." />
</div>
