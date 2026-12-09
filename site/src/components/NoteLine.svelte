<!-- What a form says under itself, with the transaction of a post that was mined. -->
<script lang="ts">
  import type { Note } from '../lib/note.svelte';
  import Copy from './Copy.svelte';

  let { note }: { note: Note } = $props();
</script>

<p class="note {note.kind}">{note.text}</p>
{#if note.tx}<p class="note tx"><span class="mono">{note.tx}</span><Copy value={note.tx} icon /></p>{/if}
