<!-- What a form says under itself, with the transaction of a post that was mined. Both lines are kept while empty, so
     that saying something moves nothing. -->
<script lang="ts">
  import type { Note } from '../lib/note.svelte';
  import Copy from './Copy.svelte';

  /** The lines kept for what it says: as many as its longest word of success takes in its column. */
  let { note, lines = 1 }: { note: Note; lines?: 1 | 2 | 3 } = $props();
</script>

<p class="note slot {lines > 1 ? 'slot' + lines : ''} {note.kind}">{note.text}</p>
<p class="note slot tx">{#if note.tx}<span class="mono">{note.tx}</span><Copy value={note.tx} icon />{/if}</p>
