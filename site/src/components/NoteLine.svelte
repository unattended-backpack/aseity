<!-- What a form says under itself, with the transaction of a post that was mined. Both lines are kept while empty, so
     that saying something moves nothing. -->
<script lang="ts">
  import type { Note } from '../lib/note.svelte';
  import Copy from './Copy.svelte';

  let { note }: { note: Note } = $props();
</script>

<p class="note slot {note.kind}">{note.text}</p>
<p class="note slot tx">{#if note.tx}<span class="mono">{note.tx}</span><Copy value={note.tx} icon />{/if}</p>
