<!-- A cell of the tape: its index, its value (or null if that is not known), and the character that value is. -->
<script lang="ts">
  import { number } from '../../lib/format';

  let { i, value, pointer, left }: { i: number; value: number | null; pointer: boolean; left?: string } = $props();

  const glyph = $derived(value !== null && value >= 33 && value < 127 ? String.fromCharCode(value) : '');
</script>

<div class="cell {value === null ? 'unknown' : value ? 'set' : 'zero'}{pointer ? ' dp' : ''}" style:left><i>{number(i)}</i><b>{value ?? '?'}</b><u>{glyph}</u></div>
