<script lang="ts">
  import { tag, type Cell } from './held';

  let { cell }: { cell: Cell } = $props();
</script>

<div class="coin {cell.kind}" title={cell.title}><i>{tag(cell.id)}</i><b>{cell.value}</b><u>{cell.owner}</u></div>
