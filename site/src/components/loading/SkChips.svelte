<!-- A machine's chips in the status line (StatusChips.svelte) before its messages are read. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';

  let { count }: { count: number } = $props();
</script>

<span class="heads" data-sk-list="chips">{#each { length: count }}<span data-sk-item><Skeleton chars={11} /></span>{/each}</span>
