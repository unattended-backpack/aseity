<!-- A machine's row (MachineRow.svelte) before the hub is read. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';
</script>

<div class="machine-row" data-sk-item>
  <div class="mr-line"><h3><Skeleton chars={14} /></h3><span class="use">Use Machine</span></div>
  <div class="mr-chips"><Skeleton chars={60} /></div>
  <p class="mr-about"><Skeleton chars={48} /></p>
  <div class="mr-line mr-low"><span><Skeleton chars={11} /></span><span class="mr-held"><Skeleton chars={12} /></span></div>
</div>
