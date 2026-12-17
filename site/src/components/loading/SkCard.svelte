<!-- A machine's card (MachineCard.svelte) before the hub is read. Not `.card`: a card is a machine found. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';

  let { small = false }: { small?: boolean } = $props();
</script>

<div class="card-sk" data-sk-item>
  <div class="line top-line">
    <h3><Skeleton chars={14} /></h3>
    <span class="pulse"><Skeleton chars={14} /><span class="use">Use Machine</span></span>
  </div>
  {#if !small}<div class="glance sk" data-sk-glance></div>{/if}
  <div class="line low">
    <span><Skeleton chars={40} /></span>
    <span><Skeleton chars={10} /></span>
  </div>
</div>
