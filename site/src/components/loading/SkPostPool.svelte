<!-- PostPool.svelte before the operator has said what its pool holds. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';
</script>

<section>
  <h2>Operator's Pool</h2>
  <div class="act"><button type="button" class="primary post-pool sk" disabled>Batch</button><p class="note act-help"><Skeleton chars={64} /></p></div>
</section>
