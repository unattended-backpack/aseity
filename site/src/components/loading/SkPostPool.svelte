<!-- PostPool.svelte before the operator has said what its pool holds. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';
</script>

<section>
  <h2>Post</h2>
  <div class="act"><button type="button" class="primary post-pool sk" disabled>Post</button><p class="note act-help"><Skeleton chars={64} /></p></div>
  <p class="note slot"></p>
  <p class="note slot tx"></p>
</section>
