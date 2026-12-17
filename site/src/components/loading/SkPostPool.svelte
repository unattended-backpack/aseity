<!-- PostPool.svelte before the operator has said what its pool holds. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';
</script>

<section>
  <h2>Post</h2>
  <div class="row"><button type="button" class="primary post-pool sk" disabled>Post</button></div>
  <p class="note slot3"><Skeleton chars={64} /></p>
  <p class="note slot slot2"></p>
  <p class="note slot tx"></p>
</section>
