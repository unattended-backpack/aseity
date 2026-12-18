<!-- Settle.svelte before the operator has said what waits to settle: its steps are known, and stand as they are. -->
<script lang="ts">
  import { STEPS } from '../../lib/steps';
  import Skeleton from '../Skeleton.svelte';
</script>

<section>
  <h2>Settle</h2>
  <div class="act"><button type="button" class="primary settle sk" disabled>Settle</button><p class="note act-help"><Skeleton chars={60} /></p></div>
  <p class="note slot"></p>
  <ul class="steps">
    {#each STEPS as [title, detail], i}
      <li>
        <span class="mark"></span>
        <div>
          <div>{title}</div>
          <div class="detail">{detail}</div>
          {#if i === 2}<div class="bar idle"><div></div></div>{/if}
        </div>
      </li>
    {/each}
  </ul>
  <p class="note slot"></p>
</section>
