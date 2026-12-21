<!-- What is not known yet, standing in the box it will fill: as many characters wide as it will be, one line of the
     face around it high (site.css, `.sk`). -->
<script lang="ts">
  let { chars = 8 }: { chars?: number } = $props();
</script>

<span class="sk" style:width="{chars}ch" aria-hidden="true">&nbsp;</span>
