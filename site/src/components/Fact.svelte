<!-- A value under its name. -->
<script lang="ts">
  let { label, value }: { label: string; value: string } = $props();
</script>

<p class="fact"><b>{label}</b><span>{value}</span></p>
