<script lang="ts">
  let { name, title }: { name: string; title?: string } = $props();
</script>

<span class="badge {name}" {title}>{name}</span>
