<script lang="ts">
  import { short } from '../../lib/format';
  import type { Machine } from '../../lib/survey';

  let { machine }: { machine: Machine } = $props();
</script>

<p>{machine.foreign ? 'App ' + short(machine.id) : 'Starts elsewhere than the app does'}</p>
