<script lang="ts">
  import PostForm from '../../components/PostForm.svelte';
  import Settle from '../../components/Settle.svelte';
  import type { Machine, Model } from '../../lib/survey';
  import type { BrainfuckTip } from './app';
  import Private from './Private.svelte';
  import { EXAMPLES } from './tape';
  import Tape from './Tape.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  const tip = $derived(machine.tip as BrainfuckTip);
</script>

<Tape {tip} machine={machine.index} />
<div class="actions">
  <PostForm machine={machine.index} first="Program" firstHint="+[>+<-]>." second="Program Input" secondHint="bytes the program reads" secondText examples={EXAMPLES} />
  <Settle {model} />
</div>
<div class="actions">
  <Private machine={machine.index} />
</div>
