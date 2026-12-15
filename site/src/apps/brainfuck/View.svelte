<script lang="ts">
  import PostForm from '../../components/PostForm.svelte';
  import PostPool from '../../components/PostPool.svelte';
  import Settle from '../../components/Settle.svelte';
  import type { Machine, Model } from '../../lib/survey';
  import type { BrainfuckTip } from './app';
  import { EXAMPLES } from './tape';
  import Tape from './Tape.svelte';
  import PendingNote from '../../components/PendingNote.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  // As it will be once the entries the operator holds are posted.
  const tip = $derived((machine.pending?.tip ?? machine.tip) as BrainfuckTip);
</script>

<PendingNote {machine} />
<Tape {tip} machine={machine.index} />
<div class="actions">
  <PostForm machine={machine.index} first="Program" firstHint="+[>+<-]>." second="Program Input" secondHint="bytes the program reads" secondText examples={EXAMPLES} />
  <div class="side">
    <PostPool />
    <Settle {model} />
  </div>
</div>
