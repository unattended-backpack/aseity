<!-- The view before the hub is read: the first visit's choice, the hub's view or a machine's, in skeleton. With `at`
     "every", the page as it loads (index.astro): every one of them at once, each list at its longest, for its script to
     choose from and cut (site.css, `[data-sk-at]`). -->
<script lang="ts">
  import { CAP, DEFAULT_MACHINE, type MachineShape, type Shape } from '../../lib/shape';
  import { drawEvery } from './every';
  import SkHub from './SkHub.svelte';
  import SkMachine from './SkMachine.svelte';
  import SkWelcome from './SkWelcome.svelte';

  let { at, shape, machine = DEFAULT_MACHINE }: { at: 'welcome' | 'hub' | 'machine' | 'every'; shape: Shape; machine?: MachineShape } = $props();

  // Drawn once, as the page loads: `at` does not change.
  // svelte-ignore state_referenced_locally
  if (at === 'every') drawEvery();
  const longest: Shape = { cards: Array(CAP.cards).fill(false), more: true, rows: CAP.rows, settlements: CAP.settlements, costs: false, keys: CAP.keys, machines: {} };
  const of = (kind: string | null): MachineShape => ({ kind, tip: true, chips: CAP.chips, exits: CAP.exits, rows: CAP.rows, settlements: CAP.settlements, costs: false, holders: CAP.holders });
</script>

{#if at === 'every'}
  <div class="contents" data-sk-at="welcome"><SkWelcome /></div>
  <div class="contents" data-sk-at="hub"><SkHub shape={longest} /></div>
  {#each ['brainfuck', 'coins', 'shielded', 'other'] as kind}
    <div class="contents" data-sk-at="machine" data-sk-kind={kind}><SkMachine m={of(kind === 'other' ? null : kind)} keys={CAP.keys} /></div>
  {/each}
{:else if at === 'welcome'}
  <SkWelcome />
{:else if at === 'hub'}
  <SkHub {shape} />
{:else}
  <SkMachine m={machine} keys={shape.keys} />
{/if}
