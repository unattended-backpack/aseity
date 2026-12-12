<!-- A fact about this machine, read back from the chain: the standard's, for every kind. A fact program states
     `H(configuration, statement)`; a contract reads it with `MachineFact.heldAt` (the configuration pinned) or
     `holdsNow` (the machine stands there), and this gives what they take. -->
<script lang="ts">
  import { hub } from '../lib/hub.svelte';
  import type { Machine } from '../lib/survey';
  import Copy from './Copy.svelte';

  let { machine: m }: { machine: Machine } = $props();

  let program = $state('');
  let statement = $state('');
  let configuration = $state('');
  const word = (text: string) => /^0x[0-9a-fA-F]{64}$/.test(text.trim());

  interface Read {
    fact: string;
    root: string;
    index: number;
    path: string[];
    machines: { machine: number; kind: string; pinned: boolean; now: boolean }[];
  }
  const read = $derived.by((): Read | null | string => {
    const at = configuration.trim() || m.settled.configuration;
    if (!word(program) || !word(statement) || !word(at)) return 'a program, a statement and a configuration are each 0x and 64 hex digits';
    void hub.state?.settlements.length;
    try {
      return JSON.parse(hub.replica?.machineFact(program.trim(), at, statement.trim()) ?? 'null');
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }
  });
  const here = $derived(read && typeof read === 'object' ? read.machines.find((x) => x.machine === m.index) : undefined);
</script>

{#if m.tip}
<section class="folded">
  <details>
    <summary><h2>Facts about it</h2></summary>
    <p class="note">
      Read back a fact a program stated of this machine. The configuration is the settled one unless another is named.
    </p>
    <div class="field">
      <label><span>Program</span><input type="text" spellcheck="false" placeholder="0x and 64 hex digits" bind:value={program} /></label>
      <label><span>Statement</span><input type="text" spellcheck="false" placeholder="0x and 64 hex digits" bind:value={statement} /></label>
      <label><span>Configuration</span><input type="text" spellcheck="false" placeholder={m.settled.configuration} bind:value={configuration} /></label>
    </div>
    {#if typeof read === 'string'}
      {#if program || statement}<p class="note">{read}</p>{/if}
    {:else if !read}
      <p class="note">The hub has stated no such fact.</p>
    {:else}
      <p class="note good">
        Stated as fact {read.index} of the set {read.root}.
        {#if !here}It is of no configuration this machine stood at: another machine's.{:else}
          {here.now ? 'It holds now: the machine stands there.' : 'The machine has moved on since.'}
          {here.pinned ? 'The configuration is pinned, so it held there for good.' : 'The configuration is not pinned: pin it to read it with heldAt.'}
        {/if}
      </p>
      <p class="note mono">path [{read.path.join(', ')}] <Copy value={JSON.stringify(read)} icon /></p>
    {/if}
  </details>
</section>
{/if}
