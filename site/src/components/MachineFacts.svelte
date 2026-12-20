<!-- A fact about this machine, read back from the chain: the standard's, for every kind. A fact program states
     `H(configuration, statement)`; a contract reads it with `MachineFact.heldAt` (the configuration pinned) or
     `holdsNow` (the machine stands there), and this gives what they take. -->
<script lang="ts">
  import { factAt } from '../lib/factat.svelte';
  import { hub } from '../lib/hub.svelte';
  import type { Machine } from '../lib/survey';
  import Copy from './Copy.svelte';

  let { machine: m }: { machine: Machine } = $props();

  let program = $state('');
  let statement = $state('');
  const configuration = $derived(factAt.of[m.index] ?? '');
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
    if (!word(program) || !word(statement) || !word(at)) return 'The fact program, the statement and the state are each 0x and 64 hex digits.';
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
<section>
    <h2>Verify a Fact</h2>
    <p class="about">
      A fact program proves a statement about this machine's state, such as how much an account holds in it, and the hub
      records it when a settlement carries the proof. A contract then trusts the statement without running the machine:
      with <code>MachineFact.heldAt</code> it held in a pinned state, with <code>holdsNow</code> it holds in the state the
      machine stands at. Look one up here by its fact program's hash and the statement's.
    </p>
    <div class="field">
      <label><span>Fact Program</span><input type="text" spellcheck="false" placeholder="0x and 64 hex digits" bind:value={program} /></label>
      <label><span>Statement</span><input type="text" spellcheck="false" placeholder="0x and 64 hex digits" bind:value={statement} /></label>
      <label><span>State (the settled state if empty)</span><input id="fact-at" type="text" spellcheck="false" placeholder={m.settled.configuration} bind:value={() => configuration, (v) => (factAt.of[m.index] = v)} /></label>
    </div>
    {#if typeof read === 'string'}
      {#if program || statement}<p class="note">{read}</p>{/if}
    {:else if !read}
      <p class="note">The hub has recorded no such fact.</p>
    {:else}
      <p class="note good">
        Recorded as fact {read.index} of the set {read.root}.
        {#if !here}It is about another machine, not this one.{:else}
          {here.now ? 'It holds now: the machine stands at that state.' : 'The machine has moved on from that state since.'}
          {here.pinned ? 'That state is pinned, so heldAt reads it for good.' : 'That state is not pinned: pin it under Pinned States to read it with heldAt.'}
        {/if}
      </p>
      <p class="note mono">path [{read.path.join(', ')}] <Copy value={JSON.stringify(read)} icon /></p>
    {/if}
</section>
{/if}
