<!-- Post a message to a machine: one string of bytes, typed as text or in hex. A machine whose message has parts asks
     for each (Brainfuck's program and its input) and `join` lays them out as the one message it reads. -->
<script lang="ts" module>
  import { Note } from '../lib/note.svelte';

  class Draft {
    message = $state('');
    input = $state('');
    hex = $state(false);
    /** The Ether sent with it, as typed, through the vault: the machine holds it, and pays it back as its kind says. */
    wei = $state('');
    note = new Note();
  }
</script>

<script lang="ts">
  import { number, typedHex, utf8, weiOfEther } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { kept } from '../lib/kept';
  import { canPost } from '../lib/posting';

  interface Props {
    machine: number;
    /** What the first box holds, and what stands in it while it is empty. */
    label: string;
    hint: string;
    /** A second box, always text, for what `join` lays out after the first. */
    input?: { label: string; hint: string };
    join?: (first: Uint8Array, input: Uint8Array) => Uint8Array;
    note?: string;
    examples?: [name: string, first: string, input: string][];
  }
  let { machine, label, hint, input, join, note = '', examples }: Props = $props();

  const draft = $derived(kept('machine ' + machine + ' draft', () => new Draft()));
  const most = $derived(hub.state?.limits.bytes ?? 32767);
  // The message as typed: the first box as text, or in hex where it may be, and the second laid out after it.
  const message = (): Uint8Array => {
    const first = draft.hex && !examples ? typedHex(draft.message) : utf8(draft.message);
    return join ? join(first, utf8(draft.input)) : first;
  };
  const count = $derived.by(() => {
    try {
      return '(' + number(message().length) + ' of ' + number(most) + ' bytes)';
    } catch {
      return '(not hex)';
    }
  });
  const disabled = $derived(!canPost() || draft.note.busy);

  function send() {
    if (disabled) return;
    draft.note.post(machine, () => {
      const bytes = message();
      if (bytes.length > most) throw new Error('a message holds at most ' + number(most) + ' bytes.');
      const typed = draft.wei.trim();
      const wei = typed ? weiOfEther(typed) : null;
      if (typed && wei === null) throw new Error('the Ether sent with it is a number of Ether, to 18 places');
      return { message: bytes, value: wei ? '0x' + BigInt(wei).toString(16) : undefined };
    });
  }
  function example(program: string, given: string) {
    draft.message = program;
    draft.input = given;
    draft.hex = false;
  }
</script>

<section>
  <h2>Post a message</h2>
  {#if examples}
    <div class="chips">{#each examples as [name, a, b]}<button type="button" onclick={() => example(a, b)}>{name}</button>{/each}</div>
  {/if}
  <div class="row between">
    <label for="post-message" style="margin-bottom:4px">{label} <span class="soft">{count}</span></label>
    {#if !examples}<label style="margin:10px 0 0"><input type="checkbox" bind:checked={draft.hex} /> hex</label>{/if}
  </div>
  <textarea id="post-message" spellcheck="false" placeholder={hint} aria-label={label} bind:value={draft.message}
    onkeydown={(event) => { if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) send(); }}></textarea>
  {#if input}
    <div class="row between"><label for="post-input" style="margin-bottom:0">{input.label}</label></div>
    <div style="margin-top:4px"><input type="text" id="post-input" spellcheck="false" placeholder={input.hint} aria-label={input.label} bind:value={draft.input} /></div>
  {/if}
  <div style="margin-top:4px"><label>Ether sent with it <span class="unit-box"><input type="text" inputmode="decimal" spellcheck="false" placeholder="none" aria-label="Ether sent with it" bind:value={draft.wei} /><span class="unit">Ether</span></span></label></div>
  <button type="button" class="primary wide-button" class:busy={draft.note.busy} {disabled} onclick={send}>{canPost() ? 'Post to Machine Inbox' : 'Connect a wallet to post'}</button>
  {#if note}<p class="note">{note}</p>{/if}
</section>
