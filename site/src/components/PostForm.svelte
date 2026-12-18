<!-- Post a message, two strings of bytes, to a machine. A string may be given in hex. -->
<script lang="ts" module>
  import { Note } from '../lib/note.svelte';

  class Draft {
    first = $state('');
    second = $state('');
    firstHex = $state(false);
    secondHex = $state(false);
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
    /** What each string is, and what stands in its box while that is empty. */
    first: string;
    firstHint: string;
    second: string;
    secondHint: string;
    note?: string;
    /** The second string is always text: no hex. */
    secondText?: boolean;
    examples?: [name: string, first: string, second: string][];
  }
  let { machine, first, firstHint, second, secondHint, note = '', secondText = false, examples }: Props = $props();

  const draft = $derived(kept('machine ' + machine + ' draft', () => new Draft()));
  const most = $derived(hub.state?.limits.bytes ?? 32767);
  const given = (typed: string, hex: boolean) => (hex ? typedHex(typed) : utf8(typed));
  const count = $derived.by(() => {
    try {
      return '(' + number(given(draft.first, draft.firstHex).length) + ' of ' + number(most) + ' bytes)';
    } catch {
      return '(not hex)';
    }
  });
  const disabled = $derived(!canPost() || draft.note.busy);

  function send() {
    if (disabled) return;
    draft.note.post(machine, () => {
      const streams = { first: given(draft.first, draft.firstHex), second: given(draft.second, draft.secondHex && !secondText) };
      if (Math.max(streams.first.length, streams.second.length) > most) throw new Error('a message holds at most ' + number(most) + ' bytes in each part.');
      const typed = draft.wei.trim();
      const wei = typed ? weiOfEther(typed) : null;
      if (typed && wei === null) throw new Error('the Ether sent with it is a number of Ether, to 18 places');
      return { ...streams, value: wei ? '0x' + BigInt(wei).toString(16) : undefined };
    });
  }
  function example(program: string, input: string) {
    draft.first = program;
    draft.second = input;
    draft.firstHex = draft.secondHex = false;
  }
</script>

<section>
  <h2>Post a message</h2>
  {#if examples}
    <div class="chips">{#each examples as [name, a, b]}<button type="button" onclick={() => example(a, b)}>{name}</button>{/each}</div>
  {/if}
  <div class="row between">
    <label for="post-first" style="margin-bottom:4px">{first} <span class="soft">{count}</span></label>
    {#if !examples}<label style="margin:10px 0 0"><input type="checkbox" bind:checked={draft.firstHex} /> hex</label>{/if}
  </div>
  <textarea id="post-first" spellcheck="false" placeholder={firstHint} aria-label={first} bind:value={draft.first}
    onkeydown={(event) => { if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) send(); }}></textarea>
  <div class="row between">
    <label for="post-second" style="margin-bottom:0">{second}</label>
    {#if !secondText}<label style="margin:10px 0 0"><input type="checkbox" bind:checked={draft.secondHex} /> hex</label>{/if}
  </div>
  <div style="margin-top:4px"><input type="text" id="post-second" spellcheck="false" placeholder={secondHint} aria-label={second} bind:value={draft.second} /></div>
  <div style="margin-top:4px"><label>Ether sent with it <span class="unit-box"><input type="text" inputmode="decimal" spellcheck="false" placeholder="none" aria-label="Ether sent with it" bind:value={draft.wei} /><span class="unit">Ether</span></span></label></div>
  <button type="button" class="primary wide-button" class:busy={draft.note.busy} {disabled} onclick={send}>{canPost() ? 'Post to Machine Inbox' : 'Connect a wallet to post'}</button>
  {#if note}<p class="note">{note}</p>{/if}
</section>
