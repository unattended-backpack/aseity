<!-- A private message to a Brainfuck machine, through the vault: its commitment posted here with the wei, which the
     escrow holds, and the reveal that claims it handed to the operator. The run is proven at the tip by the CLI:
     `hubsettle private-commit <program> <input>` prints the commitment and its blind, and after the commitment is
     posted, `hubsettle private <config.json> <logs.json> <machine> <program> <input> <blind>` prints the reveal. -->
<script lang="ts" module>
  import { Note } from '../../lib/note.svelte';

  class Draft {
    c = $state('');
    wei = $state('');
    printed = $state('');
    note = new Note();
    reveal = new Note();
  }
</script>

<script lang="ts">
  import { bytes, short } from '../../lib/format';
  import { kept } from '../../lib/kept';
  import { link } from '../../lib/link.svelte';
  import { canPost } from '../../lib/posting';
  import { cliReveal, word } from '../../lib/private';
  import NoteLine from '../../components/NoteLine.svelte';

  let { machine }: { machine: number } = $props();

  const draft = $derived(kept('machine ' + machine + ' private', () => new Draft()));
  const given = () => {
    const c = word(draft.c);
    if (!c) throw new Error('the commitment is 0x and 64 hex digits, as hubsettle private-commit prints it');
    return c;
  };

  const commit = () => draft.note.post(machine, () => {
    const c = given();
    const wei = draft.wei.trim();
    if (wei && !/^[0-9]+$/.test(wei)) throw new Error('wei is a whole number');
    return { first: new Uint8Array(0), second: bytes(c), value: wei ? '0x' + BigInt(wei).toString(16) : undefined, more: '; commitment ' + short(c) };
  });

  // The reveal is the run's public stream, brought proven by the poster's node: the operator checks the node and
  // settles it in the place of a proof of its own.
  const reveal = () => {
    let node = '';
    let entry = 0;
    draft.reveal.hand(machine, () => {
      const printed = cliReveal(draft.printed);
      node = printed.node;
      entry = printed.entry;
      return { first: bytes(printed.first), second: new Uint8Array(0), more: ', claiming escrow entry ' + entry + ' under ' + short(given()) };
    }, false, () => ({ reveal: given(), entry, node }));
  };
</script>

<section>
  <h2>Post privately</h2>
  <p class="note">
    A program and its input kept to their poster: only a commitment to them goes on the chain, with the wei, which the
    machine's escrow holds. A reveal proven by <span class="mono">hubsettle private</span> at the tip of the run
    claims it; if the run moves on before an operator takes it, prove it again. Until a reveal claims it, the account
    that posted the commitment cancels it from its message in the run, and the wei comes back.
  </p>
  <label><span>Commitment, from <span class="mono">hubsettle private-commit</span></span>
    <input type="text" spellcheck="false" placeholder="0x and 64 hex digits" aria-label="The private commitment" bind:value={draft.c} /></label>
  <div class="field" style="margin-top:10px">
    <label><span>Wei sent with it</span><input type="text" inputmode="numeric" spellcheck="false" placeholder="none" aria-label="Wei sent with the commitment" bind:value={draft.wei} /></label>
    <button type="button" disabled={!canPost() || draft.note.busy} onclick={commit}>{canPost() ? 'Post the commitment' : 'Connect a wallet to post'}</button>
  </div>
  <NoteLine note={draft.note} />
  <hr class="split" />
  <label for="private-reveal">The reveal, as <span class="mono">hubsettle private</span> prints it</label>
  <textarea id="private-reveal" spellcheck="false" placeholder={'{"first": "0x…", "node": "0x…", …}'} aria-label="The reveal" bind:value={draft.printed}></textarea>
  <button type="button" class="primary wide-button" disabled={draft.reveal.busy || link.phase !== 'open'} onclick={reveal}>
    {link.phase === 'open' ? 'Reveal to the operator' : 'Choose an operator to reveal'}
  </button>
  <NoteLine note={draft.reveal} />
</section>
