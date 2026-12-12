<!-- A message's part in a private message through the vault: a commitment, whose wei the escrow holds, the reveal
     that claims it, or the cancel that pays it back, each naming the others. Shown above any app's own facts of the
     message. A waiting commitment can be cancelled from here by the account that posted it. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { Note } from '../lib/note.svelte';
  import { canPost } from '../lib/posting';
  import type { Message } from '../lib/survey';
  import Fact from './Fact.svelte';
  import NoteLine from './NoteLine.svelte';

  let { message: e }: { message: Message } = $props();

  const part = $derived(e.part);
  const note = new Note();
  // The commitment `c`: a commitment's second stream, which a reveal also carries. The replica names it on both.
  const c = $derived.by(() => {
    if (!part) return null;
    if (part.role === 'reveal' && part.c) return part.c;
    if (e.escrow?.did === 'escrowed' && e.escrow.c) return e.escrow.c;
    const second = hub.whole(e.machine, e.id)?.second;
    return second && second.length === 66 ? second : null;
  });
  const poster = $derived(!!e.origin && account.using?.address?.toLowerCase() === e.origin.toLowerCase());
</script>

{#if part?.role === 'commitment'}
  <Fact label="Private commitment" value={c ?? 'not read'} />
  <Fact label="Escrow entry" value={String(part.entry)} />
  {#if part.state === 'claimed'}
    <Fact label="Claimed by" value={'the reveal #' + number(part.by ?? 0) + ': its ' + (e.value ? number(e.value) + ' ' : '') + 'wei went as the reveal says'} />
  {:else if part.state === 'cancelled'}
    <Fact label="Cancelled by" value={'#' + number(part.by ?? 0) + ': its ' + (e.value ? number(e.value) + ' ' : '') + 'wei went back to ' + (e.origin ?? 'its poster') + ' as an exit, which that account withdraws under Exits'} />
  {:else}
    <Fact label="Waiting" value="the escrow holds its wei until a reveal claims it, at the tip whenever it comes, or its poster cancels it" />
    <button type="button" disabled={!canPost() || !poster || note.busy} onclick={() => note.cancel(e.machine, part.entry)}>
      {poster ? 'Cancel, and take the wei back' : 'Only ' + (e.origin ?? 'its poster') + ' can cancel it'}
    </button>
    <NoteLine {note} />
  {/if}
{:else if part?.role === 'reveal'}
  <Fact label="Reveal of" value={part.of === null ? 'a commitment this page has not placed' : 'the private commitment #' + number(part.of) + ', whose escrowed wei it claimed'} />
  <Fact label="Commitment" value={c ?? 'not read'} />
{:else if part?.role === 'cancel'}
  <Fact label="Cancel of" value={part.of === null ? 'no open entry of its poster\'s at that index: it changed nothing' : 'the private commitment #' + number(part.of) + ', whose wei it paid back'} />
{/if}
