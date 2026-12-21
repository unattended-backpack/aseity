<!-- A message's part in a private message through the vault: a commitment, whose wei the escrow holds, the batch
     whose reveal claims it, or the cancel that pays it back, each naming the others. Shown above any app's own facts of the
     message. A waiting commitment can be cancelled from here by the account that posted it. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { etherExact, number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { Note } from '../lib/note.svelte';
  import { canPost } from '../lib/posting';
  import type { Message } from '../lib/survey';
  import Fact from './Fact.svelte';

  let { message: e }: { message: Message } = $props();

  const part = $derived(e.part);
  const note = new Note();
  // The commitment `c`: the word after a commitment's tag. The replica names it.
  const c = $derived.by(() => {
    if (!part || part.role === 'reveal') return null;
    if (e.escrow?.did === 'escrowed' && e.escrow.c) return e.escrow.c;
    const message = hub.whole(e.machine, e.id)?.message;
    return message && message.length === 2 + 2 * 48 ? '0x' + message.slice(2 + 32) : null;
  });
  const poster = $derived(!!e.origin && account.using?.address?.toLowerCase() === e.origin.toLowerCase());
</script>

{#if part?.role === 'commitment'}
  <Fact label="Private commitment" value={c ?? 'not read'} />
  <Fact label="Escrow entry" value={String(part.entry)} />
  {#if part.state === 'claimed'}
    <Fact label="Claimed by" value={'a reveal in the batch #' + number(part.by ?? 0) + ': its ' + (e.value ? etherExact(e.value) + ' ' : '') + 'Ether went as the reveal says'} />
  {:else if part.state === 'cancelled'}
    <Fact label="Cancelled by" value={'#' + number(part.by ?? 0) + ': its ' + (e.value ? etherExact(e.value) + ' ' : '') + 'Ether went back to ' + (e.origin ?? 'its poster') + ' as an exit, executed under Outbox'} />
  {:else}
    <Fact label="Waiting" value="the escrow holds its Ether until a reveal in a batch claims it, or its poster cancels it" />
    <button type="button" class:busy={note.busy} disabled={!canPost() || !poster || note.busy} onclick={() => note.cancel(e.machine, part.entry)}>
      {poster ? 'Cancel and Take the Ether Back' : 'Only ' + (e.origin ?? 'its poster') + ' Can Cancel It'}
    </button>
  {/if}
{:else if part?.role === 'reveal'}
  <Fact label="Reveal of" value={part.of === null ? 'a commitment this page has not placed' : 'the private commitment #' + number(part.of) + ', whose escrowed Ether a reveal of this batch claimed'} />
{:else if part?.role === 'cancel'}
  <Fact label="Cancel of" value={part.of === null ? 'no open entry of its poster\'s at that index: it changed nothing' : 'the private commitment #' + number(part.of) + ', whose Ether it paid back'} />
{/if}
