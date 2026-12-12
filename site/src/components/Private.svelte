<!-- A message's part in a private message through the vault: a commitment and the reveal that opens it, each naming
     the other. Shown above any app's own facts of the message. -->
<script lang="ts">
  import { number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import type { Message } from '../lib/survey';
  import Fact from './Fact.svelte';

  let { message: e }: { message: Message } = $props();

  const part = $derived(e.part);
  // The commitment `c`: a commitment's second stream, which a reveal also carries. The replica names it on a reveal.
  const c = $derived.by(() => {
    if (!part) return null;
    if (part.role === 'reveal' && part.c) return part.c;
    const second = hub.whole(e.machine, e.id)?.second;
    return second && second.length === 66 ? second : null;
  });
</script>

{#if part?.role === 'commitment'}
  <Fact label="Private commitment" value={c ?? 'not read'} />
  {#if part.state === 'opened'}
    <Fact label="Opened by" value={'the reveal after it, #' + number(part.reveal) + ': the two settle together, and its wei goes as the reveal says'} />
  {:else if part.state === 'unopened'}
    <Fact label="Unopened" value={'settled with no reveal: its ' + (e.value ? number(e.value) + ' ' : '') + 'wei went back to ' + (e.origin ?? 'its poster') + ' as an exit, which that account withdraws under Exits'} />
  {:else}
    <Fact label="Waiting" value="a reveal taken before a settlement does opens it; a settlement first takes it alone and pays its wei back" />
  {/if}
{:else if part?.role === 'reveal'}
  <Fact label="Reveal of" value={part.opens === null ? 'a commitment this page has not placed' : 'the private commitment #' + number(part.opens) + ', taken just before it'} />
  <Fact label="Commitment it opens" value={c ?? 'not read'} />
{/if}
