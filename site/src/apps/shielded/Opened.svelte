<script lang="ts">
  import Fact from '../../components/Fact.svelte';
  import { plural } from '../../lib/format';
  import type { Message } from '../../lib/survey';
  import { shielded, type Shielding } from './app';

  let { message: e }: { message: Message<Shielding> } = $props();

  const t = $derived(e.transaction);
</script>

{#if t}
  <Fact label="Anchored to the note tree's root" value={t.anchor} />
  <Fact label={t.mint ? 'Nullifiers (a mint spends nothing; they are fresh)' : 'Nullifiers, which mark the spent notes'} value={t.nullifiers.join(' ')} />
  <Fact label="Commitments to the notes made" value={t.commitments.join(' ')} />
  <Fact label="Mint" value={t.mint ? 'yes' : 'no'} />
  <Fact label="Notes, sealed to their owners" value={plural((t.ciphertexts[0].length - 2) / 2, 'byte') + ' for the payment (an ML-KEM-768 encapsulation, then the sealed note); ' + plural((t.ciphertexts[1].length - 2) / 2, 'byte') + ' for the change, sealed by its maker to itself'} />
  <Fact label="Proof" value="the credential's, which the batch's aggregate answers for; never on the chain alone" />
{:else if e.entry !== undefined && e.tags}
  <Fact label={e.entry_kind === 'reveal' ? 'Tags, which mark the reveal spent' : 'Nullifiers, which mark the spent notes'} value={e.tags.join(' ')} />
  {#if e.commitments}<Fact label="Commitments to the notes made" value={e.commitments.join(' ')} />{/if}
{:else if e.message !== undefined}
  <Fact label={'Message, ' + plural(e.message_len, 'byte')} value={!e.message_len ? 'none' : e.message + (e.message_len * 2 + 2 > e.message.length ? ' …' : '')} />
{/if}
<Fact label="Result" value={shielded.did(e)} />
{#if e.after}<Fact label="Configuration after" value={e.after} />{/if}
