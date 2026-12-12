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
  <Fact label="Proof" value={e.second_len ? 'held by the operator, ' + plural(e.second_len, 'byte') + '; never on the chain' : 'never on the chain: the settlement that consumed it answered for it'} />
{:else if e.first !== undefined}
  <Fact label={'First part, ' + plural(e.first_len, 'byte')} value={e.first} />
{/if}
<Fact label="Result" value={shielded.did(e)} />
<!-- An opened private commitment comes with no configuration of its own: it and its reveal are one step. -->
{#if e.after}<Fact label="Configuration after" value={e.after} />{/if}
