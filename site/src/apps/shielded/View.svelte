<script lang="ts">
  import Fact from '../../components/Fact.svelte';
  import PostPool from '../../components/PostPool.svelte';
  import Settle from '../../components/Settle.svelte';
  import { number } from '../../lib/format';
  import type { Machine, Model } from '../../lib/survey';
  import type { ShieldedTip } from './app';
  import Wallet from './Wallet.svelte';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  const tip = $derived(machine.tip as ShieldedTip);
</script>

<section>
  <div class="tape-head">
    <h2>Shielded coins</h2>
    <span class="in-view">{number(tip.held)} wei held, in {number(tip.notes)} notes</span>
  </div>
  <div class="facts-grid">
    <Fact label="Notes made" value={number(tip.notes)} />
    <Fact label="Nullifiers recorded" value={number(tip.spent)} />
    <Fact label="Transactions" value={number(tip.transactions)} />
    <Fact label="Roots to anchor to" value={number(tip.roots)} />
    <Fact label="Note tree root, now" value={tip.anchor} />
    <Fact label="Nullifier tree root" value={tip.nullifier_root} />
  </div>
  <p class="note">
    The machine holds commitments, never notes. A transaction spends two notes and makes two, and publishes their nullifiers, the new commitments, the root it was proven against, and each new note sealed to its owner with ML-KEM-768.
    Who paid whom, and how much, only the payer and the payee learn. The proof travels to the operators beside the message, each checks it, and the settlement that takes the transaction in proves the check again; no proof of a
    transaction ever reaches the chain.
  </p>
</section>
<div class="actions">
  <Wallet machine={machine.index} />
  <div class="side">
    <PostPool />
    <Settle {model} />
  </div>
</div>

<style>
  .facts-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px 20px; margin-bottom: 4px; }
</style>
