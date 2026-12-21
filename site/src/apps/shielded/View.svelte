<script lang="ts">
  import type { Machine, Model } from '../../lib/survey';
  import Wallet from './Wallet.svelte';

  let { machine }: { model: Model; machine: Machine } = $props();
</script>

<section>
  <h2>Shielded coins</h2>
  <p class="about">
    The machine holds commitments, never notes. A transaction spends two notes and makes two, and publishes their nullifiers, the new commitments, the root it was proven against, and each new note sealed to its owner with ML-KEM-768.
    Who paid whom, and how much, only the payer and the payee learn. The proof travels to the operators beside the message, each checks it, and the settlement that takes the transaction in proves the check again; no proof of a
    transaction ever reaches the chain.
  </p>
</section>
<div class="stack"><Wallet machine={machine.index} /></div>
