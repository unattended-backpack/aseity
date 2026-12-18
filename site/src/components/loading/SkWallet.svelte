<!-- The shielded wallet (apps/shielded/Wallet.svelte) before the wallet and the operator have answered: the form as it
     stands while it waits, its buttons off. -->
<script lang="ts">
  import { KEEP_READY } from '../../apps/shielded/keep';
  import Skeleton from '../Skeleton.svelte';

  const who = 'the wallet';
  // The notes it showed last on this machine, in this browser (Wallet.svelte keeps the count): none, drawn before the page.
  const at = typeof location === 'undefined' ? null : /#\/machine\/(\d+)/.exec(location.hash)?.[1];
  const lastNotes = at === null || at === undefined ? 0 : Number(localStorage.getItem('shielded-notes:' + at) ?? 0);
</script>

<section class="shielded-wallet">
  <h2>Your shielded wallet</h2>
  <div class="address">
    <span class="label">Address</span>
    <span class="mono"><Skeleton chars={29} /></span><span class="sk icon-sk"></span>
  </div>
  <p class="note slot3">Give the address to a payer: a note sealed to it opens only under {who}'s key. It is the owner and an ML-KEM-768 key, <Skeleton chars={5} /> bytes.</p>

  <div class="held">
    <span class="sum"><Skeleton chars={8} /></span>
    <span class="note">spendable<Skeleton chars={18} /></span>
    <button type="button" class="link" disabled>Read Again</button>
  </div>
  <ul class="balance-parts"><li><Skeleton chars={60} /></li></ul>
  <!-- As many lines as notes it showed last in this browser (Wallet.svelte): none, the first time. -->
  {#if lastNotes}<ul class="notes">{#each { length: lastNotes }}<li><Skeleton chars={40} /></li>{/each}</ul>{/if}

  <hr class="split" />
  <div class="field">
    <label><span>Deposit</span><span class="unit-box"><input type="text" aria-label="Ether to deposit" value="0.1" disabled /><span class="unit">Ether</span></span></label>
    <button type="button" disabled>Deposit Through the Vault</button>
  </div>
  <p class="note">{who}'s vault sends the Ether to the machine's vault. The chain sees it go in; the machine makes two notes of it, about half each, yours, and nothing on the chain says so. Two notes let two payments go at once.</p>

  <hr class="split" />
  <div class="row">
    <button type="button" disabled>Split a Note</button>
    <label style="margin:0"><input type="checkbox" disabled /> Keep {KEEP_READY} notes ready</label>
  </div>
  <p class="note">Each payment spends whole notes and gives the rest back as change, which is only spendable once its batch is in. So the notes ready are how many payments can go at once, in one batch. A split pays your largest note to yourself as two halves; nothing leaves your notes, and on the chain it looks like any payment. Kept ready, the page asks {who} to split whenever fewer than {KEEP_READY} notes are ready and another stays ready meanwhile; each split is asked for, as every spend is.</p>

  <hr class="split" />
  <label><span>Pay to</span><input type="text" placeholder="a shielded address: shld…" aria-label="The shielded address paid" disabled /></label>
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><span class="unit-box"><input type="text" aria-label="Ether paid" value="0.01" disabled /><span class="unit">Ether</span></span></label>
    <button type="button" class="primary" disabled>Prove and Pay</button>
  </div>
  <p class="note">{who} spends the smallest note that covers the payment (or the two that cover it best), proves the transaction in zero knowledge, and the page hands it to the operator: the payee finds the note in the run within seconds. Who paid whom, and how much, the chain never learns.</p>
  <label style="margin:10px 0 0"><input type="checkbox" disabled /> Spend notes before a landing decides their batch</label>
  <p class="note">A spend names an anchor its notes are under: a root the machine recorded at a deposit or at a batch's end. By default every batch that root depends on is one the hub has decided (a landing accepted it); a note made by a newer batch waits for the next landing. Ticked, a spend anchors to the newest root at once, and if the L1 judge rejects a batch it depends on the spend no longer applies and is made again.</p>

  <hr class="split" />
  <div class="field">
    <label><span>Withdraw to</span><input type="text" placeholder="an account: 0x and 40 hex digits" aria-label="The L1 account paid" disabled /></label>
    <label><span>Amount</span><span class="unit-box"><input type="text" aria-label="Ether withdrawn" value="0.01" disabled /><span class="unit">Ether</span></span></label>
    <button type="button" disabled>Prove and Withdraw</button>
  </div>
  <p class="note">The Ether leaves the machine as an exit to that account, paid once a settlement takes the transaction in.</p>

  <hr class="split" />
  <label><span>Pay privately to</span><input type="text" placeholder="a shielded address: shld…" aria-label="The shielded address paid privately" disabled /></label>
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><span class="unit-box"><input type="text" aria-label="Ether paid privately" value="0.005" disabled /><span class="unit">Ether</span></span></label>
    <button type="button" disabled>Prove and Post the Commitment</button>
  </div>
  <p class="note">New Ether, straight from the vault to a payee: {who} makes the payment and posts only its commitment, so the chain sees Ether go in and no payee. Once the operator has read it, {who} proves the reveal, an entry naming the escrow's entry, and hands it over; the next batch posted carries it. Until then a cancel pays the Ether back to this vault.</p>
  <div class="row">
    <button type="button" disabled>Reveal</button>
    <button type="button" disabled>Cancel What This Vault Escrowed</button>
  </div>

</section>
