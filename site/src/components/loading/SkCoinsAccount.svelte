<!-- The coins account (apps/coins/Account.svelte) before the wallet has given its key: the form as it stands while it
     waits, its buttons off. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';
</script>

<section class="shielded-wallet">
  <h2>Coins Account</h2>
  <div class="address">
    <span class="label">Key</span>
    <span class="mono fill"><Skeleton chars={29} /></span><span class="sk icon-sk"></span>
  </div>

  <div class="held">
    <span class="sum"><Skeleton chars={7} /></span>
    <span class="note">spendable<Skeleton chars={12} /></span>
  </div>

  <hr class="split" />
  <div class="field">
    <label><span>Deposit</span><span class="unit-box"><input type="text" aria-label="Ether to deposit" value="0.1" disabled /><span class="unit">Ether</span></span></label>
    <button type="button" disabled>Deposit</button>
  </div>
  <p class="note">Transparently deposit Ether to this account's coins. The deposit makes one coin of it.</p>

  <hr class="split" />
  <label><span>Transfer to</span><input type="text" placeholder="a key on this machine: 0x and 64 hex digits" aria-label="The key paid" disabled /></label>
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><span class="unit-box"><input type="text" aria-label="Ether transferred" value="0.01" disabled /><span class="unit">Ether</span></span></label>
    <button type="button" class="primary" disabled>Transfer</button>
  </div>
  <p class="note">the wallet spends one coin that covers the transfer (or the two largest), proves it in zero knowledge, and the page hands it to the operator. The payee's coin, and your change, are spendable as soon as the operator holds it.</p>

  <hr class="split" />
  <div class="field">
    <label><span>Withdraw to</span><input type="text" placeholder="an account: 0x and 40 hex digits" aria-label="The L1 account paid" disabled /></label>
    <label><span>Amount</span><span class="unit-box"><input type="text" aria-label="Ether withdrawn" value="0.01" disabled /><span class="unit">Ether</span></span></label>
    <button type="button" disabled>Withdraw</button>
  </div>
  <p class="note">The Ether leaves the machine as an exit to that account, paid once a settlement takes the transaction in.</p>
</section>
