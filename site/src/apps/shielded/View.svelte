<script lang="ts">
  import Fact from '../../components/Fact.svelte';
  import Settle from '../../components/Settle.svelte';
  import { number } from '../../lib/format';
  import type { Machine, Model } from '../../lib/survey';
  import type { ShieldedTip } from './app';

  let { model, machine }: { model: Model; machine: Machine } = $props();

  const tip = $derived(machine.tip as ShieldedTip);
  // The operator that serves the page answers the wallet too.
  const operator = typeof location === 'undefined' ? 'http://127.0.0.1:18550' : location.origin;
  const env = $derived(`SHIELDED_OPERATOR=${operator} SHIELDED_MACHINE=${machine.index}`);
</script>

<section>
  <div class="tape-head">
    <h2>Shielded coins</h2>
    <span class="in-view">{number(tip.supply)} minted, in {number(tip.notes)} notes</span>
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
  <section>
    <h2>Make a transaction</h2>
    <p class="note">
      A transaction is proven on the payer's computer, so this page cannot make one. The wallet does: it rebuilds this machine from the operator's state, checks the result against what the operator claims, proves, and hands the
      transaction over. From the repository:
    </p>
    <pre class="howto">export {env}
make wallet CMD="key alice"
make wallet CMD="key bob"
make wallet CMD="mint alice"
make wallet CMD="balance alice"
make wallet CMD="send alice bob 30"
make wallet CMD="balance bob"
make wallet CMD="status"</pre>
    <p class="note">
      The operator seals what it is handed into the machine's run every few seconds, and proves its leaf there: a note can be spent as soon as it is in the run, long before any settlement. A settlement, asked for here
      whenever enough has gathered to be worth its gas, lands the whole run on the chain at once. A wallet is a file in <code>artifacts/shielded-wallets</code> holding its spending key; beside it, <code>bob.address</code> holds the
      address to give a payer, and <code>send</code> takes a wallet's name, an address, or an address file. A payee on another computer runs the same wallet against an operator it can reach, and finds the note in the run within seconds. Name several operators, comma-separated, and each transaction goes to
      all of them; <code>resubmit</code> hands over again whatever no run holds, and makes again a transaction anchored to a root that a settlement of another operator's run left behind.
    </p>
  </section>
  <Settle {model} />
</div>

<style>
  .facts-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px 20px; margin-bottom: 4px; }
  .howto { background: var(--bg, transparent); border: 1px solid var(--rule); padding: 10px 12px; margin: 10px 0 0; font-family: var(--mono); font-size: 12.5px; overflow-x: auto; white-space: pre; }
</style>
