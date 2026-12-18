<!-- Deposit a coin through the vault, or prove a transfer or a withdrawal and hand it to the operator as a posted entry. -->
<script lang="ts" module>
  import { Note } from '../../lib/note.svelte';

  class Draft {
    /** The wallet chosen in each list, once one has been. */
    mintTo = $state<string>();
    from = $state<string>();
    to = $state<string>();
    other = $state('');
    /** The L1 account a withdrawal pays, as typed; empty for the account in use. */
    l1 = $state('');
    /** Ether, as typed: sent as wei, exactly. */
    amount = $state('0.01');
    /** The Ether a deposit holds, which its coin is worth. */
    deposit = $state('0.1');
    note = new Note();
  }
</script>

<script lang="ts">
  import { bytes, etherExact, number, weiOfEther } from '../../lib/format';
  import { account } from '../../lib/account.svelte';
  import { handEntry, type EntryBody } from '../../lib/entries';
  import { hub } from '../../lib/hub.svelte';
  import { kept } from '../../lib/kept';
  import { canPost } from '../../lib/posting';
  import { link } from '../../lib/link.svelte';
  import { proverCall } from '../../lib/prover';
  import { wallets } from '../../lib/wallets.svelte';
  import { connection } from '../../lib/connect.svelte';
  import { mintMessage, transferPayload, withdrawPayload } from '../../lib/wasm';
  import { pick, worth } from './held';
  import { wallets as embedded } from '../../lib/embedded/wallets.svelte';
  import Skeleton from '../../components/Skeleton.svelte';

  let { machine }: { machine: number } = $props();

  const draft = $derived(kept('machine ' + machine + ' pay', () => new Draft()));
  const note = $derived(draft.note);
  // The wallets with their keys on this machine, once each was unlocked here.
  const here = $derived(wallets.on(machine));
  const none = $derived(!here.length);
  // Whether the wallet has read its accounts: until it has, none is not yet known to be none.
  const listed = $derived(embedded.state !== null);
  /** Which button's work the note is saying: the deposit's or the payment's. */
  let doing = $state<'mint' | 'pay' | null>(null);
  // Who was chosen stays chosen as the choices change; until someone is, a payment is from the first wallet to the second.
  const chosen = (id: string | undefined, otherwise: number) => (id !== undefined && here.some((w) => w.id === id) ? id : here[otherwise]?.id);
  const mintTo = $derived(chosen(draft.mintTo, 0));
  const from = $derived(chosen(draft.from, 0));
  // '' for another key on this machine, 'l1' for a withdrawal to an L1 account.
  const to = $derived(draft.to === '' || draft.to === 'l1' ? draft.to : (chosen(draft.to, 1) ?? ''));
  const withdrawing = $derived(to === 'l1');
  const l1 = $derived(draft.l1.trim() || account.using?.address || '');
  const heldBy = (id: string) => {
    const key = here.find((w) => w.id === id)?.key;
    return key ? hub.coinsOf(machine, key) : [];
  };

  // A deposit is posted through the vault holding its wei, and its coin is worth that wei, made for the wallet's key
  // on this machine (learned from its secret: the wallet must be unlocked once). A fresh salt each time: it fixes the
  // coin's id, and a deposit whose id was used is refunded.
  const minted = async () => {
    const wei = whole(draft.deposit);
    if (wei === null) throw new Error('a deposit is a number of Ether above none, to 18 places');
    const key = await wallets.learn(mintTo!, machine);
    return { first: mintMessage(bytes(key), crypto.getRandomValues(new Uint8Array(16))), second: new Uint8Array(0), value: '0x' + wei.toString(16) };
  };
  // An amount of Ether as typed, as wei: above none, to 18 places; or null.
  const whole = (typed: string) => {
    const wei = weiOfEther(typed);
    return wei === null ? null : BigInt(wei);
  };
  const mint = () => ((doing = 'mint'), note.post(machine, minted));

  const handing = $derived(link.phase === 'open');
  // A transfer is a posted entry: the payload names the coins spent, the payee's key and the amount; its credential,
  // proven here in zero knowledge from the payer's coin secret, discloses the payer's key on this machine and spends
  // a fresh tag. The operator pools it until a batch carries it. A withdrawal is the same with an L1 account in place
  // of the key: settled, it is an exit of the machine's, which the account withdraws from the vault under a pin (Exits).
  const transfer = async () => {
    const payer = from && here.find((w) => w.id === from);
    const sum = whole(draft.amount);
    if (!payer) throw new Error('choose who pays');
    if (sum === null) throw new Error('the amount is a number of Ether above none, to 18 places');
    const paid = withdrawing ? l1 : to ? await wallets.learn(to, machine) : draft.other.trim();
    if (withdrawing && !/^0x[0-9a-fA-F]{40}$/.test(paid)) throw new Error('an L1 account is 0x and 40 hex digits');
    if (!withdrawing && !/^0x[0-9a-fA-F]{64}$/.test(paid)) throw new Error("a key on this machine is 0x and 64 hex digits");
    const payerKey = await wallets.learn(payer.id, machine);
    const owned = hub.coinsOf(machine, payerKey);
    const spent = pick(owned, sum);
    if (!spent) {
      throw new Error(worth(owned) < sum ? payer.name + ' holds ' + etherExact(worth(owned)) + ' Ether'
        : 'a payment spends at most two coins, and no two of ' + payer.name + "'s hold that much; send some to the same wallet first, to join coins");
    }
    note.say(withdrawing ? 'Proving the withdrawal' : 'Proving the transfer');
    const at = performance.now();
    const secret = await wallets.secretOf(payer.id);
    const payload = (withdrawing ? withdrawPayload : transferPayload)(spent[0], spent[1], bytes(paid), sum.toString());
    const body = await proverCall<EntryBody>('coins.entry', {
      chain: hub.cfg!.chain, hub: hub.cfg!.hub, machine,
      secret: '0x' + Array.from(secret, (b) => b.toString(16).padStart(2, '0')).join(''),
      payload: '0x' + Array.from(payload, (b) => b.toString(16).padStart(2, '0')).join(''),
    });
    note.say('Handing it to the operator');
    await handEntry(body);
    note.say(`Proven here in ${((performance.now() - at) / 1000).toFixed(1)} s and handed to the operator: it enters the run once a batch carries it (Post, beside Settle).`
      + (withdrawing ? ' Once settled it is an exit: pin it and withdraw under Exits.' : ''), 'good');
  };
  const pay = () => ((doing = 'pay'), note.run(transfer));

</script>

<section>
  <h2>Post a message</h2>
  <!-- A line kept for this: the wallet's accounts are read after the page is drawn. -->
  <p class="note slot">{#if !listed}<Skeleton chars={56} />{:else if none}Coins are held by the coin keys of the wallet's accounts: <button type="button" class="copy" onclick={() => connection.showWallet()}>make one</button>{/if}</p>
  <div class="field">
    <label>
      <span>Deposit, a new coin for</span>
      <select aria-label="Who the new coin is for" disabled={none} value={mintTo} onchange={(e) => (draft.mintTo = e.currentTarget.value)}>
        {#each here as w}<option value={w.id}>{w.name}</option>{/each}
      </select>
    </label>
    <label><span>Amount</span><span class="unit-box"><input type="text" inputmode="decimal" spellcheck="false" aria-label="The Ether deposited" disabled={none} bind:value={draft.deposit} /><span class="unit">Ether</span></span></label>
    <button type="button" class="deposit" class:busy={note.busy && doing === 'mint'} disabled={!canPost() || note.busy || none} onclick={mint}>Deposit {etherExact(whole(draft.deposit) ?? 0n)} Ether</button>
  </div>
  <hr class="split" />
  <div class="field">
    <label>
      <span>From</span>
      <select aria-label="Who pays" disabled={none} value={from} onchange={(e) => (draft.from = e.currentTarget.value)}>
        {#each here as w}<option value={w.id}>{w.name}{w.key ? ', ' + number(worth(heldBy(w.id))) : ', unlock to see its coins here'}</option>{/each}
      </select>
    </label>
    <label>
      <span>To</span>
      <select aria-label="Who is paid" disabled={none} value={to} onchange={(e) => (draft.to = e.currentTarget.value)}>
        {#each here as w}<option value={w.id}>{w.name}</option>{/each}
        <option value="">another key on this machine</option>
        <option value="l1">an L1 account (a withdrawal)</option>
      </select>
    </label>
  </div>
  <!-- Whom it pays, always on its line: choosing another payee changes the box's words, not where anything is. -->
  {#if withdrawing}
    <label><span>The L1 account paid</span><input type="text" spellcheck="false" placeholder={account.using?.address ?? 'an account: 0x and 40 hex digits'} aria-label="The L1 account paid" disabled={none} bind:value={draft.l1} /></label>
  {:else if to === ''}
    <label><span>Their key on this machine</span><input type="text" spellcheck="false" placeholder="a key: 0x and 64 hex digits" aria-label="The key paid" disabled={none} bind:value={draft.other} /></label>
  {:else}
    {@const key = here.find((w) => w.id === to)?.key}
    <label><span>Their key on this machine</span><input type="text" spellcheck="false" placeholder={key || "the wallet's key here, learned when it pays"} aria-label="The key paid" disabled /></label>
  {/if}
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><span class="unit-box"><input type="text" inputmode="decimal" spellcheck="false" aria-label="Amount, in Ether" disabled={none} bind:value={draft.amount} /><span class="unit">Ether</span></span></label>
  </div>
  <button type="button" class="primary wide-button" class:busy={note.busy && doing === 'pay'} disabled={!handing || note.busy || none} onclick={pay}>{!handing ? 'Connect to an Operator to Transfer' : withdrawing ? 'Prove the Withdrawal and Hand It to the Operator' : 'Prove the Transfer and Hand It to the Operator'}</button>
</section>
