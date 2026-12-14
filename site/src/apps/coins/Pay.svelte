<!-- Deposit a coin through the vault, or prove a transfer and hand it to the operator as a posted entry. -->
<script lang="ts" module>
  import { Note } from '../../lib/note.svelte';

  class Draft {
    /** The wallet chosen in each list, once one has been. */
    mintTo = $state<string>();
    from = $state<string>();
    to = $state<string>();
    other = $state('');
    amount = $state<number | null>(30);
    /** The wei a deposit holds, which its coin is worth. */
    deposit = $state<number | null>(100);
    note = new Note();
  }
</script>

<script lang="ts">
  import { bytes, number } from '../../lib/format';
  import { handEntry, postPool, type EntryBody } from '../../lib/entries';
  import { hub } from '../../lib/hub.svelte';
  import { kept } from '../../lib/kept';
  import { canPost } from '../../lib/posting';
  import { link } from '../../lib/link.svelte';
  import { proverCall } from '../../lib/prover';
  import NoteLine from '../../components/NoteLine.svelte';
  import { wallets } from '../../lib/wallets.svelte';
  import { mintMessage, transferPayload } from '../../lib/wasm';
  import { pick, worth } from './held';

  let { machine }: { machine: number } = $props();

  const draft = $derived(kept('machine ' + machine + ' pay', () => new Draft()));
  const note = $derived(draft.note);
  // The wallets with their keys on this machine, once each was unlocked here.
  const here = $derived(wallets.on(machine));
  const none = $derived(!here.length);
  // Who was chosen stays chosen as the choices change; until someone is, a payment is from the first wallet to the second.
  const chosen = (id: string | undefined, otherwise: number) => (id !== undefined && here.some((w) => w.id === id) ? id : here[otherwise]?.id);
  const mintTo = $derived(chosen(draft.mintTo, 0));
  const from = $derived(chosen(draft.from, 0));
  const to = $derived(draft.to === '' ? '' : (chosen(draft.to, 1) ?? ''));
  const heldBy = (id: string) => {
    const key = here.find((w) => w.id === id)?.key;
    return key ? hub.coinsOf(machine, key) : [];
  };

  // A deposit is posted through the vault holding its wei, and its coin is worth that wei, made for the wallet's key
  // on this machine (learned from its secret: the wallet must be unlocked once). A fresh salt each time: it fixes the
  // coin's id, and a deposit whose id was used is refunded.
  const minted = async () => {
    const wei = Number(draft.deposit);
    if (!Number.isInteger(wei) || wei < 1) throw new Error('a deposit is a whole number of wei from 1');
    const key = await wallets.learn(mintTo!, machine);
    return { first: mintMessage(bytes(key), crypto.getRandomValues(new Uint8Array(16))), second: new Uint8Array(0), value: '0x' + wei.toString(16) };
  };
  const mint = () => note.post(machine, minted);

  const handing = $derived(link.phase === 'open');
  // Entries handed to the operator and not yet carried by a batch.
  const pooled = $state({ count: 0 });

  // A transfer is a posted entry: the payload names the coins spent, the payee's key and the amount; its credential,
  // proven here in zero knowledge from the payer's coin secret, discloses the payer's key on this machine and spends
  // a fresh tag. The operator pools it until a batch carries it.
  const transfer = async () => {
    const payer = from && here.find((w) => w.id === from);
    const sum = Number(draft.amount);
    if (!payer) throw new Error('choose who pays');
    if (!Number.isInteger(sum) || sum < 1 || sum >= 2 ** 32) throw new Error('the amount is a whole number from 1');
    const paid = to ? await wallets.learn(to, machine) : draft.other.trim();
    if (!/^0x[0-9a-fA-F]{64}$/.test(paid)) throw new Error("a key on this machine is 0x and 64 hex digits");
    const payerKey = await wallets.learn(payer.id, machine);
    const owned = hub.coinsOf(machine, payerKey);
    const spent = pick(owned, sum);
    if (!spent) {
      throw new Error(worth(owned) < sum ? payer.name + ' holds ' + number(worth(owned))
        : 'a transfer spends at most two coins, and no two of ' + payer.name + "'s hold that much; send some to the same wallet first, to join coins");
    }
    note.say('Proving the transfer');
    const at = performance.now();
    const secret = await wallets.secretOf(payer.id);
    const payload = transferPayload(spent[0], spent[1], bytes(paid), String(sum));
    // Good for four epochs of 2^10 seconds past now: the machine's window reaches eight past its latest batch end.
    const expiry = Math.floor(Date.now() / 1000 / 1024) + 4;
    const body = await proverCall<EntryBody>('coins.entry', {
      chain: hub.cfg!.chain, hub: hub.cfg!.hub, machine,
      secret: '0x' + Array.from(secret, (b) => b.toString(16).padStart(2, '0')).join(''),
      payload: '0x' + Array.from(payload, (b) => b.toString(16).padStart(2, '0')).join(''),
      expiry,
    });
    note.say('Handing it to the operator');
    await handEntry(body);
    pooled.count += 1;
    note.say(`Proven here in ${((performance.now() - at) / 1000).toFixed(1)} s and handed to the operator: it enters the run once a batch carries it.`, 'good');
  };
  const pay = () => note.run(transfer);
  const post = () => note.run(async () => {
    const carried = await postPool((text) => note.say(text));
    pooled.count = 0;
    note.say(`Posted a batch of ${carried}: the run takes it as the operator reads the chain.`, 'good');
  });
</script>

<section>
  <h2>Post a message</h2>
  {#if none}
    <p class="note">Coins are held by the embedded wallets' coin keys: <button type="button" class="copy" onclick={() => document.getElementById('embedded')?.scrollIntoView({ behavior: 'smooth' })}>make one</button></p>
  {/if}
  <div class="field">
    <label>
      <span>Deposit, a new coin for</span>
      <select aria-label="Who the new coin is for" disabled={none} value={mintTo} onchange={(e) => (draft.mintTo = e.currentTarget.value)}>
        {#each here as w}<option value={w.id}>{w.name}</option>{/each}
      </select>
    </label>
    <label><span>Wei</span><input type="number" min="1" step="1" aria-label="The wei deposited" disabled={none} bind:value={draft.deposit} /></label>
    <button type="button" disabled={!canPost() || note.busy || none} onclick={mint}>Deposit {number(Number(draft.deposit) || 0)} wei</button>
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
      </select>
    </label>
  </div>
  {#if to === '' && !none}
    <label><span>Their key on this machine</span><input type="text" spellcheck="false" placeholder="a key: 0x and 64 hex digits" aria-label="The key paid" bind:value={draft.other} /></label>
  {/if}
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><input type="number" min="1" step="1" aria-label="Amount" disabled={none} bind:value={draft.amount} /></label>
  </div>
  <button type="button" class="primary wide-button" disabled={!handing || note.busy || none} onclick={pay}>{handing ? 'Prove the transfer and hand it to the operator' : 'Connect to an operator to transfer'}</button>
  <button type="button" class="wide-button" disabled={!handing || !canPost() || note.busy} onclick={post}>{canPost() ? 'Post the operator\'s pool as a batch' : 'Connect a wallet to post the pool'}</button>
  {#if pooled.count}<p class="note">{number(pooled.count)} {pooled.count === 1 ? 'transfer waits' : 'transfers wait'} in the operator's pool for a batch: any account may post it.</p>{/if}
  <NoteLine {note} />
</section>
