<!-- Mint a coin, or sign a transfer and post it. -->
<script lang="ts" module>
  import { Note } from '../../lib/note.svelte';

  class Draft {
    /** The wallet chosen in each list, once one has been. */
    mintTo = $state<string>();
    from = $state<string>();
    to = $state<string>();
    other = $state('');
    amount = $state<number | null>(30);
    note = new Note();
  }
</script>

<script lang="ts">
  import { bytes, number } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import { kept } from '../../lib/kept';
  import type { Streams } from '../../lib/note.svelte';
  import { canPost } from '../../lib/posting';
  import { link } from '../../lib/link.svelte';
  import NoteLine from '../../components/NoteLine.svelte';
  import { wallets } from '../../lib/wallets.svelte';
  import { mintMessage, transferMessage } from '../../lib/wasm';
  import { pick, worth } from './held';

  let { machine }: { machine: number } = $props();

  const draft = $derived(kept('machine ' + machine + ' pay', () => new Draft()));
  const note = $derived(draft.note);
  const none = $derived(!wallets.list.length);
  // Who was chosen stays chosen as the choices change; until someone is, a payment is from the first wallet to the second.
  const chosen = (key: string | undefined, otherwise: number) => (key !== undefined && wallets.of(key) ? key : wallets.list[otherwise]?.key);
  const mintTo = $derived(chosen(draft.mintTo, 0));
  const from = $derived(chosen(draft.from, 0));
  const to = $derived(draft.to === '' ? '' : (chosen(draft.to, 1) ?? ''));

  // A fresh salt each time: it fixes the coin's id, and a mint whose id has been used does nothing.
  const minted = () => ({ first: mintMessage(bytes(mintTo!), crypto.getRandomValues(new Uint8Array(16))), second: new Uint8Array(0) });
  const mint = () => note.post(machine, minted);
  const mintOff = () => note.hand(machine, minted, false);

  // An operator to hand messages to, off the chain; and those it holds for this machine.
  const handing = $derived(link.phase === 'open');
  // Waiting in the pool, or taken into a run the operator is settling: the chain shows neither until it lands.
  const waiting = $derived(
    (hub.op?.hub.pool ?? []).filter((p) => p.machine === machine).length
    + (hub.op?.hub.timeline ?? []).filter((e) => e.machine === machine && e.id.startsWith('0x')).length);

  const signedTransfer = async (): Promise<Streams> => {
    const payer = from && wallets.of(from);
    const paid = to || draft.other.trim();
    const sum = Number(draft.amount);
    if (!payer) throw new Error('choose who pays');
    if (!/^0x[0-9a-fA-F]{64}$/.test(paid)) throw new Error('a public key is 0x and 64 hex digits');
    if (!Number.isInteger(sum) || sum < 1 || sum >= 2 ** 32) throw new Error('the amount is a whole number from 1');
    const owned = hub.coinsOf(machine, payer.key);
    const spent = pick(owned, sum);
    if (!spent) {
      throw new Error(worth(owned) < sum ? payer.name + ' holds ' + number(worth(owned))
        : 'a transfer spends at most two coins, and no two of ' + payer.name + "'s hold that much; send some to the same wallet first, to join coins");
    }
    note.say('Signing');
    // Signing holds the page still: the note is painted first.
    await new Promise((done) => setTimeout(done, 20));
    const at = performance.now();
    const signed = transferMessage(hub.replica!.domain(machine)!, bytes(payer.secret), spent[0], spent[1], bytes(paid), String(sum));
    const { first, second } = signed;
    const ms = performance.now() - at;
    console.log(`measure sign_ms=${ms.toFixed(1)}`);
    return { first, second, more: '; signed here in ' + ms.toFixed(0) + ' ms' };
  };
  const pay = () => note.post(machine, signedTransfer);
  const payOff = () => note.hand(machine, signedTransfer, true);
</script>

<section>
  <h2>Post a message</h2>
  {#if none}
    <p class="note">Make a wallet to hold coins: <button type="button" class="copy" onclick={() => document.getElementById('wallet-name')?.focus()}>name one</button></p>
  {/if}
  <div class="field">
    <label>
      <span>Make a new coin for</span>
      <select aria-label="Who the new coin is for" disabled={none} value={mintTo} onchange={(e) => (draft.mintTo = e.currentTarget.value)}>
        {#each wallets.list as w}<option value={w.key}>{w.name}</option>{/each}
      </select>
    </label>
    {#if handing}<button type="button" disabled={note.busy || none} onclick={mintOff}>Mint {number(hub.state?.limits.mint ?? 0)} off the chain</button>{/if}
    <button type="button" disabled={!canPost() || note.busy || none} onclick={mint}>Mint {number(hub.state?.limits.mint ?? 0)}</button>
  </div>
  <hr class="split" />
  <div class="field">
    <label>
      <span>From</span>
      <select aria-label="Who pays" disabled={none} value={from} onchange={(e) => (draft.from = e.currentTarget.value)}>
        {#each wallets.list as w}<option value={w.key}>{w.name}, {number(worth(hub.coinsOf(machine, w.key)))}</option>{/each}
      </select>
    </label>
    <label>
      <span>To</span>
      <select aria-label="Who is paid" disabled={none} value={to} onchange={(e) => (draft.to = e.currentTarget.value)}>
        {#each wallets.list as w}<option value={w.key}>{w.name}</option>{/each}
        <option value="">another public key</option>
      </select>
    </label>
  </div>
  {#if to === '' && !none}
    <label><span>Their public key</span><input type="text" spellcheck="false" placeholder="a public key: 0x and 64 hex digits" aria-label="The public key paid" bind:value={draft.other} /></label>
  {/if}
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><input type="number" min="1" step="1" aria-label="Amount" disabled={none} bind:value={draft.amount} /></label>
  </div>
  {#if handing}
    <button type="button" class="primary wide-button" disabled={note.busy || none} onclick={payOff}>Hand to the operator, signature off the chain</button>
  {/if}
  <button type="button" class={handing ? 'wide-button' : 'primary wide-button'} disabled={!canPost() || note.busy || none} onclick={pay}>{canPost() ? 'Post to Machine Inbox' : 'Connect a wallet to post'}</button>
  {#if waiting}<p class="note">{number(waiting)} {waiting === 1 ? 'message handed to the operator waits' : 'messages handed to the operator wait'} for a settlement to carry them. Posting to the inbox is the path no operator can refuse.</p>{/if}
  <NoteLine {note} />
</section>
