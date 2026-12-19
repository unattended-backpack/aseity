<!-- The coins of the account in use, Ark's or an embedded one, on a coins machine: its key, what it holds, and a
     deposit, a transfer and a withdrawal. The wallet keeps the coin secret: it gives the page the key, and makes and
     proves each transfer and withdrawal itself, from what its holder approves (Ark's `pcs_coins*`). -->
<script lang="ts" module>
  import { Note } from '../../lib/note.svelte';

  class Draft {
    deposit = $state('0.1');
    payTo = $state('');
    payEther = $state('0.01');
    outTo = $state('');
    outEther = $state('0.01');
    note = new Note();
  }
</script>

<script lang="ts">
  import { untrack } from 'svelte';
  import Copy from '../../components/Copy.svelte';
  import Fitted from '../../components/Fitted.svelte';
  import Skeleton from '../../components/Skeleton.svelte';
  import { account } from '../../lib/account.svelte';
  import { handEntry, type EntryBody } from '../../lib/entries';
  import { bytes, etherExact, messageOf, number, weiOfEther } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import { kept } from '../../lib/kept';
  import { known } from '../../lib/known.svelte';
  import { link } from '../../lib/link.svelte';
  import { canPost } from '../../lib/posting';
  import { wallets } from '../../lib/wallets.svelte';
  import { mintMessage } from '../../lib/wasm';
  import { pick, worth } from './held';

  let { machine }: { machine: number } = $props();

  const signer = $derived(account.using?.address ?? '');
  const who = $derived(account.using?.name ?? 'the wallet');
  const draft = $derived(kept('machine ' + machine + ' coins ' + signer, () => new Draft()));
  const note = $derived(draft.note);

  // The account's key on this machine: given by the wallet once, then kept in this browser.
  const key = $derived(signer ? wallets.given(signer, machine) : '');
  let asking = $state(false);
  let refused = $state('');
  $effect(() => {
    if (!signer || key || !hub.cfg || link.phase === 'connecting') return;
    untrack(() => void learn());
  });
  async function learn() {
    if (asking) return;
    asking = true;
    refused = '';
    try {
      const given = (await account.call('pcs_coinsKey', [{ hub: hub.cfg!.hub, machine }])) as { key: string };
      if (!/^0x[0-9a-fA-F]{64}$/.test(given.key)) throw new Error('the wallet gave no key');
      wallets.keep(signer, who, machine, given.key.toLowerCase());
    } catch (error) {
      refused = messageOf(error);
    }
    asking = false;
  }

  // What the key holds, as it will be once the entries the operator holds are posted.
  const owned = $derived(key ? hub.coinsOf(machine, key) : []);
  const held = $derived(worth(owned));
  // The most one transfer or withdrawal can move: it spends at most two coins, so the two largest.
  const most = $derived(worth([...owned].sort((a, b) => (BigInt(b[1]) > BigInt(a[1]) ? 1 : BigInt(b[1]) < BigInt(a[1]) ? -1 : 0)).slice(0, 2)));

  const handing = $derived(link.phase === 'open');
  // Until the wallet is known and has given the key, or refused it, what the account holds is a skeleton.
  const waiting = $derived(!known.wallet || (!!account.using && link.phase === 'connecting') || (!!signer && !key && !refused));
  const reason = $derived(
    waiting ? null
    : !account.using ? 'Open the wallet (the button at the top right) to hold coins here: an account of the Embedded Signer, or the Injected Signer\'s (the Ark extension). The wallet keeps the coin secret and proves every transfer on this computer.'
    : refused ? who + ' gave no key: ' + refused
    : !handing ? 'Choose an operator: transfers and withdrawals are handed to it, and it says what the coins are.'
    : null);

  // Amounts are typed in Ether and sent as wei: an amount is any number of Ether above none, to 18 places.
  const wei = (typed: string) => {
    const w = weiOfEther(typed);
    return w === null ? null : BigInt(w);
  };
  /** The button whose work is under way, for its band. */
  let pressed = $state('');

  // A deposit is posted through the vault holding its wei; its coin, worth that wei, is the key's. A fresh salt each
  // time fixes the coin's id: a deposit whose id was used is paid back.
  const deposit = () => {
    pressed = 'deposit';
    return note.post(machine, () => {
      const sum = wei(draft.deposit);
      if (sum === null) throw new Error('a deposit is a number of Ether above none, to 18 places');
      return { first: mintMessage(bytes(key), crypto.getRandomValues(new Uint8Array(16))), second: new Uint8Array(0), value: '0x' + sum.toString(16) };
    });
  };

  // A transfer or a withdrawal: the page picks the coins it spends, one that covers it or the two largest; the wallet
  // makes it from what its holder approves, proves it, and the page hands it to the operator.
  const send = (withdraw: boolean) => {
    pressed = withdraw ? 'withdraw' : 'transfer';
    return note.run(async () => {
      const sum = wei(withdraw ? draft.outEther : draft.payEther);
      if (sum === null) throw new Error('the amount is a number of Ether above none, to 18 places');
      const to = withdraw ? draft.outTo.trim() || signer : draft.payTo.trim();
      if (withdraw && !/^0x[0-9a-fA-F]{40}$/.test(to)) throw new Error('an L1 account is 0x and 40 hex digits');
      if (!withdraw && !/^0x[0-9a-fA-F]{64}$/.test(to)) throw new Error('a key on this machine is 0x and 64 hex digits');
      const spent = pick(owned, sum);
      if (!spent) {
        throw new Error(held < sum ? 'this account holds ' + etherExact(held) + ' Ether here'
          : 'a payment spends at most two coins, and no two of this account\'s hold that much; transfer some to your own key first, to join coins');
      }
      note.say('Waiting for ' + who + ' to prove the ' + (withdraw ? 'withdrawal' : 'transfer'));
      const at = performance.now();
      const body = (await account.call('pcs_coinsSend', [{ hub: hub.cfg!.hub, machine, coins: spent, to, amount: sum.toString(), withdraw }])) as EntryBody;
      note.say('Handing it to the operator');
      await handEntry(body);
      note.say(`Proven in ${((performance.now() - at) / 1000).toFixed(1)} s and handed to the operator: it enters the run once a batch carries it.`
        + (withdraw ? ' Once settled it is an exit: pin it and withdraw under Exits.' : ''), 'good');
    });
  };

  const off = $derived(!key || note.busy);
</script>

<section class="shielded-wallet">
  <h2>Coins Account</h2>
  <div class="address">
    <span class="label">Key</span>
    {#if key}
      <Fitted value={key} />
      <Copy value={key} icon />
    {:else if waiting}
      <span class="mono fill"><Skeleton chars={29} /></span><span class="sk icon-sk"></span>
    {/if}
  </div>
  {#if reason}<p class="note">{reason}</p>{/if}

  <div class="held">
    <span class="sum">{#if key}{etherExact(held)} Ether{:else if waiting}<Skeleton chars={7} />{:else}? Ether{/if}</span>
    <span class="note">spendable{#if key}, in {number(owned.length)} {owned.length === 1 ? 'coin' : 'coins'}{#if most < held}; at most {etherExact(most)} Ether in one transfer, the two largest{/if}{:else if waiting}<Skeleton chars={12} />{/if}</span>
  </div>

  <hr class="split" />
  <div class="field">
    <label><span>Deposit</span><span class="unit-box"><input type="text" inputmode="decimal" spellcheck="false" aria-label="Ether to deposit" bind:value={draft.deposit} /><span class="unit">Ether</span></span></label>
    <button type="button" class:busy={note.busy && pressed === 'deposit'} disabled={off || !canPost() || wei(draft.deposit) === null} onclick={deposit}>Deposit</button>
  </div>
  <p class="note">Transparently deposit Ether to this machine.</p>

  <hr class="split" />
  <label><span>Transfer to</span><input type="text" spellcheck="false" placeholder="a key" aria-label="The key paid" bind:value={draft.payTo} /></label>
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><span class="unit-box"><input type="text" inputmode="decimal" spellcheck="false" aria-label="Ether transferred" bind:value={draft.payEther} /><span class="unit">Ether</span></span></label>
    <button type="button" class="primary" class:busy={note.busy && pressed === 'transfer'} disabled={off || !handing || wei(draft.payEther) === null || !/^0x[0-9a-fA-F]{64}$/.test(draft.payTo.trim())} onclick={() => send(false)}>Transfer</button>
  </div>
  <p class="note">{who} spends one coin that covers the transfer (or the two largest), proves it in zero knowledge, and the page hands it to the operator. The payee's coin, and your change, are spendable as soon as the operator holds it.</p>

  <hr class="split" />
  <div class="field">
    <label><span>Withdraw to</span><input type="text" spellcheck="false" placeholder={signer || 'an account: 0x and 40 hex digits'} aria-label="The L1 account paid" bind:value={draft.outTo} /></label>
    <label><span>Amount</span><span class="unit-box"><input type="text" inputmode="decimal" spellcheck="false" aria-label="Ether withdrawn" bind:value={draft.outEther} /><span class="unit">Ether</span></span></label>
    <button type="button" class:busy={note.busy && pressed === 'withdraw'} disabled={off || !handing || !signer || wei(draft.outEther) === null} onclick={() => send(true)}>Withdraw</button>
  </div>
  <p class="note">The Ether leaves the machine as an exit to that account, paid once a settlement takes the transaction in.</p>
</section>
