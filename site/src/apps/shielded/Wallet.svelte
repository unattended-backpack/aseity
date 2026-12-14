<!-- A shielded wallet held by the wallet in use, Ark or an embedded one: its address, its notes, and each kind of transaction, proven there. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import Copy from '../../components/Copy.svelte';
  import { hub } from '../../lib/hub.svelte';
  import { account } from '../../lib/account.svelte';
  import { number, short } from '../../lib/format';
  import { kept } from '../../lib/kept';
  import { link } from '../../lib/link.svelte';
  import { ShieldedWallet } from './wallet.svelte';

  let { machine }: { machine: number } = $props();

  // One for each wallet in use: its own address, notes and forms. Switching wallets shows the other's.
  const signer = $derived(account.using?.address ?? '');
  const wallet = $derived(kept('machine ' + machine + ' shielded ' + signer, () => new ShieldedWallet(machine)));
  const ready = $derived(account.shielded && link.phase === 'open');
  const who = $derived(account.using?.name ?? 'the wallet');

  let depositWei = $state('100');
  let payTo = $state('');
  let payWei = $state('10');
  let outTo = $state('');
  let outWei = $state('10');
  let privateTo = $state('');
  let privateWei = $state('5');

  // The wallet is read once a wallet and an operator are both there, and again after each change of either.
  $effect(() => {
    void signer;
    if (ready) void wallet.refresh();
  });

  // A note paid to this wallet shows once the operator's run holds it: the wallet is read again, quietly, whenever the
  // run of this machine, or where it settled, changes.
  const run = $derived.by(() => {
    const h = hub.op?.hub;
    const m = h?.machines.find((x) => x.index === machine);
    return (h?.timeline ?? []).filter((e) => e.machine === machine).length + ':' + (m?.tip?.configuration ?? '') + ':' + (m?.settled?.configuration ?? '');
  });
  $effect(() => {
    void run;
    if (ready && !untrack(() => wallet.busy)) untrack(() => void wallet.refresh(true));
  });

  // A clock for what is under way.
  let now = $state(Date.now());
  $effect(() => {
    if (!wallet.busy) return;
    const tick = setInterval(() => (now = Date.now()), 250);
    return () => clearInterval(tick);
  });
  const elapsed = $derived(wallet.busy ? Math.max(0, (now - wallet.since) / 1000).toFixed(0) : '0');

  const wei = (text: string) => /^[1-9][0-9]{0,37}$/.test(text.trim());
  const shielded = (text: string) => /^shld[0-9a-f]+$/.test(text.trim());
  const notes = $derived((wallet.balance?.notes ?? []).filter((n) => n.standing !== 'spent'));
  const spent = $derived((wallet.balance?.notes ?? []).length - notes.length);
</script>

<section class="shielded-wallet">
  <h2>Your shielded wallet</h2>
  {#if !account.using}
    <p class="note">Choose a wallet in Embedded wallets to hold shielded notes here: an embedded wallet, or Ark. The wallet keeps the spending key, derived from its own secret for this machine, and proves every transaction on this computer.</p>
  {:else if link.phase !== 'open'}
    <p class="note">Choose an operator: {who} rebuilds this machine from the operator's state, and the operator takes what it proves.</p>
  {:else}
    <div class="address">
      <span class="label">Address</span>
      {#if wallet.address}
        <span class="mono" title={wallet.address}>{wallet.address.slice(0, 18)}…{wallet.address.slice(-10)}</span>
        <Copy value={wallet.address} icon />
      {:else}
        <span class="note">asking {who}</span>
      {/if}
    </div>
    <p class="note">Give the address to a payer: a note sealed to it opens only under {who}'s key. It is the owner and an ML-KEM-768 key, {number((wallet.address.length - 4) / 2)} bytes.</p>

    <div class="held">
      <span class="sum">{number(wallet.balance?.spendable ?? '0')} wei</span>
      <span class="note">spendable, in {number(notes.filter((n) => n.standing === 'spendable').length)} notes{spent ? `; ${number(spent)} spent` : ''}</span>
      <button type="button" class="link" disabled={wallet.busy} onclick={() => wallet.refresh()}>read again</button>
    </div>
    {#if notes.length}
      <ul class="notes">
        {#each notes as n}
          <li>
            <span class="mono">{number(n.value)}</span>
            {n.standing === 'spending' ? 'being spent: its transaction waits to enter the run' : n.settled ? 'settled on the chain' : 'in the run, not yet settled'}
            <span class="dim">slot {n.slot}</span>
          </li>
        {/each}
      </ul>
    {/if}
    {#each wallet.balance?.said ?? [] as line}<p class="note">{line}</p>{/each}
    {#if wallet.balance?.pending.length}
      <ul class="notes">
        {#each wallet.balance.pending as p}
          <li>{p.what}: {p.stale ? 'its batch end left the run, or it expired: hand it over again to make it anew' : p.in_run ? 'in the run, kept by ' + who + ' until a settlement takes it in' : 'waiting to enter the run'}</li>
        {/each}
      </ul>
      <button type="button" disabled={wallet.busy} onclick={() => wallet.resubmit()}>Hand these over again</button>
    {/if}
    <div class="row">
      <button type="button" disabled={wallet.busy} onclick={() => wallet.post()}>Post the operator's pool as a batch</button>
      <button type="button" disabled={wallet.busy} onclick={() => wallet.prime()}>Prime the machine</button>
    </div>

    <hr class="split" />
    <div class="field">
      <label><span>Deposit, wei</span><input type="text" inputmode="numeric" aria-label="Wei to deposit" bind:value={depositWei} /></label>
      <button type="button" disabled={wallet.busy || !wei(depositWei)} onclick={() => wallet.deposit(depositWei.trim())}>Deposit through the vault</button>
    </div>
    <p class="note">{who}'s vault sends the wei to the machine's vault. The chain sees it go in; the note it makes is yours, and nothing on the chain says so.</p>

    <hr class="split" />
    <label><span>Pay to</span><input type="text" spellcheck="false" placeholder="a shielded address: shld…" aria-label="The shielded address paid" bind:value={payTo} /></label>
    <div class="field" style="margin-top:10px">
      <label><span>Amount, wei</span><input type="text" inputmode="numeric" aria-label="Wei paid" bind:value={payWei} /></label>
      <button type="button" class="primary" disabled={wallet.busy || !wei(payWei) || !shielded(payTo)} onclick={() => wallet.pay(payTo.trim(), payWei.trim(), false)}>Prove and pay</button>
    </div>
    <p class="note">{who} spends up to two of your notes, proves the transaction in zero knowledge, and the page hands it to the operator: the payee finds the note in the run within seconds. Who paid whom, and how much, the chain never learns.</p>
    <label style="margin:10px 0 0"><input type="checkbox" bind:checked={wallet.optimistic} disabled={wallet.busy} /> Spend notes before a landing decides their batch</label>
    <p class="note">A spend names a batch end its notes are in. By default that batch is one the hub has decided (a landing accepted it); a newer note waits for the next landing. Ticked, a spend anchors to the newest batch end at once, and if the L1 judge rejects that batch the spend no longer applies and is made again.</p>

    <hr class="split" />
    <div class="field">
      <label><span>Withdraw to</span><input type="text" spellcheck="false" placeholder={account.using.address} aria-label="The L1 account paid" bind:value={outTo} /></label>
      <label><span>Wei</span><input type="text" inputmode="numeric" aria-label="Wei withdrawn" bind:value={outWei} /></label>
      <button type="button" disabled={wallet.busy || !wei(outWei)} onclick={() => wallet.pay(outTo.trim() || account.using!.address, outWei.trim(), true)}>Prove and withdraw</button>
    </div>
    <p class="note">The wei leaves the machine as an exit to that account, paid once a settlement takes the transaction in.</p>

    <hr class="split" />
    <label><span>Pay privately to</span><input type="text" spellcheck="false" placeholder="a shielded address: shld…" aria-label="The shielded address paid privately" bind:value={privateTo} /></label>
    <div class="field" style="margin-top:10px">
      <label><span>New wei</span><input type="text" inputmode="numeric" aria-label="Wei paid privately" bind:value={privateWei} /></label>
      <button type="button" disabled={wallet.busy || !wei(privateWei) || !shielded(privateTo)} onclick={() => wallet.private(privateTo.trim(), privateWei.trim())}>Prove and post the commitment</button>
    </div>
    <p class="note">New wei, straight from the vault to a payee: {who} makes the payment and posts only its commitment, so the chain sees wei go in and no payee. Once the operator has read it, {who} proves the reveal, an entry naming the escrow's entry, and hands it over; the next batch posted carries it. Until then a cancel pays the wei back to this vault.</p>
    {#if wallet.balance?.private.length}
      <ul class="notes">
        {#each wallet.balance.private as p}
          <li>{p.what}: {p.revealed ? 'revealed, waiting for a settlement' : p.escrowed ? 'its commitment is in the escrow, to reveal or cancel' : 'its commitment is not in the escrow yet'} <span class="dim">{short(p.c)}</span></li>
        {/each}
      </ul>
    {/if}
    <div class="row">
      <button type="button" disabled={wallet.busy || !wallet.balance?.private.length} onclick={() => wallet.reveal()}>Reveal</button>
      <button type="button" disabled={wallet.busy} onclick={() => wallet.cancel()}>Cancel what this vault escrowed</button>
    </div>

    {#if wallet.busy}<p class="note doing">{wallet.doing} … {elapsed} s</p>{/if}
    <p class="note {wallet.kind}">{wallet.text}</p>
    {#if wallet.tx}<p class="note tx"><span class="mono">{wallet.tx}</span><Copy value={wallet.tx} icon /></p>{/if}
  {/if}
</section>
