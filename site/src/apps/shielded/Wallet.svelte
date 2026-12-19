<!-- A shielded wallet held by the wallet in use, Ark or an embedded one: its address, its notes, and each kind of transaction, proven there. -->
<script lang="ts">
  import { retoast, toastTx } from '../../lib/toasts.svelte';
  import { untrack } from 'svelte';
  import Copy from '../../components/Copy.svelte';
  import { hub } from '../../lib/hub.svelte';
  import { account } from '../../lib/account.svelte';
  import { etherExact, number, short, weiOfEther } from '../../lib/format';
  import { kept } from '../../lib/kept';
  import { link } from '../../lib/link.svelte';
  import { KEEP_READY, ShieldedWallet } from './wallet.svelte';
  import Skeleton from '../../components/Skeleton.svelte';
  import { known } from '../../lib/known.svelte';

  let { machine }: { machine: number } = $props();

  // One for each wallet in use: its own address, notes and forms. Switching wallets shows the other's.
  const signer = $derived(account.using?.address ?? '');
  const wallet = $derived(kept('machine ' + machine + ' shielded ' + signer, () => new ShieldedWallet(machine)));
  const ready = $derived(account.shielded && link.phase === 'open');
  const who = $derived(account.using?.name ?? 'the wallet');

  let depositEther = $state('0.1');
  let payTo = $state('');
  let payEther = $state('0.01');
  let outTo = $state('');
  let outEther = $state('0.01');
  let privateTo = $state('');
  let privateEther = $state('0.005');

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

  // Keeping notes ready: with fewer than KEEP_READY and no split under way, the wallet is asked to split its largest,
  // as long as another note stays ready meanwhile. Each split is asked for, in the wallet, as every spend is.
  $effect(() => {
    const b = wallet.balance;
    if (!ready || !wallet.keepReady || !b || untrack(() => wallet.busy) || wallet.splitting) return;
    if ((b.ready ?? 0) >= 2 && (b.ready ?? 0) < KEEP_READY) untrack(() => void wallet.split(false));
  });

  // A clock for what is under way.
  let now = $state(Date.now());
  $effect(() => {
    if (!wallet.busy) return;
    const tick = setInterval(() => (now = Date.now()), 250);
    return () => clearInterval(tick);
  });
  const elapsed = $derived(wallet.busy ? Math.max(0, (now - wallet.since) / 1000).toFixed(0) : '0');

  // Amounts are typed in Ether and sent as wei: an amount is any number of Ether above none, to 18 places.
  const ok = (text: string) => weiOfEther(text) !== null;
  const wei = (text: string) => weiOfEther(text)!;
  const shielded = (text: string) => /^shld[0-9a-f]+$/.test(text.trim());
  const notes = $derived((wallet.balance?.notes ?? []).filter((n) => n.standing !== 'spent'));
  // Until the wallet and the operator have answered, what it holds is a skeleton; without one of them, the form stands
  // as it will be, its buttons off, and says what it waits for in the address's lines.
  const waiting = $derived(!known.wallet || (!!account.using && link.phase === 'connecting') || (ready && !wallet.asked));
  const reason = $derived(
    waiting ? null
    : !account.using ? 'Open the wallet (the button at the top right) to hold shielded notes here: an account of the Embedded Signer, or the Injected Signer\'s (the Ark extension). The wallet keeps the spending key, derived from its own secret for this machine, and proves every transaction on this computer.'
    : link.phase !== 'open' ? 'Choose an operator: ' + who + ' rebuilds this machine from the operator\'s state, and the operator takes what it proves.'
    : null);
  const off = $derived(!ready || wallet.busy);
  /** The button whose work is under way, for its band. */
  let pressed = $state('');
  const press = (name: string, work: () => unknown) => ((pressed = name), work());
  const spending = $derived(notes.filter((n) => n.standing === 'spending').reduce((sum, n) => sum + BigInt(n.value), 0n));
  const spent = $derived((wallet.balance?.notes ?? []).length - notes.length);

  // What is under way, what came of it, and its transaction: one toast, said in place.
  let toastAt: number | null = null;
  let toldLast = '';
  $effect(() => {
    if (!wallet.busy) return;
    const text = wallet.doing + ', ' + elapsed + ' s';
    untrack(() => (toastAt = retoast(toastAt, text)));
  });
  $effect(() => {
    const text = wallet.text;
    const kind = wallet.kind as '' | 'good' | 'bad';
    if (!text || kind + text === toldLast) return;
    toldLast = kind + text;
    untrack(() => (toastAt = retoast(toastAt, text, kind)));
  });
  $effect(() => {
    const tx = wallet.tx;
    if (tx) untrack(() => toastTx(toastAt, tx));
  });

  // The address as wide as its line: whole when it fits, else its start and end either side of an ellipsis.
  let addressWidth = $state(0);
  let addressEl: HTMLElement | undefined = $state();
  // Measured again once the page's fonts are in: before, the width is a stand-in font's.
  let fontsIn = $state(false);
  $effect(() => void document.fonts.ready.then(() => (fontsIn = true)));
  const fitted = $derived.by(() => {
    const a = wallet.address ?? '';
    void fontsIn;
    let charWidth = 8;
    if (addressEl) {
      const probe = document.createElement('span');
      probe.style.cssText = 'position:absolute;visibility:hidden;white-space:nowrap';
      probe.textContent = a.slice(4, 104) || '0'.repeat(100);
      addressEl.appendChild(probe);
      charWidth = probe.getBoundingClientRect().width / probe.textContent.length || 8;
      probe.remove();
    }
    const room = Math.floor(addressWidth / charWidth) - 1;
    if (!addressWidth || a.length <= room) return a;
    const keep = Math.max(16, room - 1);
    return a.slice(0, Math.ceil(keep * 0.6)) + '…' + a.slice(a.length - Math.floor(keep * 0.4));
  });

  // How many notes it showed last, kept in this browser: while they are read, as many lines stand for them, so that
  // what comes moves nothing under it.
  const NOTES = $derived('shielded-notes:' + machine);
  const lastNotes = $derived(Number((typeof localStorage === 'undefined' ? null : localStorage.getItem(NOTES)) ?? 0));
  $effect(() => {
    if (wallet.balance) localStorage.setItem(NOTES, String(notes.length));
  });
</script>

<section class="shielded-wallet">
  <h2>Shielded Account</h2>
  <div class="address">
    <span class="label">Address</span>
    {#if wallet.address}
      <span class="mono fill" title={wallet.address} bind:clientWidth={addressWidth} bind:this={addressEl}>{fitted}</span>
      <Copy value={wallet.address} icon />
    {:else if waiting}
      <span class="mono fill"><Skeleton chars={29} /></span><span class="sk icon-sk"></span>
    {:else if !reason}
      <span class="note">asking {who}</span>
    {/if}
  </div>
  {#if reason}<p class="note">{reason}</p>{/if}

  <div class="held">
    <span class="sum">{#if wallet.balance}{etherExact(wallet.balance.spendable)} Ether{:else if waiting}<Skeleton chars={7} />{:else}? Ether{/if}</span>
    <span class="note">spendable{#if wallet.balance}, in {number(notes.filter((n) => n.standing === 'spendable').length)} notes{spent ? `; ${number(spent)} spent` : ''}{:else if waiting}<Skeleton chars={18} />{/if}</span>
  </div>
  {#if wallet.balance && (spending > 0n || BigInt(wallet.balance.incoming ?? '0') > 0n)}
    <ul class="balance-parts">
      {#if spending > 0n}<li><span class="mono">{etherExact(spending)} Ether</span> being spent by your transactions not yet in the run</li>{/if}
      {#if BigInt(wallet.balance.incoming ?? '0') > 0n}
        <li><span class="mono">{etherExact(wallet.balance.incoming ?? '0')} Ether</span> coming back to you, as change or a split's notes: spendable once their batch is posted{wallet.optimistic ? '' : ' and a landing decides it (or tick the box below to spend after the post)'}</li>
      {/if}
    </ul>
  {/if}
  {#if notes.length}
    <ul class="notes">
      {#each notes as n}
        <li>
          <span class="mono">{etherExact(n.value)} Ether</span>
          {n.standing === 'spending' ? 'being spent: its transaction waits to enter the run' : n.settled ? 'settled on the chain' : 'in the run, not yet settled'}
          <span class="dim">slot {n.slot}</span>
        </li>
      {/each}
    </ul>
  {:else if waiting && lastNotes}
    <ul class="notes">
      {#each { length: lastNotes }}<li><Skeleton chars={40} /></li>{/each}
    </ul>
  {/if}
  {#each wallet.balance?.said ?? [] as line}<p class="note">{line}</p>{/each}
  {#if wallet.balance?.pending.length}
    <ul class="notes">
      {#each wallet.balance.pending as p}
        <li>
          {p.what}: {p.stale ? 'its anchor left the run, so it can never apply: hand it over again to make it anew, or forget it' : p.in_run ? 'in the run, kept by ' + who + ' until a settlement takes it in' : 'waiting to enter the run'}
          {#if p.stale}<button type="button" class="link" disabled={off} onclick={() => wallet.forget(p.id)}>Forget</button>{/if}
        </li>
      {/each}
    </ul>
    <button type="button" class:busy={wallet.busy && pressed === 'resubmit'} disabled={off} onclick={() => press('resubmit', () => wallet.resubmit())}>Hand These Over Again</button>
  {/if}

  <hr class="split" />
  <div class="field">
    <label><span>Deposit</span><span class="unit-box"><input type="text" inputmode="decimal" aria-label="Ether to deposit" bind:value={depositEther} /><span class="unit">Ether</span></span></label>
    <button type="button" class:busy={wallet.busy && pressed === 'deposit'} disabled={off || !ok(depositEther)} onclick={() => press('deposit', () => wallet.deposit(wei(depositEther)))}>Deposit</button>
  </div>
  <p class="note">Transparently deposit Ether to the shielded pool. The deposit automatically splits into two equal notes.</p>

  <hr class="split" />
  <label><span>Deposit Privately</span><input type="text" spellcheck="false" placeholder="a shielded address: shld…" aria-label="The shielded address paid privately" bind:value={privateTo} /></label>
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><span class="unit-box"><input type="text" inputmode="decimal" aria-label="Ether paid privately" bind:value={privateEther} /><span class="unit">Ether</span></span></label>
    <button type="button" class:busy={wallet.busy && pressed === 'private'} disabled={off || !ok(privateEther) || !shielded(privateTo)} onclick={() => press('private', () => wallet.private(privateTo.trim(), wei(privateEther)))}>Commit to Deposit</button>
  </div>
  <p class="note">Privately deposit Ether directly to a shielded account. This requires a second step: the Ether first waits in escrow under a commitment that does not name the account, so the chain sees Ether go in and no payee. Once the operator has read the commitment, Reveal hands over a proof of the payment and the next batch carries it into the pool. Until then, Cancel returns the Ether to your vault.</p>
  {#if wallet.balance?.private.length}
    <ul class="notes">
      {#each wallet.balance.private as p}
        <li>{p.what}: {p.revealed ? 'revealed, waiting for a settlement' : p.escrowed ? 'its commitment is in the escrow, to reveal or cancel' : 'its commitment is not in the escrow yet'} <span class="dim">{short(p.c)}</span></li>
      {/each}
    </ul>
  {/if}
  <div class="row">
    <button type="button" class:busy={wallet.busy && pressed === 'reveal'} disabled={off || !wallet.balance?.private.length} onclick={() => press('reveal', () => wallet.reveal())}>Reveal</button>
    <button type="button" class:busy={wallet.busy && pressed === 'cancel'} disabled={off} onclick={() => press('cancel', () => wallet.cancel())}>Cancel</button>
  </div>

  <hr class="split" />
  <div class="row">
    <button type="button" class:busy={wallet.busy && pressed === 'split'} disabled={off || !(wallet.balance?.ready ?? 0)} onclick={() => press('split', () => wallet.split(true))}>Split a Note</button>
    <label style="margin:0"><input type="checkbox" bind:checked={wallet.keepReady} disabled={wallet.busy} /> Keep {KEEP_READY} notes ready</label>
  </div>
  <p class="note">Each payment spends whole notes and gives the rest back as change, which is only spendable once its batch is in. So the notes ready are how many payments can go at once, in one batch. A split pays your largest note to yourself as two halves; nothing leaves your notes, and on the chain it looks like any payment. Kept ready, the page asks {who} to split whenever fewer than {KEEP_READY} notes are ready and another stays ready meanwhile; each split is asked for, as every spend is.</p>

  <hr class="split" />
  <label><span>Pay to</span><input type="text" spellcheck="false" placeholder="a shielded address: shld…" aria-label="The shielded address paid" bind:value={payTo} /></label>
  <div class="field" style="margin-top:10px">
    <label><span>Amount</span><span class="unit-box"><input type="text" inputmode="decimal" aria-label="Ether paid" bind:value={payEther} /><span class="unit">Ether</span></span></label>
    <button type="button" class="primary" class:busy={wallet.busy && pressed === 'pay'} disabled={off || !ok(payEther) || !shielded(payTo)} onclick={() => press('pay', () => wallet.pay(payTo.trim(), wei(payEther), false))}>Prove and Pay</button>
  </div>
  <p class="note">{who} spends the smallest note that covers the payment (or the two that cover it best), proves the transaction in zero knowledge, and the page hands it to the operator: the payee finds the note in the run within seconds. Who paid whom, and how much, the chain never learns.</p>
  <label style="margin:10px 0 0"><input type="checkbox" bind:checked={wallet.optimistic} disabled={wallet.busy} /> Spend notes before a landing decides their batch</label>
  <p class="note">A spend names an anchor its notes are under: a root the machine recorded at a deposit or at a batch's end. By default every batch that root depends on is one the hub has decided (a landing accepted it); a note made by a newer batch waits for the next landing. Ticked, a spend anchors to the newest root at once, and if the L1 judge rejects a batch it depends on the spend no longer applies and is made again.</p>

  <hr class="split" />
  <div class="field">
    <label><span>Withdraw to</span><input type="text" spellcheck="false" placeholder={account.using?.address ?? 'an account: 0x and 40 hex digits'} aria-label="The L1 account paid" bind:value={outTo} /></label>
    <label><span>Amount</span><span class="unit-box"><input type="text" inputmode="decimal" aria-label="Ether withdrawn" bind:value={outEther} /><span class="unit">Ether</span></span></label>
    <button type="button" class:busy={wallet.busy && pressed === 'withdraw'} disabled={off || !ok(outEther) || !account.using} onclick={() => press('withdraw', () => wallet.pay(outTo.trim() || account.using!.address, wei(outEther), true))}>Prove and Withdraw</button>
  </div>
  <p class="note">The Ether leaves the machine as an exit to that account, paid once a settlement takes the transaction in.</p>


</section>
