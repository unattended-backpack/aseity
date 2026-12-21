<!-- A machine's view (MachineView.svelte and its app's View) before the hub is read: the app's sections as that machine
     had them when last drawn, or a Brainfuck machine's on a first visit. What is known without the chain (headings,
     what each part is for, the steps of a landing) stands as it is; the rest is skeleton. -->
<script lang="ts">
  import { APPS } from '../../apps';
  import { EXAMPLES } from '../../apps/brainfuck/tape';
  import SkCoinsAccount from './SkCoinsAccount.svelte';
  import { listed, number } from '../../lib/format';
  import type { MachineShape } from '../../lib/shape';
  import Skeleton from '../Skeleton.svelte';
  import { every } from './every';
  import SkPostForm from './SkPostForm.svelte';
  import SkPostPool from './SkPostPool.svelte';
  import SkSettle from './SkSettle.svelte';
  import SkTable from './SkTable.svelte';
  import SkWallet from './SkWallet.svelte';
  import { MACHINE_COLUMNS, SETTLEMENT_COLUMNS } from '../../lib/columns';

  let { m }: { m: MachineShape } = $props();
  const all = every();
  const kind = $derived(m.kind && APPS[m.kind] ? m.kind : null);
</script>

<section class="folded machine-details"><details><summary><h2>Details</h2></summary></details></section>
{#if kind === 'brainfuck'}
  <section>
    <div class="tape-head">
      <h2>Tape</h2>
      <span class="in-view"><Skeleton chars={58} /></span>
      <div class="tape-tools">
        {#each ['Cell 0', 'Pointer', '‹ Value', 'Value ›'] as name}<button type="button" disabled>{name}</button>{/each}
        <input type="text" placeholder="go to cell" aria-label="Go to cell" disabled />
      </div>
    </div>
    <div class="tape-frame"><div class="tape"><div class="tape-track sk"></div></div></div>
    <div class="ruler sk"></div>
    <div class="scale">{#each [0, 8192, 16384, 24576, 32767] as mark}<span>{number(mark)}</span>{/each}</div>
  </section>
  <div class="stack">
    <SkPostForm label="Program" hint="+[>+<-]>." input={{ label: 'Program Input', hint: 'bytes the program reads' }} examples={EXAMPLES} />
  </div>
{:else if kind === 'coins'}
  <SkCoinsAccount />
  <section>
    <div class="tape-head">
      <h2>Holders</h2>
      <span class="in-view"><Skeleton chars={20} /></span>
    </div>
    <div class="scroll holders">
      <table class="stack-sm">
        <thead><tr><th>Owner</th><th class="num">Coins</th><th class="num">Balance</th><th>Share</th></tr></thead>
        <tbody data-sk-list="holders">
          {#each { length: m.holders }}
            <tr data-sk-item><td class="nowrap" data-head="Owner"><Skeleton chars={11} /></td><td class="num" data-head="Coins"><Skeleton chars={3} /></td><td class="num" data-head="Balance"><Skeleton chars={8} /></td><td data-head="Share"><div class="share sk"></div></td></tr>
          {/each}
          {#if !m.holders || all}<tr class="empty-row" data-sk-unless="holders"><td colspan="4" class="empty"><Skeleton chars={13} /></td></tr>{/if}
        </tbody>
      </table>
    </div>
    <p class="note slot"></p>
  </section>
{:else if kind === 'shielded'}
  <section>
    <h2>Shielded coins</h2>
    <p class="about">
      The machine holds commitments, never notes. A transaction spends two notes and makes two, and publishes their nullifiers, the new commitments, the root it was proven against, and each new note sealed to its owner with ML-KEM-768.
      Who paid whom, and how much, only the payer and the payee learn. The proof travels to the operators beside the message, each checks it, and the settlement that takes the transaction in proves the check again; no proof of a
      transaction ever reaches the chain.
    </p>
  </section>
  <div class="stack"><SkWallet /></div>
{:else}
  <section>
    <h2><Skeleton chars={12} /></h2>
    <p class="about">
      Anyone can create a machine on the hub, of any type. This page runs {listed(Object.values(APPS).map((app) => app.name))}; this machine runs something else, so what follows is what the hub
      itself knows: the messages posted to it, as bytes, and how far it has settled.
    </p>
  </section>
  <div class="stack">
    <SkPostForm label="Message" hint="the bytes the machine reads" note="What they mean is up to the machine's app." />
  </div>
{/if}
<div class="stack"><SkPostPool /></div>
<div class="stack across"><SkSettle /></div>
<div class="stack">
  <section>
    <h2>Pinned States</h2>
    <p class="about">
      The current state of a machine can be pinned. This records the state such that it remains an available anchor for
      proof generation even if state advances.
    </p>
    <div class="scroll window">
      <table class="fixed stack-md">
        <colgroup><col style:width="calc(10ch + 16px)" /><col /><col /></colgroup>
        <thead><tr><th class="num">Block</th><th>State</th><th>Transaction</th></tr></thead>
        <tbody data-sk-list="pins">
          {#each { length: m.pins }}<tr data-sk-item><td class="num" data-head="Block"><Skeleton chars={8} /></td><td class="one-line" data-head="State"><Skeleton chars={15} /></td><td class="one-line" data-head="Transaction"><Skeleton chars={15} /></td></tr>{/each}
        </tbody>
      </table>
    </div>
    <div class="field pin-tool"><button type="button" class="pin sk" disabled>Pin</button></div>
  </section>
</div>
<div class="stack">
      <section>
        <h2>Exits</h2>
        <p class="about">
          An exit is a call this machine makes on Ethereum out of the Ether it holds: a payment to an address, such as a
          withdrawal of its coins, or a call to a contract with data, which the contract is told came from an account inside
          the machine. Its messages make exits. Once a settlement takes an exit in, anyone can execute it, once. A call that
          fails, short of gas or refused, changes nothing and can be executed again; only the exit's owner can give it up, and
          have its Ether sent to itself. An execution reads the state the machine is settled at, or one pinned under Pinned
          States.
        </p>
        {#if !m.tip || all}
          <div class="contents" data-sk-unless="tip">
            <p class="about">
              This page does not run this machine's program. Its exits stand in its outbox, which the chain holds only inside the
              hash of its state, so the page lists the exits its vault has paid: executed, or given up by their owner. Whoever runs
              the program can execute the others, or give them up, through its vault.
            </p>
            <p class="note"><Skeleton chars={34} /></p>
          </div>
        {/if}
        {#if m.tip || all}
        <div class="contents" data-sk-if="tip">
        {#if m.exits || all}
          <div class="scroll window" data-sk-if="exits"><table class="fixed stack-lg"><colgroup><col style:width="calc(6ch + 20px)" /><col /><col style:width="calc(22ch + 20px)" /><col /><col /><col /><col style:width="calc(22ch + 36px)" /></colgroup>
            <thead><tr><th class="num">#</th><th>To</th><th class="num">Amount</th><th>Data</th><th>Origin</th><th>Owner</th><th></th></tr></thead>
            <tbody data-sk-list="exits">
              {#each { length: m.exits }}<tr data-sk-item><td class="num" data-head="#"><Skeleton chars={2} /></td><td class="exit-to" data-head="To"><span class="mono fill"><Skeleton chars={14} /></span></td><td class="num" data-head="Amount"><Skeleton chars={12} /></td><td class="one-line" data-head="Data"><Skeleton chars={8} /></td><td class="one-line" data-head="Origin"><Skeleton chars={11} /></td><td class="exit-to" data-head="Owner"><span class="mono fill"><Skeleton chars={14} /></span></td><td class="one-line" data-head=""><Skeleton chars={8} /></td></tr>{/each}
            </tbody>
          </table></div>
        {/if}
        {#if !m.exits || all}<p class="note" data-sk-unless="exits">No exit yet.</p>{/if}
        </div>
        {/if}
      </section>
    </div>
    <div class="stack">
      <section>
        <h2>Verify a Fact</h2>
        <p class="about">
          A fact program proves a statement about this machine's state, such as how much an account holds in it, and the hub
          records it when a settlement carries the proof. A contract then trusts the statement without running the machine:
          with <code>MachineFact.heldAt</code> it held in a pinned state, with <code>holdsNow</code> it holds in the state the
          machine stands at. Look one up here by its fact program's hash and the statement's.
        </p>
        <div class="field">
          <label><span>Fact Program</span><input type="text" placeholder="0x and 64 hex digits" disabled /></label>
          <label><span>Statement</span><input type="text" placeholder="0x and 64 hex digits" disabled /></label>
          <label><span>State (the settled state if empty)</span><input type="text" disabled /></label>
        </div>
      </section>
    </div>
<div class="tables">
  <SkTable title="Messages" list="rows" rows={m.rows} columns={MACHINE_COLUMNS} />
  <SkTable title="Settlements" list="settlements" rows={m.settlements} wide columns={SETTLEMENT_COLUMNS} />
</div>
