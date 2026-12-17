<!-- A machine's view (MachineView.svelte and its app's View) before the hub is read: the app's sections as that machine
     had them when last drawn, or a Brainfuck machine's on a first visit. What is known without the chain (headings,
     what each part is for, the steps of a landing) stands as it is; the rest is skeleton. -->
<script lang="ts">
  import { APPS, appOf } from '../../apps';
  import { EXAMPLES } from '../../apps/brainfuck/tape';
  import CoinKeysSkeleton from '../../apps/coins/CoinKeysSkeleton.svelte';
  import { listed, number } from '../../lib/format';
  import type { MachineShape } from '../../lib/shape';
  import Skeleton from '../Skeleton.svelte';
  import { every } from './every';
  import SkPostForm from './SkPostForm.svelte';
  import SkPostPool from './SkPostPool.svelte';
  import SkSettle from './SkSettle.svelte';
  import SkTable from './SkTable.svelte';
  import SkWallet from './SkWallet.svelte';
  import { settlementColumns } from '../../lib/columns';

  let { m, keys }: { m: MachineShape; keys: number } = $props();
  const all = every();
  const kind = $derived(m.kind && APPS[m.kind] ? m.kind : null);
</script>

{#snippet side()}
  <div class="side">
    <SkPostPool />
    <SkSettle />
  </div>
{/snippet}

<section class="folded"><details><summary><h2>Details</h2></summary></details></section>
{#if kind === 'brainfuck'}
  <p class="note slot2 pending-note"><Skeleton chars={60} /></p>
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
  <div class="actions">
    <SkPostForm first="Program" firstHint="+[>+<-]>." second="Program Input" secondHint="bytes the program reads" secondText examples={EXAMPLES} />
    {@render side()}
  </div>
{:else if kind === 'coins'}
  <p class="note slot2 pending-note"><Skeleton chars={60} /></p>
  <section>
    <div class="tape-head">
      <h2>Coins</h2>
      <span class="in-view"><Skeleton chars={20} /></span>
    </div>
    <div class="coinstrip">{#each { length: 12 }}<div class="coin sk"></div>{/each}</div>
    <p class="note">Each coin is named by an id that the message making it fixes, wherever that message lands in the inbox. Spending a coin marks its id spent for good, so the same transfer never counts twice, and a transfer can spend change that is not settled yet. Coins of this browser's wallets come first, outlined.</p>
  </section>
  <div class="actions">
    <section>
      <h2>Coin keys</h2>
      {#if keys || all}<div class="contents" data-sk-if="keys"><CoinKeysSkeleton rows={keys} /></div>{/if}
      {#if !keys || all}<p class="note" data-sk-unless="keys">Each of the wallet's accounts holds a coin key: <button type="button" class="copy" disabled>make one in the wallet</button>.</p>{/if}
      <p class="note slot"></p>
      <p class="note low-note">Each embedded wallet's key on this machine, disclosed from its coin secret: one per machine, so no key links a wallet's coins across machines. A payer pays one by its key; spending its coins needs its wallet unlocked.</p>
    </section>
    <section>
      <h2>Holders</h2>
      <div class="scroll holders">
        <table>
          <thead><tr><th>Owner</th><th class="num">Coins</th><th class="num">Balance</th><th>Share</th></tr></thead>
          <tbody data-sk-list="holders">
            {#each { length: m.holders }}
              <tr data-sk-item><td class="nowrap"><Skeleton chars={11} /></td><td class="num"><Skeleton chars={3} /></td><td class="num"><Skeleton chars={8} /></td><td><div class="share sk"></div></td></tr>
            {/each}
            {#if !m.holders || all}<tr class="empty-row" data-sk-unless="holders"><td colspan="4" class="empty"><Skeleton chars={13} /></td></tr>{/if}
          </tbody>
        </table>
      </div>
      <p class="note slot"></p>
    </section>
  </div>
  <div class="actions">
    <section>
      <h2>Post a message</h2>
      <p class="note slot"><Skeleton chars={56} /></p>
      <div class="field">
        <label><span>Deposit, a new coin for</span><select aria-label="Who the new coin is for" disabled></select></label>
        <label><span>Wei</span><input type="text" aria-label="The wei deposited" value="100" disabled /></label>
        <button type="button" class="deposit sk" disabled>Deposit</button>
      </div>
      <hr class="split" />
      <div class="field">
        <label><span>From</span><select aria-label="Who pays" disabled></select></label>
        <label><span>To</span><select aria-label="Who is paid" disabled></select></label>
      </div>
      <label><span>Their key on this machine</span><input type="text" aria-label="The key paid" disabled /></label>
      <div class="field" style="margin-top:10px">
        <label><span>Amount, wei</span><input type="text" aria-label="Amount, in wei" value="30" disabled /></label>
      </div>
      <button type="button" class="primary wide-button sk" disabled>Prove the transfer</button>
      <p class="note slot slot3"></p>
      <p class="note slot tx"></p>
    </section>
    {@render side()}
  </div>
{:else if kind === 'shielded'}
  <section>
    <div class="tape-head">
      <h2>Shielded coins</h2>
      <span class="in-view"><Skeleton chars={28} /></span>
    </div>
    <div class="facts-grid">
      {#each [['Notes made', 4], ['Nullifiers recorded', 4], ['Transactions', 4], ['Roots to anchor to', 4], ['Note tree root, now', 66], ['Nullifier tree root', 66]] as const as [label, chars]}
        <p class="fact"><b>{label}</b><span><Skeleton {chars} /></span></p>
      {/each}
    </div>
    <p class="note">
      The machine holds commitments, never notes. A transaction spends two notes and makes two, and publishes their nullifiers, the new commitments, the root it was proven against, and each new note sealed to its owner with ML-KEM-768.
      Who paid whom, and how much, only the payer and the payee learn. The proof travels to the operators beside the message, each checks it, and the settlement that takes the transaction in proves the check again; no proof of a
      transaction ever reaches the chain.
    </p>
  </section>
  <div class="actions">
    <SkWallet />
    {@render side()}
  </div>
{:else}
  <section>
    <h2><Skeleton chars={12} /></h2>
    <p class="about">
      Anyone can create a machine on the hub, of any type. This page runs {listed(Object.values(APPS).map((app) => app.name))}; this machine runs something else, so what follows is what the hub
      itself knows: the messages posted to it, as bytes, and how far it has settled.
    </p>
  </section>
  <div class="stack">
    <SkPostForm first="First part" firstHint="the message's first string of bytes" second="Second part" secondHint="its second" note="What they mean is up to the machine's app." />
  </div>
{/if}
{#if m.tip || all}
  <div class="contents" data-sk-if="tip">
    <section>
      <h2>Exits</h2>
      <p class="note">
        What the machine pays out, each exit to an account. A vault pays an exit once the hub has pinned a settled
        configuration that holds it; anyone pins. The account an exit names withdraws it to itself or to any account it
        chooses; anyone else withdraws it to that account.
      </p>
      <div class="field">
        <button type="button" class="pin sk" disabled>Pin where it settled</button>
        <span class="note"><Skeleton chars={32} /></span>
      </div>
      {#if m.exits || all}
        <table data-sk-if="exits">
          <thead><tr><th>Exit</th><th>To</th><th>Wei</th><th></th></tr></thead>
          <tbody data-sk-list="exits">
            {#each { length: m.exits }}<tr data-sk-item><td><Skeleton chars={2} /></td><td class="mono"><Skeleton chars={11} /></td><td><Skeleton chars={6} /></td><td><Skeleton chars={8} /></td></tr>{/each}
          </tbody>
        </table>
      {/if}
      {#if !m.exits || all}<p class="note" data-sk-unless="exits">No exit yet.</p>{/if}
      <p class="note slot"></p>
      <p class="note slot tx"></p>
    </section>
    <section class="folded"><details><summary><h2>Facts about it</h2></summary></details></section>
  </div>
{/if}
<div class="tables">
  <SkTable title="Messages" list="rows" rows={m.rows} columns={appOf(kind).columns} />
  {#if m.costs || all}<div class="contents" data-sk-if="costs"><SkTable title="Settlements" list="settlements" rows={m.settlements} wide columns={settlementColumns(true)} /></div>{/if}
  {#if !m.costs || all}<div class="contents" data-sk-unless="costs"><SkTable title="Settlements" list="settlements" rows={m.settlements} wide columns={settlementColumns(false)} /></div>{/if}
</div>
