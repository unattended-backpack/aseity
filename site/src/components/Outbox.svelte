<!-- A machine's outbox, the standard's, the same for every machine: its exits, each a call it makes on Ethereum. Every
     settlement publishes the exits it takes in, which the hub checks against the state it settles (Opened, Owed), so
     every settled exit stands on the chain, the page running the machine's program or not. A machine the page runs adds
     the exits its messages made that no settlement has taken in yet. An exit is executed under the state the machine is
     settled at, or a pinned one (Pinned States), or given up by its owner; its vault's logs say which was done. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { etherExact, number } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { kept } from '../lib/kept';
  import { paidExits, readPaidExits } from '../lib/paidexits.svelte';
  import { Note } from '../lib/note.svelte';
  import { canPost } from '../lib/posting';
  import type { Exit, Hex } from '../lib/types';
  import { sendNoted } from '../lib/send';
  import type { Machine } from '../lib/survey';
  import CopyText from './CopyText.svelte';
  import Fitted from './Fitted.svelte';
  import Skeleton from './Skeleton.svelte';

  let { machine: m }: { machine: Machine } = $props();

  const note = $derived(kept('machine ' + m.index + ' exits', () => new Note()));
  // The state an execution of each exit reads: the one the machine is settled at, which the vault reads with no pin,
  // or else the last pin that holds it. The outbox only grows, so a settled exit stays under every later state.
  const under = (index: number): { configuration: Hex } | undefined =>
    m.settled.envelope && m.settled.envelope.exits > index ? m.settled
    : [...m.pins].reverse().find((p) => p.envelope && p.envelope.exits > index);

  // What the vault's logs say it paid, read again as the chain moves on: executed, or given up by the exit's owner.
  $effect(() => {
    void hub.head;
    void readPaidExits(m.index, m.created.block);
  });
  const paid = $derived(new Map((paidExits.of[m.index] ?? []).map((p) => [p.index, p])));
  const read = $derived(paidExits.of[m.index] !== undefined);

  /** The exit whose execution or giving up the note is at work on. */
  let doing = $state<number | null>(null);
  const send = (what: string, tx: { to: Hex; data: Hex }) => sendNoted(note, what, tx);

  // An execution reads the state the machine is settled at. If a settlement moves it on before the execution lands,
  // the vault refuses it and nothing is done; it is built again against the new state and sent once more. A call that
  // fails changes nothing either, and its error is said.
  const execute = async (index: number) => {
    const once = async () => {
      const p = under(index);
      if (!p || !hub.replica) return null;
      doing = index;
      const out = JSON.parse(hub.replica.execution(m.index, p.configuration, index));
      return { at: p.configuration, sent: await send('Executed exit ' + index, { to: out.to, data: out.data }) };
    };
    const first = await once();
    if (!first || first.sent) return;
    await hub.tick();
    if (m.settled.configuration === first.at) return;
    note.say('The machine settled again before the execution landed; executing under the state it stands at now');
    await once();
  };
  // Its owner gives an exit up, its Ether sent to the owner.
  const abandon = (index: number) => {
    const p = under(index);
    if (!p || !hub.replica || !account.using) return;
    doing = index;
    const out = JSON.parse(hub.replica.abandonment(m.index, p.configuration, index, account.using.address));
    void send('Gave up exit ' + index, { to: out.to, data: out.data });
  };
  const owns = (e: Exit) => !!account.using && account.using.address.toLowerCase() === e.owner.toLowerCase();
  const envelope = $derived(m.settled.envelope ?? null);
</script>

<section>
  <h2>Outbox</h2>
  <p class="about">
    The outbox holds the calls this machine makes on Ethereum out of the Ether it holds, its exits: a payment to an
    address, such as a withdrawal of its coins, or a call to a contract with data, which the contract is told came from
    an account inside the machine. Its messages make exits. Every settlement publishes the exits it takes in, and the hub
    checks them against the state it settles, so every settled exit stands on Ethereum for anyone to read and execute,
    once. A call that fails, short of gas or refused, changes nothing and can be executed again; only the exit's owner can
    give it up, and have its Ether sent to itself. An execution reads the state the machine is settled at, or one pinned
    under Pinned States.
  </p>
  <div class="facts-grid">
    {#if envelope}
      <p class="fact"><b>Exits Settled</b><span>{number(envelope.exits)}</span></p>
      <p class="fact"><b>Ether Held</b><span>{etherExact(envelope.held)} Ether</span></p>
      <p class="fact"><b>Root</b><CopyText value={envelope.outbox} fill /></p>
    {:else}
      <p class="fact"><b>Exits Settled</b><span>none yet</span></p>
      <p class="fact"><b>Ether Held</b><span>not published yet</span></p>
      <p class="fact"><b>Root</b><span>not published yet</span></p>
    {/if}
  </div>
  {#if m.exits.length}
    <div class="scroll window">
    <table class="fixed stack-lg"><colgroup><col style:width="calc(6ch + 20px)" /><col /><col style:width="calc(22ch + 20px)" /><col /><col /><col /><col style:width="calc(22ch + 36px)" /></colgroup>
      <thead><tr><th class="num">#</th><th>To</th><th class="num">Amount</th><th>Data</th><th>Origin</th><th>Owner</th><th></th></tr></thead>
      <tbody>
        {#each m.exits as e (e.index)}
          {@const p = under(e.index)}
          {@const done = paid.get(e.index)}
          <tr>
            <td class="num" data-head="#">{e.index}</td>
            <td class="exit-to" data-head="To"><Fitted value={e.to} /></td>
            <td class="num" data-head="Amount">{etherExact(e.value)} Ether</td>
            <td class="one-line" data-head="Data">{#if e.data === '0x'}<span class="soft">none</span>{:else}<CopyText value={e.data} fill />{/if}</td>
            <td class="one-line" data-head="Origin">{#if /^0x0*$/.test(e.origin)}<span class="soft">the machine</span>{:else}<CopyText value={e.origin} fill />{/if}</td>
            <td class="exit-to" data-head="Owner"><Fitted value={e.owner} /></td>
            <td class="one-line" data-head="">
              {#if !p}Not settled yet
              {:else if !read}<Skeleton chars={8} />
              {:else if done?.abandoned}Given Up
              {:else if done}Done
              {:else}<button type="button" class="copy" class:busy={note.busy && doing === e.index} disabled={!canPost() || note.busy} onclick={() => execute(e.index)}>Execute</button>{#if owns(e)}{' '}<button type="button" class="copy" disabled={!canPost() || note.busy} onclick={() => abandon(e.index)}>Give Up</button>{/if}{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    </div>
  {:else}
    <p class="note">No exit yet.</p>
  {/if}
</section>
