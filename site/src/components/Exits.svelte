<!-- What a machine does on Ethereum: its exits, each a call executed under the state the machine is settled at, or a
     pinned one (Pinned States), or given up by its owner. The standard's, for every kind. For a machine the page does not
     run, the exits its vault has paid, as its logs say: the rest stand in an outbox the chain holds only as a hash. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { etherExact } from '../lib/format';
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
  import { untrack } from 'svelte';

  let { machine: m }: { machine: Machine } = $props();

  const note = $derived(kept('machine ' + m.index + ' exits', () => new Note()));
  // The state an execution of each exit reads: the one the machine is settled at, which the vault reads with no pin,
  // or else the last pin that holds it. The outbox only grows, so a settled exit stays under every later state.
  const under = (index: number): { configuration: Hex } | undefined =>
    m.settled.envelope && m.settled.envelope.exits > index ? m.settled
    : [...m.pins].reverse().find((p) => p.envelope && p.envelope.exits > index);

  /** `MachineVault.paid(index)`: whether exit `index` was paid. */
  const PAID = '0xefa51cda';
  let paid = $state<Record<number, boolean>>({});
  $effect(() => {
    const vault = m.creator;
    const count = m.exits.length;
    void m.pins.length;
    for (let k = 0; k < count; k++) {
      // Only a settled exit can be paid, and a paid one stays paid.
      if (untrack(() => paid[k]) || !under(k)) continue;
      hub.rpc<Hex>('eth_call', [{ to: vault, data: PAID + k.toString(16).padStart(64, '0') }, 'latest'])
        .then((word) => (paid[k] = BigInt(word) !== 0n))
        // Not read: the execution is offered, and its gas, worked out first, says if it was done.
        .catch(() => (paid[k] ??= false));
    }
  });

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
  // A machine the page does not run: what its vault's logs say it paid, read again as the chain moves on.
  $effect(() => {
    void hub.head;
    if (!m.tip) void readPaidExits(m.index, m.created.block);
  });
  const logged = $derived(paidExits.of[m.index]);

  const owns = (e: Exit) => !!account.using && account.using.address.toLowerCase() === e.owner.toLowerCase();
</script>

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
  {#if !m.tip}
    <p class="about">
      This page does not run this machine's program. Its exits stand in its outbox, which the chain holds only inside the
      hash of its state, so the page lists the exits its vault has paid: executed, or given up by their owner. Whoever runs
      the program can execute the others, or give them up, through its vault.
    </p>
    {#if logged === undefined}
      <p class="note"><Skeleton chars={34} /></p>
    {:else if logged.length}
      <div class="scroll window">
      <table class="fixed stack-lg"><colgroup><col style:width="calc(6ch + 20px)" /><col /><col style:width="calc(22ch + 20px)" /><col /><col /><col /><col style:width="calc(22ch + 36px)" /></colgroup>
        <thead><tr><th class="num">#</th><th>To</th><th class="num">Amount</th><th>Data</th><th>Origin</th><th>Owner</th><th></th></tr></thead>
        <tbody>
          {#each logged as e (e.index)}
            <tr>
              <td class="num" data-head="#">{e.index}</td>
              <td class="exit-to" data-head="To"><Fitted value={e.executed ? e.executed.to : e.abandoned!.payee} /></td>
              <td class="num" data-head="Amount">{etherExact(e.value)} Ether</td>
              <td class="one-line" data-head="Data"><span class="soft">not logged</span></td>
              <td class="one-line" data-head="Origin"><span class="soft">not logged</span></td>
              <td class="exit-to" data-head="Owner">{#if e.abandoned}<Fitted value={e.abandoned.owner} />{:else}<span class="soft">not logged</span>{/if}</td>
              <td class="one-line" data-head="">{e.executed ? 'Executed' : 'Given up'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      </div>
    {:else}
      <p class="note">No exit executed or given up yet.</p>
    {/if}
  {:else if m.exits.length}
    <div class="scroll window">
    <table class="fixed stack-lg"><colgroup><col style:width="calc(6ch + 20px)" /><col /><col style:width="calc(22ch + 20px)" /><col /><col /><col /><col style:width="calc(22ch + 36px)" /></colgroup>
      <thead><tr><th class="num">#</th><th>To</th><th class="num">Amount</th><th>Data</th><th>Origin</th><th>Owner</th><th></th></tr></thead>
      <tbody>
        {#each m.exits as e (e.index)}
          {@const p = under(e.index)}
          <tr>
            <td class="num" data-head="#">{e.index}</td>
            <td class="exit-to" data-head="To"><Fitted value={e.to} /></td>
            <td class="num" data-head="Amount">{etherExact(e.value)} Ether</td>
            <td class="one-line" data-head="Data">{#if e.data === '0x'}<span class="soft">none</span>{:else}<CopyText value={e.data} fill />{/if}</td>
            <td class="one-line" data-head="Origin">{#if /^0x0*$/.test(e.origin)}<span class="soft">the machine</span>{:else}<CopyText value={e.origin} fill />{/if}</td>
            <td class="exit-to" data-head="Owner"><Fitted value={e.owner} /></td>
            <td class="one-line" data-head="">
              {#if !p}Not settled yet
              {:else if paid[e.index] === undefined}<Skeleton chars={8} />
              {:else if paid[e.index]}Done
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
