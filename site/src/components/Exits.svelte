<!-- What a machine pays out: its exits, each withdrawn under the state the machine is settled at, or a pinned one
     (Pinned States). The standard's, for every kind. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { etherExact } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { kept } from '../lib/kept';
  import { Note } from '../lib/note.svelte';
  import { canPost } from '../lib/posting';
  import type { Hex } from '../lib/types';
  import { sendNoted } from '../lib/send';
  import type { Machine } from '../lib/survey';
  import Fitted from './Fitted.svelte';
  import Skeleton from './Skeleton.svelte';
  import { untrack } from 'svelte';

  let { machine: m }: { machine: Machine } = $props();

  const note = $derived(kept('machine ' + m.index + ' exits', () => new Note()));
  // The state a withdrawal of each exit reads: the one the machine is settled at, which the vault reads with no pin,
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
        // Not read: the withdrawal is offered, and its gas, worked out first, says if it was paid.
        .catch(() => (paid[k] ??= false));
    }
  });

  /** The exit whose withdrawal the note is at work on. */
  let doing = $state<number | null>(null);
  const send = (what: string, tx: { to: Hex; data: Hex }) => sendNoted(note, what, tx);

  // A withdrawal reads the state the machine is settled at. If a settlement moves it on before the withdrawal lands,
  // the vault refuses it and pays nothing; it is built again against the new state and sent once more.
  const withdraw = async (index: number) => {
    const once = async () => {
      const p = under(index);
      if (!p || !hub.replica || !account.using) return null;
      doing = index;
      const out = JSON.parse(hub.replica.withdrawal(m.index, p.configuration, index, account.using.address));
      return { at: p.configuration, sent: await send('Withdrew ' + etherExact(out.exit.value) + ' Ether', { to: out.to, data: out.data }) };
    };
    const first = await once();
    if (!first || first.sent) return;
    await hub.tick();
    if (m.settled.configuration === first.at) return;
    note.say('The machine settled again before the withdrawal landed; withdrawing under the state it stands at now');
    await once();
  };
</script>

{#if m.tip}
<section>
  <h2>Exits</h2>
  <p class="about">
    An exit is Ether this machine pays out of its vault to an address: a withdrawal of its coins, for one. Its messages
    make exits. Once a settlement takes an exit in, anyone can withdraw it, and the vault pays each exit once. The address
    it names may have it sent anywhere; anyone else can only send it to that address. A withdrawal reads the state the
    machine is settled at, or one pinned under Pinned States. If a settlement lands first, the withdrawal fails, costs
    only its gas, and is sent again under the new state.
  </p>
  {#if m.exits.length}
    <div class="scroll window">
    <table class="fixed stack-md"><colgroup><col style:width="calc(6ch + 20px)" /><col /><col style:width="calc(22ch + 20px)" /><col style:width="calc(16ch + 20px)" /></colgroup>
      <thead><tr><th class="num">#</th><th>To</th><th class="num">Amount</th><th></th></tr></thead>
      <tbody>
        {#each m.exits as e (e.index)}
          {@const p = under(e.index)}
          <tr>
            <td class="num" data-head="#">{e.index}</td>
            <td class="exit-to" data-head="To"><Fitted value={e.to} /></td>
            <td class="num" data-head="Amount">{etherExact(e.value)} Ether</td>
            <td data-head="">
              {#if !p}Not settled yet
              {:else if paid[e.index] === undefined}<Skeleton chars={8} />
              {:else if paid[e.index]}Paid
              {:else}<button type="button" class="copy" class:busy={note.busy && doing === e.index} disabled={!canPost() || note.busy} onclick={() => withdraw(e.index)}>Withdraw</button>{/if}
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
{/if}
