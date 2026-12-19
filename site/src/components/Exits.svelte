<!-- What a machine pays out: its exits, each withdrawn under the state the machine is settled at, and a pin, which
     keeps a state good for a withdrawal after the machine moves on. The standard's, for every kind. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { etherExact, number, plural, short } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { kept } from '../lib/kept';
  import { Note } from '../lib/note.svelte';
  import { canPost } from '../lib/posting';
  import type { Hex } from '../lib/types';
  import { pinCalldata } from '../lib/wasm';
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
  const pinnedHere = $derived(m.pins.some((p) => p.configuration === m.settled.configuration));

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

  /** What the note is at work on: the pin, or an exit's withdrawal. */
  let doing = $state<'pin' | number | null>(null);
  /** Send `tx`, and say how it went: true once a block has taken it. */
  async function send(what: string, tx: { to: Hex; data: Hex }): Promise<boolean> {
    if (note.busy) return false;
    note.busy = true;
    try {
      note.say('Waiting for ' + (account.using?.name ?? 'the wallet'));
      const hash = await account.send(tx);
      note.say('Sent, waiting for a block: ' + short(hash));
      const at = Date.now();
      const receipt = await account.mined(hash, () => Date.now() - at > 180_000);
      if (!receipt) throw new Error('no block has taken ' + short(hash) + ' in three minutes');
      note.say(what + ' in block ' + number(receipt.block) + '.', 'good');
      note.tx = receipt.hash;
      void hub.tick();
      note.busy = false;
      return true;
    } catch (error) {
      note.say('Not sent: ' + (error instanceof Error ? error.message : String(error)), 'bad');
    }
    note.busy = false;
    return false;
  }

  const pin = () => ((doing = 'pin'), send('Pinned', { to: hub.cfg!.hub, data: pinCalldata(m.index) }));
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
    it names may have it sent anywhere; anyone else can only send it to that address.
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
  <div class="field pin-tool">
    <button type="button" class="pin" class:busy={note.busy && doing === 'pin'} disabled={!canPost() || note.busy || pinnedHere} onclick={pin}>
      {pinnedHere ? 'Settled State Pinned' : 'Pin the Settled State'}
    </button>
    <span class="note">{m.pins.length ? plural(m.pins.length, 'state') + ' pinned; the last in block ' + number(m.pins[m.pins.length - 1].at.block) : 'None pinned yet'}</span>
  </div>
  <p class="note">
    Optional. A withdrawal reads the state the machine is settled at. If a settlement lands first, the withdrawal fails,
    costs only its gas, and is sent again under the new state. A pin keeps a state good for withdrawals forever, for a
    machine that settles faster than a withdrawal lands.
  </p>
</section>
{/if}
