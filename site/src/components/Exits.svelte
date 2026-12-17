<!-- What a machine owes: its exits, the configurations pinned on the hub, and a withdrawal under a pin. The standard's,
     for every kind. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { number, short } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { kept } from '../lib/kept';
  import { Note } from '../lib/note.svelte';
  import { canPost } from '../lib/posting';
  import type { Hex } from '../lib/types';
  import { pinCalldata } from '../lib/wasm';
  import type { Machine } from '../lib/survey';
  import NoteLine from './NoteLine.svelte';
  import Skeleton from './Skeleton.svelte';
  import { untrack } from 'svelte';

  let { machine: m }: { machine: Machine } = $props();

  const note = $derived(kept('machine ' + m.index + ' exits', () => new Note()));
  // The last pin that holds each exit: a vault pays an exit under any configuration pinned after it was made.
  const under = (index: number) => [...m.pins].reverse().find((p) => p.envelope && p.envelope.exits > index);
  const pinnedHere = $derived(m.pins.some((p) => p.configuration === m.settled.configuration));

  /** `MachineVault.paid(index)`: whether exit `index` was paid. */
  const PAID = '0xefa51cda';
  let paid = $state<Record<number, boolean>>({});
  $effect(() => {
    const vault = m.creator;
    const count = m.exits.length;
    void m.pins.length;
    for (let k = 0; k < count; k++) {
      // Only an exit under a pin can be paid, and a paid one stays paid.
      if (untrack(() => paid[k]) || !under(k)) continue;
      hub.rpc<Hex>('eth_call', [{ to: vault, data: PAID + k.toString(16).padStart(64, '0') }, 'latest'])
        .then((word) => (paid[k] = BigInt(word) !== 0n))
        // Not read: the withdrawal is offered, and its gas, worked out first, says if it was paid.
        .catch(() => (paid[k] ??= false));
    }
  });

  /** What the note is at work on: the pin, or an exit's withdrawal. */
  let doing = $state<'pin' | number | null>(null);
  async function send(what: string, tx: { to: Hex; data: Hex }) {
    if (note.busy) return;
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
    } catch (error) {
      note.say('Not sent: ' + (error instanceof Error ? error.message : String(error)), 'bad');
    }
    note.busy = false;
  }

  const pin = () => ((doing = 'pin'), send('Pinned', { to: hub.cfg!.hub, data: pinCalldata(m.index) }));
  const withdraw = (index: number) => {
    const p = under(index);
    if (!p || !hub.replica || !account.using) return;
    doing = index;
    const out = JSON.parse(hub.replica.withdrawal(m.index, p.configuration, index, account.using.address));
    return send('Withdrew ' + out.exit.value + ' wei', { to: out.to, data: out.data });
  };
</script>

{#if m.tip}
<section>
  <h2>Exits</h2>
  <p class="note">
    What the machine pays out, each exit to an account. A vault pays an exit once the hub has pinned a settled
    configuration that holds it; anyone pins. The account an exit names withdraws it to itself or to any account it
    chooses; anyone else withdraws it to that account.
  </p>
  <div class="field">
    <button type="button" class="pin" class:busy={note.busy && doing === 'pin'} disabled={!canPost() || note.busy || pinnedHere} onclick={pin}>
      {pinnedHere ? 'Pinned where it settled' : 'Pin where it settled'}
    </button>
    <span class="note">{number(m.pins.length)} pinned, the last {m.pins.length ? short(m.pins[m.pins.length - 1].configuration) : 'none'}</span>
  </div>
  {#if m.exits.length}
    <table>
      <thead><tr><th>Exit</th><th>To</th><th>Wei</th><th></th></tr></thead>
      <tbody>
        {#each m.exits as e (e.index)}
          {@const p = under(e.index)}
          <tr>
            <td>{e.index}</td>
            <td class="mono">{short(e.to)}</td>
            <td>{e.value}</td>
            <td>
              {#if !p}Not under a pin yet
              {:else if paid[e.index] === undefined}<Skeleton chars={8} />
              {:else if paid[e.index]}Paid
              {:else}<button type="button" class="copy" class:busy={note.busy && doing === e.index} disabled={!canPost() || note.busy} onclick={() => withdraw(e.index)}>Withdraw</button>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="note">No exit yet.</p>
  {/if}
  <NoteLine {note} />
</section>
{/if}
