<!-- Post a deposit privately, through the vault: first its commitment with the wei, which the escrow holds, then the
     deposit itself, handed to the operator as the reveal that claims it. A coins machine hides nothing (its commitment
     is the deposit's digest under the zero blind), so this shows the mechanism and keeps no secret. -->
<script lang="ts" module>
  import { Note } from '../../lib/note.svelte';
  import type { Hex } from '../../lib/types';

  /** A commitment posted from this browser, and the reveal kept to open it. */
  interface Sealed {
    hub: Hex;
    machine: number;
    c: Hex;
    first: Hex;
    owner: Hex;
    wei: string;
    /** Handed to the operator. */
    revealed: boolean;
  }

  /** Kept in this browser's storage: a reload must not lose the reveal, or the commitment can only be cancelled. */
  const KEPT = 'hub-private';
  class Kept {
    list = $state.raw<Sealed[]>([]);
    constructor() {
      try { this.list = JSON.parse(localStorage.getItem(KEPT) || '[]'); } catch { /* none kept */ }
    }
    set(list: Sealed[]) {
      this.list = list;
      try { localStorage.setItem(KEPT, JSON.stringify(list)); } catch { /* for this visit only */ }
    }
  }
  let kept_: Kept | undefined;
  const sealed = () => (kept_ ??= new Kept());

  class Draft {
    owner = $state<string>();
    wei = $state<number | null>(100);
    note = new Note();
    reveal = new Note();
    cancel = new Note();
  }
</script>

<script lang="ts">
  import { bytes, hexOf, number, short } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import { kept } from '../../lib/kept';
  import { link } from '../../lib/link.svelte';
  import { canPost } from '../../lib/posting';
  import type { Machine } from '../../lib/survey';
  import { wallets } from '../../lib/wallets.svelte';
  import { hollowCommitment, mintMessage } from '../../lib/wasm';
  import NoteLine from '../../components/NoteLine.svelte';

  let { machine: m }: { machine: Machine } = $props();

  const draft = $derived(kept('machine ' + m.index + ' private', () => new Draft()));
  const here = $derived(wallets.on(m.index));
  const none = $derived(!here.length);
  // The wallet chosen to hold the coin, by its id: its key on this machine is learned when the deposit is made.
  const owner = $derived(draft.owner !== undefined && here.some((w) => w.id === draft.owner) ? draft.owner : here[0]?.id);
  const store = sealed();
  const mine = $derived(store.list.filter((s) => s.hub === hub.cfg?.hub && s.machine === m.index));

  // Each commitment in the run, by its 32 bytes. Two of one `c` are two entries, and a reveal names the one it claims:
  // anyone may post a copy of a `c` they saw.
  const posted = $derived.by(() => {
    const found = new Map<Hex, (typeof m.messages)[number][]>();
    for (const e of m.messages) {
      if (e.part?.role !== 'commitment') continue;
      const c = ((e.escrow?.did === 'escrowed' ? e.escrow.c : undefined) ?? hub.whole(m.index, e.id)?.second)?.toLowerCase();
      if (c) found.set(c, [...(found.get(c) ?? []), e]);
    }
    return found;
  });
  // Where a kept commitment stands: the first still open of its `c` that holds its wei, else the last of its `c`
  // holding its wei, whatever came of it.
  const placed = (s: Sealed) => {
    const ours = (posted.get(s.c.toLowerCase()) ?? []).filter((e) => e.value === s.wei);
    return ours.find((e) => e.part?.role === 'commitment' && e.part.state === 'waiting') ?? ours.at(-1);
  };

  // The deposit's body is made first: the commitment is its digest, and the commitment's wei is what the deposit holds.
  // The reveal is kept before the commitment is sent: a commitment mined late must still find it. One never posted
  // stays listed, not in the run, until it is forgotten.
  const commit = () => draft.note.post(m.index, async () => {
    const wei = Number(draft.wei);
    if (!owner) throw new Error('make a wallet to hold the coin');
    if (!Number.isInteger(wei) || wei < 1) throw new Error('a deposit is a whole number of wei from 1');
    const key = await wallets.learn(owner, m.index);
    const first = mintMessage(bytes(key), crypto.getRandomValues(new Uint8Array(16)));
    const c = hollowCommitment(first);
    store.set([...store.list, { hub: hub.cfg!.hub, machine: m.index, c, first: hexOf(first), owner: key, wei: String(wei), revealed: false }]);
    return { first: new Uint8Array(0), second: bytes(c), value: '0x' + wei.toString(16), more: '; commitment ' + short(c) };
  });

  const reveal = (s: Sealed) =>
    draft.reveal.hand(m.index, () => {
      if (waiting(s) === null) throw new Error('no open entry under its commitment holds its wei');
      return { first: bytes(s.first), second: new Uint8Array(0), more: ', claiming escrow entry ' + waiting(s) + ' under ' + short(s.c) };
    }, false, () => ({ reveal: s.c, entry: waiting(s)! }))
      .then(() => {
        if (draft.reveal.kind === 'good') store.set(store.list.map((t) => (t.c === s.c ? { ...t, revealed: true } : t)));
      });
  const forget = (s: Sealed) => store.set(store.list.filter((t) => t.c !== s.c));

  const where = (s: Sealed) => {
    const e = placed(s);
    if (!e?.part || e.part.role !== 'commitment') return 'not in the run yet';
    if (e.part.state === 'claimed') return '#' + e.index + ', claimed by #' + e.part.by;
    if (e.part.state === 'cancelled') return '#' + e.index + ', cancelled by #' + e.part.by + ': its wei is an exit to withdraw';
    return '#' + e.index + ', escrow entry ' + e.part.entry + ', waiting for its reveal';
  };
  /** The escrow entry a kept commitment waits in, if it does. */
  const waiting = (s: Sealed) => {
    const e = placed(s);
    return e?.part?.role === 'commitment' && e.part.state === 'waiting' ? e.part.entry : null;
  };
  const ready = (s: Sealed) => waiting(s) !== null;
</script>

<section>
  <h2>Post privately</h2>
  <p class="note">
    A deposit in two parts. Its commitment is posted through the vault with the wei, which the machine's escrow holds;
    then the deposit itself is handed to the operator as the reveal that claims it, taken at the tip of the run
    whenever it comes. Until a reveal claims it, the account that posted the commitment may cancel it and take the wei
    back. A coins commitment hides nothing; anyone holding the deposit computes it.
  </p>
  <div class="field">
    <label>
      <span>A new coin for</span>
      <select aria-label="Who the private deposit is for" disabled={none} value={owner} onchange={(e) => (draft.owner = e.currentTarget.value)}>
        {#each here as w}<option value={w.id}>{w.name}</option>{/each}
      </select>
    </label>
    <label><span>Wei</span><input type="number" min="1" step="1" aria-label="The wei the private deposit holds" disabled={none} bind:value={draft.wei} /></label>
    <button type="button" disabled={!canPost() || draft.note.busy || none} onclick={commit}>Post the commitment</button>
  </div>
  <NoteLine note={draft.note} />
  {#each mine as s (s.c)}
    <hr class="split" />
    <p class="fact"><b>{wallets.who(s.owner)}, {number(s.wei)} wei, {where(s)}</b><span>{s.c}</span></p>
    <div class="row">
      {#if !s.revealed}
        <button type="button" class="primary" disabled={draft.reveal.busy || link.phase !== 'open' || !ready(s)} onclick={() => reveal(s)}>
          {link.phase === 'open' ? 'Reveal to the operator' : 'Choose an operator to reveal'}
        </button>
      {/if}
      {#if waiting(s) !== null}
        <button type="button" disabled={!canPost() || draft.cancel.busy} onclick={() => draft.cancel.cancel(m.index, waiting(s)!)}>Cancel</button>
      {/if}
      <button type="button" onclick={() => forget(s)}>Forget</button>
    </div>
  {/each}
  <NoteLine note={draft.reveal} />
  <NoteLine note={draft.cancel} />
</section>
