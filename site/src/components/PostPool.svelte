<!-- Posting the operator's pool: the hub's, not a machine's, and apart from settling. The operator proves one aggregate
     over the entries handed to it, on every machine, and the wallet connected sends the batch. A batch orders its
     entries on the chain; a settlement later folds them. Priming lives here too: an entry applies only inside its
     machine's window, which a batch ending on the machine opens for a lifetime, so a machine no batch has ended on
     lately refuses every entry until one does. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { postPool, prime } from '../lib/entries';
  import { listed, number, plural } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { link } from '../lib/link.svelte';
  import { Note } from '../lib/note.svelte';
  import NoteLine from './NoteLine.svelte';

  const note = new Note();
  // The machine of each entry the operator holds that no batch carried yet.
  const pool = $derived(hub.op?.pool ?? []);
  const machines = $derived([...new Set(pool)].sort((a, b) => a - b));
  const open = $derived(link.phase === 'open');
  const ready = $derived(open && account.using !== null && !note.busy);

  // Each machine's window: shut, or open until its last epoch ends.
  const windows = $derived((hub.op?.hub.machines ?? []).filter((m) => m.window).map((m) => ({ index: m.index, kind: m.kind ?? '', w: m.window! })));
  const shut = $derived(windows.filter((m) => m.w.stale));
  // Entries pooled for a machine whose window is shut: a post now would have them refused.
  const doomed = $derived(pool.filter((m) => shut.some((s) => s.index === m)).length);
  const left = (w: { closes: number; seconds: number }) => {
    const s = Math.max(0, (w.closes + 1) * w.seconds - (hub.op?.now ?? Date.now() / 1000));
    return s >= 3600 ? Math.floor(s / 3600) + ' h ' + Math.round((s % 3600) / 60) + ' min' : Math.max(1, Math.round(s / 60)) + ' min';
  };

  const label = $derived(
    !open ? 'Connect to an operator to post'
    : !account.using ? 'Connect a wallet to post'
    : note.busy ? 'Posting'
    : !pool.length ? 'Nothing to post'
    : 'Post ' + plural(pool.length, 'entry', 'entries') + ' as a batch');
  const help = $derived(
    !pool.length ? 'Entries handed to the operator wait in its pool until a batch carries them. A batch orders them on the chain; a settlement takes them in later.'
    : 'The pool holds ' + listed(machines.map((m) => number(pool.filter((x) => x === m).length) + ' on machine ' + m)) + '. Any account may post it.');

  const go = () => note.run(async () => {
    note.say('The operator proves the batch');
    const carried = await postPool((text) => note.say(text));
    note.say('Posted a batch of ' + plural(carried, 'entry', 'entries') + ': the run takes it as the operator reads the chain.', 'good');
  });
  const primeAll = () => note.run(async () => {
    note.say('The operator proves the primers');
    const carried = await prime((text) => note.say(text));
    note.say('Posted ' + plural(carried, 'primer') + ': once the operator reads the batch, each machine it reached takes entries again.', 'good');
  });
</script>

<section>
  <h2>Post</h2>
  <div class="row">
    <button type="button" class="primary" id="post-pool" disabled={!ready || !pool.length} onclick={go}>{label}</button>
    {#if shut.length}<button type="button" id="prime" disabled={!ready} onclick={primeAll}>Prime {shut.length === 1 ? 'machine ' + shut[0].index : plural(shut.length, 'machine')}</button>{/if}
  </div>
  <p class="note">{help}</p>
  {#if doomed}<p class="note bad">{plural(doomed, 'entry', 'entries')} in the pool {doomed === 1 ? 'is' : 'are'} for a machine that needs priming: a batch now would refuse {doomed === 1 ? 'it' : 'them'}. Prime first, then post.</p>{/if}
  {#if windows.length}
    <ul class="notes">
      {#each windows as m}
        <li>Machine {m.index}{m.kind ? ' (' + m.kind + ')' : ''}: {m.w.stale ? (m.w.end ? 'its last batch end is too old' : 'no batch has ended on it yet') + ', so it refuses every entry until one does. Prime it.' : 'takes entries for ' + left(m.w) + ' more; each batch that ends on it opens the window again.'}</li>
      {/each}
    </ul>
    <p class="note">A posted entry applies only inside its machine's window: a batch ending on the machine opens it for {number(((windows[0].w.closes - windows[0].w.end) * windows[0].w.seconds) / 60)} minutes. A primer is an entry the machine refuses; the batch that carries it still ends, and opens the window.</p>
  {/if}
  <NoteLine {note} />
</section>
