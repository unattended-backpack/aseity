<!-- Posting the operator's pool: the hub's, not a machine's, and apart from settling. The operator proves one aggregate
     over the entries handed to it, on every machine, and the wallet connected sends the batch. A batch orders its
     entries on the chain; a settlement later folds them. Nothing expires: an entry waits in the pool, and on the
     chain, until a batch carries it and a settlement takes it in. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { noOperator, setOperator } from '../lib/cog';
  import { postPool } from '../lib/entries';
  import { listed, number, plural } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { link } from '../lib/link.svelte';
  import { Note } from '../lib/note.svelte';
  import NoteLine from './NoteLine.svelte';

  const note = new Note();
  // The machine of each entry the operator holds that no batch carried yet.
  const pool = $derived(hub.op?.pool ?? []);
  const machines = $derived([...new Set(pool)].sort((a, b) => a - b));
  // Entries the operator took and is still proving the message node of: a post waits for them.
  const proving = $derived((hub.op?.pending ?? []).filter((e) => e.proven === false).length);
  const open = $derived(link.phase === 'open');
  const ready = $derived(open && account.using !== null && !note.busy);

  // Posting needs an operator, and none answers: the button opens the wallet, where one is chosen, as Settle's does.
  const unset = $derived(!note.busy && noOperator());

  const label = $derived(
    unset ? 'Set Operator'
    : !open ? 'Connecting to the operator'
    : !account.using ? 'Connect a wallet to post'
    : note.busy ? 'Posting'
    : !pool.length ? 'Nothing to post'
    : 'Post ' + plural(pool.length, 'entry', 'entries') + ' as a batch');
  const help = $derived(
    !pool.length ? 'Entries handed to the operator wait in its pool until a batch carries them. A batch orders them on the chain; a settlement takes them in later.'
    : 'The pool holds ' + listed(machines.map((m) => number(pool.filter((x) => x === m).length) + ' on machine ' + m)) + '. Any account may post it.'
      + (proving ? ' The operator is still proving ' + plural(proving, 'entry', 'entries') + ' for the batch: a post now waits for ' + (proving === 1 ? 'it' : 'them') + ', seconds each.' : ''));

  const go = () => note.run(async () => {
    note.say('The operator proves the batch');
    const carried = await postPool((text) => note.say(text));
    note.say('Posted a batch of ' + plural(carried, 'entry', 'entries') + ': the run takes it as the operator reads the chain.', 'good');
  });
</script>

<section>
  <h2>Post</h2>
  <!-- The button, and what it does beside it; under them, how the last press went. -->
  <div class="act">
    <button type="button" class="primary post-pool" id="post-pool" class:busy={note.busy} disabled={!unset && (!ready || !pool.length)} onclick={unset ? setOperator : go}>{label}</button>
    <p class="note act-help">{help}</p>
  </div>
  <NoteLine {note} />
</section>
