<!-- Settling: the hub's, not a machine's, so the same panel stands on every view. It is two clicks: the operator proves what
     waits, and then the wallet connected sends it. -->
<script lang="ts">
  import { account } from '../lib/account.svelte';
  import { ether, listed, number, plural, seconds } from '../lib/format';
  import { setOperator } from '../lib/cog';
  import { hub } from '../lib/hub.svelte';
  import { link } from '../lib/link.svelte';
  import { canSettle } from '../lib/posting';
  import { settling } from '../lib/settling.svelte';
  import type { Model } from '../lib/survey';
  import { STEPS } from '../lib/steps';
  import Skeleton from './Skeleton.svelte';

  let { model }: { model: Model } = $props();

  // Every message of a machine's run is on the chain, posted through its vault or as a batch's marker.
  const work = (m: { index: number; unsettled: number }) => m.unsettled;
  // The operator settles every machine it can prove, in the hub's order.
  const now = $derived(model.machines.filter((m) => m.kind && work(m) > 0 && !m.prover?.broken));
  const count = $derived(now.reduce((sum, m) => sum + work(m), 0));
  // How far this page's own settlement is.
  const phase = $derived(settling.phase);
  const here = $derived(settling.landing !== null);
  const landing = $derived(settling.landing ?? hub.op?.landing ?? null);
  const failed = $derived(landing?.stage === 'failed');
  const under = $derived(landing !== null && ['leaves', 'closing', 'planning', 'sending'].includes(landing.stage));

  // Going on needs an operator, and none answers.
  const unset = $derived((phase === 'idle' || (phase === 'stopped' && !settling.left.length)) && link.phase !== 'open' && link.phase !== 'connecting');

  const label = $derived(
    unset ? 'Set Operator' :
    phase === 'sending' ? 'Settling: ' + settling.sent + ' of ' + settling.total
    : phase === 'asked' ? 'Aggregating'
    : phase === 'ready' ? 'Settle in ' + plural(settling.left.length, 'transaction')
    : phase === 'stopped' ? (settling.left.length ? 'Go on: ' + plural(settling.left.length, 'transaction') + ' left' : 'Go on settling')
    : !canSettle() ? (!account.using ? 'Connect a wallet to settle' : 'Connecting to the operator')
    : under ? 'Settling'
    : !count ? 'Nothing to settle'
    : 'Aggregate ' + plural(count, 'message'));
  const still = $derived(
    unset ? false :
    phase === 'sending' || phase === 'asked' ? true
    : phase === 'ready' ? !account.using
    : phase === 'stopped' ? !account.using || (!settling.left.length && link.phase !== 'open')
    : !canSettle() || under || !count);
  // The way out of where things are.
  const out = $derived(
    // The wallet sends calls it was handed in sequence by itself: the page cannot stop them.
    phase === 'sending' ? (settling.calls ? null : { label: 'Stop', go: () => settling.stop() })
    : phase === 'asked' ? { label: 'Cancel', go: () => settling.drop() }
    : phase === 'ready' || phase === 'stopped' ? { label: 'Start over', go: () => settling.drop() }
    : null);

  const help = $derived(
    !count ? 'One root proof covers every message posted and not yet settled, on every machine.'
    : 'One root proof covers ' + (now.length > 4 ? plural(now.length, 'machine') : listed(now.map((m) => number(work(m)) + ' on machine ' + m.index))) + '.');

  // What sending the rest may cost, and whether the account can pay. While the chain is asked, a skeleton stands where
  // the price goes.
  let price = $state<bigint | null>(null);
  let holds = $state<bigint | null>(null);
  let pricing = $state(false);
  $effect(() => {
    if ((phase !== 'ready' && phase !== 'stopped') || !account.using) return;
    pricing = price === null;
    Promise.all([hub.rpc<string>('eth_gasPrice', []), hub.rpc<string>('eth_getBalance', [account.using.address, 'latest'])])
      .then(([a, b]) => ((price = BigInt(a)), (holds = BigInt(b))))
      .catch(() => (price = holds = null))
      .finally(() => (pricing = false));
  });
  // A settlement verifies one proof, of one shape however much it covers, so one costs about what the last did.
  const before = $derived(model.settlements.findLast((g) => g.stats?.gas)?.stats?.gas ?? 107_000_000);
  const gas = $derived(settling.left.length ? Math.max(0, before - settling.gas) : 0);
  const worth = $derived(price === null ? null : BigInt(gas) * price);
  const poor = $derived(worth !== null && holds !== null && holds < worth);
  const cost = $derived(
    (phase !== 'ready' && phase !== 'stopped') || !gas ? ''
    : !account.using ? 'Connect a wallet to send them.'
    : 'About ' + number(Math.max(1, Math.round(gas / 1e6))) + ' million gas' + (worth === null ? '' : ', ' + ether(worth) + ' at the price now') + '.'
      + (poor ? ' This account holds ' + ether(holds!) + '.' : '') + ' ' + account.using.name + (account.using.id === 'box.sigil.ark' ? ' asks once, for all of them.' : ' asks about each one, or once for all if it sends calls in sequence.'));
  const asking = $derived(pricing && !!cost && !!account.using);

  interface Step {
    mark: '' | 'now' | 'done' | 'failed';
    title: string;
    detail: string;
    /** How much of it is done, of 100. */
    bar?: number;
  }
  const steps = $derived.by<Step[]>(() => {
    if (!landing) return STEPS.map(([title, detail]) => ({ mark: '', title, detail }));
    const st = landing.stats;
    const done = landing.stage === 'done';
    const at = { leaves: 0, closing: 1, planning: 1, ready: 2, sending: 2, stopped: 2, done: 3, failed: -1 }[landing.stage];
    // It waits for whoever reads the page.
    const waits = landing.stage === 'ready' || landing.stage === 'stopped';
    // Where a failed landing stopped: a root on its way had its leaves and its proof.
    const failedAt = st.root_bytes ? 2 : st.leaves ? 1 : 0;
    const marked = (i: number) => (failed ? (i < failedAt ? 'done' : i === failedAt ? 'failed' : '') : at > i || done ? 'done' : at !== i ? '' : !waits ? 'now' : here && settling.error ? 'failed' : '');
    const on = landing.steps.map((x) => x.machine);
    const of = plural(st.messages, 'message') + ' on ' + (on.length > 4 ? plural(on.length, 'machine') : (on.length === 1 ? 'machine ' : 'machines ') + listed(on));
    const sent = waits || (here && landing.stage === 'sending')
      ? (landing.sent && landing.total ? landing.sent + ' of ' + plural(landing.total, 'transaction') + ' mined' + (waits ? '' : ', ') : '') + (landing.sent && waits ? '' : landing.note)
      : landing.total
      ? landing.sent ? landing.sent + ' of ' + plural(landing.total, 'transaction') + ' mined' : plural(landing.total, 'transaction') + ' planned, estimating their gas'
      : landing.sent ? plural(landing.sent, 'transaction') + ' mined' : landing.note;
    const said: [title: string, detail: string][] = [
      [landing.steps.length && st.messages ? 'Leaves of ' + of : STEPS[0][0], at === 0 ? (landing.leaves_proven ? plural(landing.leaves_proven, 'leaf', 'leaves') + ' proven, waiting for the rest' : landing.note) : st.leaves ? plural(st.leaves, 'leaf', 'leaves') : ''],
      [STEPS[1][0], at === 1 ? landing.note || 'working out the transactions' : st.root_bytes ? plural(st.joins, 'join') + ', root of ' + number(st.root_cycles) + ' cycles, ' + number(st.root_bytes) + ' bytes, ' + seconds(st.prove_seconds) : ''],
      [STEPS[2][0], at === 2 ? sent : done && st.transactions ? plural(st.transactions, 'transaction') + ', ' + number(st.gas) + ' gas, ' + seconds(st.land_seconds) : ''],
      [STEPS[3][0], done && on.length ? 'The hub holds where ' + (on.length === 1 ? 'machine ' + on[0] + ' stood' : 'each machine stood') + ' after those messages.' : ''],
    ];
    return said.map(([title, detail], i) => ({
      mark: marked(i),
      title,
      detail: detail || STEPS[i][1],
      bar: i === 2 && at === 2 && landing.total ? Math.min(100, (100 * landing.sent) / landing.total) : undefined,
    }));
  });

  // Once a landing is over, what it did stays, under its own name: the button above is for the next one.
  const last = $derived(landing && (failed || landing.stage === 'done') && count ? (failed ? 'The settlement that failed:' : 'The last settlement:') : '');
  const note = $derived(
    !landing ? ''
    : failed ? landing.error
    : under && hub.op?.now && landing.started ? seconds((landing.finished || hub.op.now) - landing.started) + ' so far' + (landing.resumed ? ', picked up where it stopped' : '')
    : '');

  const clicked = () => (unset ? setOperator() : phase === 'ready' || phase === 'stopped' ? settling.go() : settling.ask());
</script>

<!-- Its lines are kept while empty, and what may be said later shares one, so that nothing below it moves. -->
<section>
  <h2>Settle</h2>
  <div class="row"><button type="button" class="primary settle" id="settle" class:busy={phase === 'asked' || phase === 'sending'} disabled={still} onclick={clicked}>{label}</button>{#if out}<button type="button" id="settle-out" onclick={out.go}>{out.label}</button>{/if}</div>
  <p class="note slot2">{help}</p>
  <p class="note slot3">{#if asking}<Skeleton chars={60} />{:else if cost}<span class:bad={poor}>{cost}</span>{/if}{#if settling.error}{cost || asking ? ' ' : ''}<span class="bad">{settling.error}</span>{/if}{#if last}{cost || asking || settling.error ? ' ' : ''}{last}{/if}</p>
  <ul class="steps" id="landing">
    {#each steps as { mark, title, detail, bar }, i}
      <li class={mark}>
        <span class="mark"></span>
        <div>
          <div>{title}</div>
          <div class="detail">{detail}</div>
          {#if i === 2}<div class="bar" class:idle={bar === undefined}><div style:width="{bar ?? 0}%"></div></div>{/if}
        </div>
      </li>
    {/each}
  </ul>
  <p class="note slot {failed ? 'bad' : ''}">{note}</p>
</section>
