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

  let { model }: { model: Model } = $props();

  // Messages handed to the operator off the chain, waiting in its pool or taken into a run not yet settled: the chain
  // shows none of them until a settlement carries them.
  const offChain = (machine: number) =>
    (hub.op?.hub.pool ?? []).filter((p) => p.machine === machine).length
    + (hub.op?.hub.timeline ?? []).filter((e) => e.machine === machine && e.id.startsWith('0x')).length;
  const work = (m: { index: number; unsettled: number }) => m.unsettled + offChain(m.index);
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

  // What sending the rest may cost, and whether the account can pay.
  let price = $state<bigint | null>(null);
  let holds = $state<bigint | null>(null);
  $effect(() => {
    if ((phase !== 'ready' && phase !== 'stopped') || !account.using) return;
    Promise.all([hub.rpc<string>('eth_gasPrice', []), hub.rpc<string>('eth_getBalance', [account.using.address, 'latest'])])
      .then(([a, b]) => ((price = BigInt(a)), (holds = BigInt(b))))
      .catch(() => (price = holds = null));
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

  interface Step {
    mark: '' | 'now' | 'done' | 'failed';
    title: string;
    detail: string;
    /** How much of it is done, of 100. */
    bar?: number;
  }
  // A landing's steps, each with what it does until the landing says more.
  const STEPS: [title: string, detail: string][] = [
    ['Leaves', 'proven as each message arrives'],
    ['Joins and root proof', "every machine's leaves joined under one root"],
    ['Verification on Ethereum', 'the hub checks the root, a transaction at a time'],
    ['Settled', "the hub moves every machine's configuration at once"],
  ];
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

<section>
  <h2>Settle</h2>
  <div class="row"><button type="button" class="primary" id="settle" disabled={still} onclick={clicked}>{label}</button>{#if out}<button type="button" id="settle-out" onclick={out.go}>{out.label}</button>{/if}</div>
  <p class="note">{help}</p>
  <p class="note {poor ? 'bad' : ''}">{cost}</p>
  <p class="note bad">{settling.error}</p>
  <p class="note">{last}</p>
  <ul class="steps" id="landing">
    {#each steps as { mark, title, detail, bar }}
      <li class={mark}>
        <span class="mark"></span>
        <div>
          <div>{title}</div>
          <div class="detail">{detail}</div>
          {#if bar !== undefined}<div class="bar"><div style:width="{bar}%"></div></div>{/if}
        </div>
      </li>
    {/each}
  </ul>
  <p class="note {failed ? 'bad' : ''}">{note}</p>
</section>
