<!-- The tape. The strip holds three laps of the ring and draws only the cells in view; as it nears either end it moves
     back a whole lap, which shows the same cells, so it scrolls without end. -->
<script lang="ts">
  import { number } from '../../lib/format';
  import { kept } from '../../lib/kept';
  import type { BrainfuckTip } from './app';
  import { knownCells, reader, RING, ring } from './tape';
  import TapeCell from './TapeCell.svelte';

  let { tip, machine }: { tip: BrainfuckTip; machine: number } = $props();

  // A cell's width and the gap after it.
  const PITCH = 48;
  const LAP = RING * PITCH;

  // Where this tape was scrolled to when it was last on the page, if it was.
  const place = $derived(kept('machine ' + machine + ' tape', () => ({ left: null as number | null })));
  let strip = $state<HTMLElement>();
  let ruler = $state<HTMLElement>();
  let left = $state(0);
  let width = $state(0);
  let dragging = $state(false);
  let typed = $state('');

  const value = $derived(reader(tip));
  const known = $derived(knownCells(tip));
  const listed = $derived(tip.cells.map(([i]) => i));
  // The cells drawn: those in view, and two more at each side.
  const drawn = $derived.by(() => {
    const out: number[] = [];
    if (width) for (let v = Math.floor(left / PITCH) - 2; v <= Math.ceil((left + width) / PITCH) + 2; v++) out.push(v);
    return out;
  });
  const first = $derived(ring(Math.ceil(left / PITCH)));
  const last = $derived(ring(Math.floor((left + width) / PITCH) - 1));
  // Where the view is on the ruler: in two pieces when it crosses the seam.
  const boxes = $derived(first <= last ? [[first, last]] : [[first, RING - 1], [0, last]]);
  const share = (cells: number) => (100 * cells) / RING + '%';

  // The strip's width read as soon as it is on the page, before it is first painted, so its cells are drawn in the
  // first frame and not in the next (the binding is told later, by a ResizeObserver).
  $effect(() => {
    if (strip && !width) width = strip.clientWidth;
  });

  let placed = false;
  $effect(() => {
    if (placed || !width || !strip) return;
    placed = true;
    if (place.left !== null) strip.scrollLeft = place.left;
    else {
      // Open on cell 0 and the pointer together, by the short way round, with the ring's seam in view when the
      // pointer is near it; when the two do not fit, on the pointer alone.
      const fit = Math.floor(width / PITCH) - 4;
      const mid = tip.dp <= fit ? tip.dp / 2 : RING - tip.dp <= fit ? -(RING - tip.dp) / 2 : tip.dp;
      strip.scrollLeft = LAP + mid * PITCH + PITCH / 2 - 2 - width / 2;
    }
    left = strip.scrollLeft;
  });

  function scrolled() {
    if (!strip?.isConnected || !placed) return;
    if (strip.scrollLeft < LAP / 2) strip.scrollLeft += LAP;
    else if (strip.scrollLeft > 2.5 * LAP - width) strip.scrollLeft -= LAP;
    left = place.left = strip.scrollLeft;
  }

  const centre = () => ring(Math.floor((left + width / 2) / PITCH));
  /** Bring cell i to the middle of the view, by the shortest way round the ring. */
  function goTo(i: number, instant = false) {
    if (!strip) return;
    const aim = LAP + i * PITCH + PITCH / 2 - 2 - width / 2;
    let target = aim;
    for (const lap of [-LAP, LAP]) if (Math.abs(aim + lap - strip.scrollLeft) < Math.abs(target - strip.scrollLeft)) target = aim + lap;
    const near = !instant && Math.abs(target - strip.scrollLeft) < 60 * PITCH;
    strip.scrollTo({ left: target, behavior: near ? 'smooth' : 'auto' });
    if (!near) left = strip.scrollLeft;
  }
  function back() {
    const at = centre();
    goTo(listed.findLast((i) => i < at) ?? listed[listed.length - 1]);
  }
  function next() {
    const at = centre();
    goTo(listed.find((i) => i > at) ?? listed[0]);
  }
  function entered(event: KeyboardEvent) {
    const digits = typed.replace(/[\s,]/g, '');
    if (event.key === 'Enter' && /^\d+$/.test(digits)) goTo(ring(Number(digits)));
  }
  function pressed(event: KeyboardEvent) {
    const moves: Record<string, number> = { ArrowRight: PITCH, ArrowLeft: -PITCH, PageDown: width - PITCH, PageUp: PITCH - width };
    if (event.key in moves) strip?.scrollBy({ left: moves[event.key] });
    else if (event.key === 'Home') goTo(0);
    else if (event.key === 'End') goTo(tip.dp);
    else return;
    event.preventDefault();
  }

  /** Until the pointer is let go, follow each move of it. */
  function follow(node: HTMLElement, id: number, move: (event: PointerEvent) => void, done?: () => void) {
    node.setPointerCapture(id);
    const stop = () => {
      node.removeEventListener('pointermove', move);
      node.removeEventListener('pointerup', stop);
      node.removeEventListener('pointercancel', stop);
      done?.();
    };
    node.addEventListener('pointermove', move);
    node.addEventListener('pointerup', stop);
    node.addEventListener('pointercancel', stop);
  }
  // A mouse drags the strip; touch and trackpads scroll it as they would anything.
  function grab(event: PointerEvent) {
    if (!strip || event.pointerType !== 'mouse' || event.button !== 0) return;
    const node = strip;
    const start = { x: event.clientX, left: node.scrollLeft };
    dragging = true;
    follow(node, event.pointerId, (e) => { node.scrollLeft = start.left - (e.clientX - start.x); }, () => { dragging = false; });
  }
  // The ruler is the ring's scrollbar: press anywhere on it to go there, and drag to sweep the whole tape.
  function sweep(event: PointerEvent) {
    if (!ruler) return;
    const node = ruler;
    const at = (e: PointerEvent) => {
      const box = node.getBoundingClientRect();
      return Math.min(RING - 1, Math.max(0, Math.floor((RING * (e.clientX - box.left)) / box.width)));
    };
    goTo(at(event), true);
    follow(node, event.pointerId, (e) => goTo(at(e), true));
  }
</script>

<section>
  <div class="tape-head">
    <h2>Tape</h2>
    <span class="in-view">cells {number(first)} to {number(last)} in view, of {number(RING)}; drag the strip or the ruler</span>
    <div class="tape-tools">
      <button type="button" title="Cell 0, where every message starts" onclick={() => goTo(0)}>Cell 0</button>
      <button type="button" title="The cell the last message left the pointer at" onclick={() => goTo(tip.dp)}>Pointer</button>
      <button type="button" title="The previous cell that is not zero" disabled={!listed.length} onclick={back}>‹ Value</button>
      <button type="button" title="The next cell that is not zero" disabled={!listed.length} onclick={next}>Value ›</button>
      <input type="text" inputmode="numeric" spellcheck="false" placeholder="go to cell" aria-label="Go to cell" bind:value={typed} onkeydown={entered} />
    </div>
  </div>
  <div class="tape-frame">
    <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
    <div class="tape" class:dragging role="region" tabindex="0" aria-label="The tape; scroll or drag sideways, or use the arrow keys"
      bind:this={strip} bind:clientWidth={width} onscroll={scrolled} onkeydown={pressed} onpointerdown={grab}>
      <div class="tape-track" style:width="{3 * LAP}px">
        {#each drawn as v (v)}
          {@const i = ring(v)}
          <TapeCell {i} value={value(i)} pointer={i === tip.dp} left="{v * PITCH}px" />
          {#if i === tip.dp}<div class="caret" style:left="{v * PITCH}px">▲ dp</div>{/if}
          {#if i === 0}<div class="seam" style:left="{v * PITCH - 3}px"><span>↻ back to cell 0</span></div>{/if}
        {/each}
      </div>
    </div>
  </div>
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="ruler" title="The whole ring: click or drag to go there" bind:this={ruler} onpointerdown={sweep}>
    {#if known < RING}<i class="unknown" style:left={share(known)} style:width={share(RING - known)}></i>{/if}
    {#each listed as i (i)}<i style:left={share(i)}></i>{/each}
    <i class="dp" style:left={share(tip.dp)}></i>
    {#each boxes as [from, to]}<i class="view" style:left={share(from)} style:width={share(to - from + 1)}></i>{/each}
  </div>
  <div class="scale">{#each [0, 8192, 16384, 24576, 32767] as mark}<span>{number(mark)}</span>{/each}</div>
</section>
