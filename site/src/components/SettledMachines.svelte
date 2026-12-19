<!-- The machines a settlement moved, on one line in its cell: each with its index and name where they all fit, else
     each by its index, else how many, which opens the whole list under the row. Every name is in a title. -->
<script lang="ts">
  import { listed, plural } from '../lib/format';
  import { hrefOf } from '../lib/route.svelte';

  let { moved, open, toggle }: { moved: { index: number; name: string }[]; open: boolean; toggle: () => void } = $props();

  let width = $state(0);
  let el: HTMLElement | undefined = $state();
  // Measured again once the page's fonts are in: before, the width is a stand-in font's.
  let fontsIn = $state(false);
  $effect(() => void document.fonts.ready.then(() => (fontsIn = true)));
  const charWidth = $derived.by(() => {
    void fontsIn;
    if (!el) return 8.4;
    const probe = document.createElement('span');
    probe.style.cssText = 'position:absolute;visibility:hidden;white-space:nowrap';
    probe.textContent = '0'.repeat(100);
    el.appendChild(probe);
    const w = probe.getBoundingClientRect().width / 100;
    probe.remove();
    return w || 8.4;
  });
  const room = $derived(width ? Math.floor(width / charWidth) : Infinity);
  const named = $derived(moved.map((m) => m.index + ' ' + m.name).join(', ').length);
  const numbered = $derived(moved.map((m) => m.index).join(', ').length);
  const form = $derived(named <= room ? 'named' : numbered <= room ? 'numbered' : 'counted');
  const all = $derived(listed(moved.map((m) => m.index + ' ' + m.name)));
</script>

<span class="settled-machines" bind:clientWidth={width} bind:this={el}>
  {#if form === 'counted'}
    <button type="button" class="link" aria-expanded={open} title={all} onclick={toggle}>{plural(moved.length, 'machine')}</button>
  {:else}
    {#each moved as m, i (m.index)}{i ? ', ' : ''}<a href={hrefOf(m.index)} title={m.index + ' ' + m.name}>{form === 'named' ? m.index + ' ' + m.name : m.index}</a>{/each}
  {/if}
</span>
