<!-- A long value, such as an address or a key, as wide as its line: whole where it fits, else its start and end either
     side of an ellipsis. Its title holds it whole. -->
<script lang="ts">
  let { value }: { value: string } = $props();

  let width = $state(0);
  let el: HTMLElement | undefined = $state();
  // Measured again once the page's fonts are in: before, the width is a stand-in font's.
  let fontsIn = $state(false);
  $effect(() => void document.fonts.ready.then(() => (fontsIn = true)));
  const fitted = $derived.by(() => {
    void fontsIn;
    let charWidth = 8;
    if (el) {
      const probe = document.createElement('span');
      probe.style.cssText = 'position:absolute;visibility:hidden;white-space:nowrap';
      probe.textContent = value.slice(2, 102) || '0'.repeat(100);
      el.appendChild(probe);
      charWidth = probe.getBoundingClientRect().width / probe.textContent.length || 8;
      probe.remove();
    }
    const room = Math.floor(width / charWidth) - 1;
    if (!width || value.length <= room) return value;
    const keep = Math.max(16, room - 1);
    return value.slice(0, Math.ceil(keep * 0.6)) + '…' + value.slice(value.length - Math.floor(keep * 0.4));
  });
</script>

<span class="mono fill" title={value} bind:clientWidth={width} bind:this={el}>{fitted}</span>
