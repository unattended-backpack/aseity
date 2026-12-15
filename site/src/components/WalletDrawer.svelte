<!-- The wallet drawer: Ark's own views (ark/packages/ark/src/lib/app.ts), the popup's and the side panel's, run by
     this page at its right edge. Its accounts are embedded wallets: Ark's vaults, kept in this browser by this page.
     The page makes room for it and scrolls beside it; its left edge is dragged to make it wider or narrower. Each
     request to the holder (a send, a batch posted, a shielded payment) opens it, and is answered in it, in Ark's
     words. Ark's styles are its own, in a shadow root, so neither restyles the other. -->
<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import arkCss from '../../../ark/packages/ark/src/styles/ark.css?raw';
  import { mount } from '../../../ark/packages/ark/src/lib/app';
  import { account } from '../lib/account.svelte';
  import { drawer } from '../lib/drawer.svelte';
  import { wallets } from '../lib/embedded/wallets.svelte';
  import { hub } from '../lib/hub.svelte';

  let host: HTMLDivElement;

  // Ark's styles, for the shadow root: their root is the drawer (`:host`), their body the drawer's inside.
  const css =
    arkCss
      .replace(/:root\[data-theme=(dark|light)\]/g, ':host([data-theme=$1])')
      .replace(/:root/g, ':host')
      .replace(/\bbody\.(panel|popup|window)\b/g, '.ark-page.$1')
      .replace(/\bhtml\s*\{/g, '.ark-page {')
      .replace(/\bbody\s*\{/g, '.ark-page {')
      .replace(/100vw/g, '100cqw')
      .replace(/100vh/g, '100%') +
    ':host { display: block; height: 100%; } .ark-page { height: 100%; container-type: inline-size; }';

  onMount(() => {
    const root = host.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = css;
    const page = document.createElement('div');
    page.className = 'ark-page panel';
    const main = document.createElement('main');
    page.append(main);
    root.append(style, page);
    // The page's theme is Ark's: the same key, the same attribute. The drawer follows it, and Ark's button sets it.
    const theme = () => (host.dataset.theme = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light');
    theme();
    const watch = new MutationObserver(theme);
    watch.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    // Ark in the page first, so that the views' first question reaches it; then the views.
    let ui: ReturnType<typeof mount> | null = null;
    wallets.start((id) => {
      drawer.show(true);
      ui?.takeOver(id);
    });
    ui = mount(main);
    return () => watch.disconnect();
  });

  // The page makes room for the drawer while it is open.
  $effect(() => {
    document.documentElement.style.setProperty('--wallet-drawer', drawer.open ? drawer.width + 'px' : '0px');
  });

  // The account the page sends from follows Ark's: unlocked, locked, switched, removed.
  $effect(() => {
    void wallets.state;
    untrack(() => account.embeddedChanged());
  });
  // Read again as blocks come.
  $effect(() => {
    void hub.head;
    untrack(() => void wallets.refresh());
  });

  // Dragging the left edge.
  let dragging = $state(false);
  function grab(event: PointerEvent) {
    event.preventDefault();
    dragging = true;
    const grip = event.currentTarget as HTMLElement;
    grip.setPointerCapture(event.pointerId);
    const move = (e: PointerEvent) => drawer.resize(innerWidth - e.clientX);
    const done = () => {
      dragging = false;
      grip.removeEventListener('pointermove', move);
      grip.removeEventListener('pointerup', done);
      grip.removeEventListener('pointercancel', done);
    };
    grip.addEventListener('pointermove', move);
    grip.addEventListener('pointerup', done);
    grip.addEventListener('pointercancel', done);
  }
  const nudge = (event: KeyboardEvent) => {
    if (event.key === 'ArrowLeft') drawer.resize(drawer.width + 24);
    if (event.key === 'ArrowRight') drawer.resize(drawer.width - 24);
  };

  const extension = $derived(account.chosen === account.arkId);
</script>

<aside id="wallet-drawer" class="wallet-drawer" class:open={drawer.open} class:dragging style:width="{drawer.width}px" aria-label="Wallet" inert={!drawer.open}>
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
  <div class="grip" role="separator" aria-orientation="vertical" aria-label="Drag to resize the wallet" tabindex="0" onpointerdown={grab} onkeydown={nudge}></div>
  <div class="drawer-bar">
    {#if account.ark}
      <div class="sends-from" role="radiogroup" aria-label="The wallet this page sends from">
        <span class="soft">Sends from</span>
        <button type="button" class:on={!extension} aria-pressed={!extension} onclick={() => void account.useEmbedded()}>this page's Ark</button>
        <button type="button" class:on={extension} aria-pressed={extension} onclick={() => void account.connect()}>the Ark extension</button>
      </div>
    {:else}
      <span class="soft">Ark, in this page: its accounts are kept in this browser.</span>
    {/if}
    <button type="button" class="shut" aria-label="Close the wallet" title="Close" onclick={() => drawer.show(false)}>×</button>
  </div>
  <div class="ark" bind:this={host}></div>
</aside>
