<!-- The wallet drawer: Ark's own views (ark/packages/ark/src/lib/app.ts), the popup's and the side panel's, run by
     this page at its right edge. Its accounts are embedded wallets: Ark's vaults, kept in this browser by this page.
     The page makes room for it and scrolls beside it; its left edge is dragged to make it wider or narrower. Each
     request to the holder (a send, a batch posted, a shielded payment) opens it, and is answered in it, in Ark's
     words. Ark's styles are its own, in a shadow root, so neither restyles the other. -->
<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import arkCss from '../../../ark/packages/ark/src/styles/ark.css?raw';
  import { mount } from '../../../ark/packages/ark/src/lib/app';
  import { signer } from '../../../ark/packages/ark/src/lib/name';
  import { account } from '../lib/account.svelte';
  import { drawer } from '../lib/drawer.svelte';
  import { wallets } from '../lib/embedded/wallets.svelte';
  import { hub } from '../lib/hub.svelte';
  import { connection } from '../lib/connect.svelte';
  import { session } from '../lib/session.svelte';
  import { ether, messageOf, short } from '../lib/format';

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
    // The page's own Ark is its embedded signer, and says so: never "Ark".
    signer.name = 'Embedded Signer';
    // Ark in the page first, so that the views' first question reaches it; then the views.
    wallets.start((id) => {
      drawer.show(true);
      // A request is the page's own Ark's to answer: its views show it, even while the extension is the one sending.
      showArk = true;
      ui?.takeOver(id);
    });
    // The drawer's top is its own: the account picker and the lock. Ark's top bar (its name, its account, its lock and
    // the theme, which is the page's here) would be a second.
    ui = mount(main, { topBar: false });
    return () => watch.disconnect();
  });

  // The page makes room for the drawer while it is open.
  $effect(() => {
    document.documentElement.style.setProperty('--wallet-drawer', drawer.open ? drawer.width + 'px' : '0px');
  });

  let ui: ReturnType<typeof mount> | null = null;

  // The account the page sends from follows Ark's: unlocked, locked, switched, removed.
  $effect(() => {
    void wallets.state;
    untrack(() => account.embeddedChanged());
  });
  // Connecting gives the page's Ark back its node: it read none before.
  $effect(() => {
    if (session.connected) untrack(() => void wallets.look());
  });
  // The hub's node and operators, as chosen in the wallet in use; asked for once if they were not.
  $effect(() => {
    void wallets.state;
    void account.chosen;
    void account.using;
    void hub.cfg;
    untrack(() => void connection.check());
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
  /** The page's own Ark shown, not the extension's card: while a request waits in it, or it is the wallet in use. */
  let showArk = $state(false);
  const arkShown = $derived(!extension || showArk);

  let problem = $state<string | null>(null);
  const current = $derived(wallets.list.find((a) => a.current));
  async function choose(work: () => Promise<unknown>) {
    problem = null;
    // A signer chosen here is the reader's choice to connect through it.
    session.connected = true;
    try {
      await work();
    } catch (error) {
      problem = messageOf(error);
    }
  }
  /** The page forgets the injected signer: it reads nothing and asks nothing until the reader chooses again. */
  function disconnect() {
    session.connected = false;
    location.reload();
  }
  const useExtension = () =>
    choose(async () => {
      showArk = false;
      await account.connect();
    });
</script>

<aside id="wallet-drawer" class="wallet-drawer" class:open={drawer.open} class:dragging style:width="{drawer.width}px" aria-label="Wallet" inert={!drawer.open}>
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
  <div class="grip" role="separator" aria-orientation="vertical" aria-label="Drag to resize the wallet" tabindex="0" onpointerdown={grab} onkeydown={nudge}></div>
  <div class="drawer-bar">
    <!-- The signer the page sends from, named as the page names it; the embedded signer's own accounts are its Accounts. -->
    <div class="signer" id="signer">
      <span class="name">{extension ? 'Injected Signer' : 'Embedded Signer'}</span>
      {#if extension}
        {#if account.using}<span class="soft mono">{short(account.using.address)}</span>{/if}
      {:else if wallets.state?.stage === 'unlocked' && current?.account}
        <span class="soft">{current.name}</span>
        <span class="soft mono">{short(current.account)}</span>
        {#if wallets.state.balance !== undefined}<span class="soft">{ether(BigInt(wallets.state.balance))}</span>{/if}
      {/if}
    </div>
    {#if !extension && wallets.state?.opened}
      <button type="button" class="link" id="drawer-accounts" onclick={() => { showArk = true; ui?.showAccounts(); }}>Accounts</button>
    {/if}
    {#if !extension && wallets.state?.opened}
      <button type="button" class="icon lock" id="lock" title="Lock every account" aria-label="Lock every account" onclick={() => ui?.lock()}>
        <svg aria-hidden="true" viewBox="0 0 20 20" fill="none"><path d="M6 9V6.5a4 4 0 1 1 8 0V9" stroke="currentColor" stroke-width="1.6"/><rect x="4" y="9" width="12" height="8.5" stroke="currentColor" stroke-width="1.6"/></svg>
      </button>
    {/if}
    <button type="button" class="shut" aria-label="Close the wallet" title="Close" onclick={() => drawer.show(false)}>×</button>
  </div>
  {#if problem}<p class="drawer-note bad">{problem}</p>{/if}
  {#if extension && !showArk}
    <section class="extension-card">
      <h2>Sending from the Ark extension</h2>
      {#if account.using}
        <p class="mono">{account.using.address}</p>
        <p class="soft">Each request opens Ark's own window, or its side panel, to approve. Its node and its operators for this hub are chosen there, in its settings.</p>
      {:else}
        <p class="soft">Ark asks you, in its own window, to connect this page. Once you do, the page sends from its account in use.</p>
        <div class="row"><button type="button" onclick={() => void useExtension()}>Connect again</button></div>
      {/if}
      <div class="row"><button type="button" id="disconnect" onclick={disconnect}>Disconnect</button></div>
    </section>
  {/if}
  <div class="ark" class:hidden={!arkShown} bind:this={host}></div>
</aside>
