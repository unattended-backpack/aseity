<!-- The signer the page sends from, on every page: an embedded wallet the page runs, or Ark when it is in this browser. -->
<script lang="ts">
  import { untrack } from 'svelte';
  import { account } from '../lib/account.svelte';
  import { MIN_PASSWORD, wallets } from '../lib/embedded/wallets.svelte';
  import { confirm } from '../lib/embedded/confirm.svelte';
  import { ether, messageOf, short } from '../lib/format';
  import { hub } from '../lib/hub.svelte';
  import { reads } from '../lib/reads.svelte';
  import type { Hex } from '../lib/types';
  import Copy from './Copy.svelte';

  const EMBEDDED = 'embedded:';
  const chosenId = $derived(account.chosen?.startsWith(EMBEDDED) ? account.chosen.slice(EMBEDDED.length) : null);
  const chosen = $derived(chosenId ? wallets.of(chosenId) : undefined);
  const open = $derived(chosenId ? !!wallets.open[chosenId] : false);
  const state = $derived(open ? wallets.state : null);

  let note = $state<{ text: string; bad: boolean } | null>(null);
  let working = $state('');
  let password = $state('');
  let making = $state<'make' | 'import' | null>(null);
  let name = $state('');
  let newPassword = $state('');
  let again = $state('');
  let sealed = $state('');

  async function act(doing: string, work: () => Promise<string | void>) {
    working = doing;
    note = null;
    try {
      const said = await work();
      if (said) note = { text: said, bad: false };
    } catch (error) {
      note = { text: messageOf(error), bad: true };
    }
    working = '';
    account.embeddedChanged();
  }

  // The embedded wallet chosen on the last visit, once the hub is known: nothing is asked, and a locked one waits.
  $effect(() => {
    if (!hub.cfg || !chosenId || account.using) return;
    untrack(() => void account.useEmbedded(chosenId).catch(() => undefined));
  });
  // A wallet locked by its idle timer, or in another way: the account follows.
  $effect(() => {
    void wallets.open;
    void wallets.list;
    untrack(() => account.embeddedChanged());
  });
  // The wallet in use, read again as blocks come.
  $effect(() => {
    void hub.head;
    if (!chosenId || !open) return;
    untrack(() => void wallets.refresh(chosenId).catch(() => undefined));
  });

  const pick = (id: string) => act('', () => account.useEmbedded(id));
  const pickArk = () => act('Asking Ark', () => account.connect());
  const unlock = (id: string) =>
    act('Opening the keystore', async () => {
      await wallets.unlock(id, password);
      password = '';
      await wallets.use(id);
    });
  const lock = (id: string) => act('', () => wallets.lock(id));

  const make = () =>
    act(making === 'make' ? 'Making a vault and sealing it' : 'Opening the backup', async () => {
      if (making === 'make' && newPassword !== again) throw new Error('the passwords differ');
      const made = making === 'make' ? await wallets.make(name, newPassword) : await wallets.import(name, sealed, newPassword);
      name = newPassword = again = sealed = '';
      making = null;
      await account.useEmbedded(made.id);
      return made.name + ' is ready, and unlocked. Back it up: the page keeps it in this browser only.';
    });

  const backup = (id: string) =>
    act('', async () => {
      const { sealed, account: vault } = await wallets.backup(id);
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([sealed], { type: 'application/json' }));
      link.download = `ark-backup-${vault.slice(0, 10)}.json`;
      link.click();
      return 'Saved. The backup opens with this wallet\'s password, here or in Ark; keep it apart from the password.';
    });

  const remove = (id: string) =>
    act('', async () => {
      const w = wallets.of(id)!;
      const yes = await confirm.ask({
        title: 'Remove ' + w.name,
        wallet: w.name,
        lines: [
          { text: 'The page forgets this wallet: its sealed keystore, its history and its shielded notes in this browser.', warning: true },
          { text: 'What its vault holds stays on the chain, and only its backup opens it again.', warning: true },
        ],
        button: 'Remove',
      });
      if (!yes) return;
      await wallets.remove(id);
      return w.name + ' is removed.';
    });

  // On a local development chain, its node signs for its prefunded accounts: the page asks it to fund the vault.
  const local = $derived(!!hub.cfg && /^http:\/\/(localhost|127\.0\.0\.1)[:/]/.test(reads.url || hub.cfg.rpc || ''));
  async function node<T>(method: string, params: unknown[]): Promise<T> {
    const response = await fetch(reads.url || hub.cfg!.rpc!, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    const answer = (await response.json()) as { result?: T; error?: { message?: string } };
    if (answer.error) throw new Error(answer.error.message ?? 'the node refused ' + method);
    return answer.result as T;
  }
  const devFund = (id: string) =>
    act('Funding from the development account', async () => {
      const st = wallets.state;
      if (!st?.status) throw new Error('the vault is not read yet');
      const dev = (await node<Hex[]>('eth_accounts', []))[2];
      if (!dev) throw new Error('this node signs for no development account');
      const send = (to: string, wei: bigint) => node<Hex>('eth_sendTransaction', [{ from: dev, to, value: '0x' + wei.toString(16) }]);
      const sent = [await send(st.status.head, 10n ** 18n), await send(st.status.account, 9n * 10n ** 18n)];
      for (const hash of sent) for (let i = 0; i < 60 && !(await node<unknown>('eth_getTransactionReceipt', [hash])); i++) await new Promise((r) => setTimeout(r, 500));
      await wallets.refresh(id);
      return 'Sent 1 ETH to the relay head and 9 ETH to the vault.';
    });
</script>

<section id="embedded" class="embedded">
  <h2>Embedded wallets</h2>
  <p class="note">
    The page sends from an embedded wallet: an Ark vault, a smart account that answers only to a post-quantum
    leanSPHINCS key, run by Ark's own code in this page and sealed under your password in this browser. It proves
    shielded transactions here, and asks before it does anything. {#if account.ark}Ark is in this browser too: choose it
    to send from its vault instead.{/if}
  </p>

  <div class="signers" role="radiogroup" aria-label="The wallet the page sends from">
    {#if account.ark}
      <label class="signer" class:on={account.chosen === 'box.sigil.ark'}>
        <input type="radio" name="signer" checked={account.chosen === 'box.sigil.ark'} onchange={pickArk} />
        <span class="who">Ark</span>
        <span class="soft">{account.chosen === 'box.sigil.ark' && account.using ? short(account.using.address) : 'the browser extension'}</span>
      </label>
    {/if}
    {#each wallets.list as w (w.id)}
      <label class="signer" class:on={chosenId === w.id}>
        <input type="radio" name="signer" checked={chosenId === w.id} onchange={() => pick(w.id)} />
        <span class="who">{w.name}</span>
        <span class="soft">{wallets.open[w.id] ? short(w.account) : 'locked'}</span>
      </label>
    {/each}
  </div>

  {#if chosen && chosenId}
    <div class="chosen">
      {#if !open}
        <form class="field" onsubmit={(e) => { e.preventDefault(); void unlock(chosenId); }}>
          <div><input type="password" placeholder={'password of ' + chosen.name} aria-label="Password" autocomplete="current-password" bind:value={password} /></div>
          <button type="submit" class="primary" disabled={!!working || !password}>Unlock</button>
        </form>
      {:else}
        <p class="vault"><span class="soft">Vault</span> <span class="mono" title={chosen.account}>{chosen.account}</span><Copy value={chosen.account} icon />
          {#if state?.balance !== undefined}<span class="soft"> · {ether(BigInt(state.balance))} ETH</span>{/if}</p>
        <p class="vault"><span class="soft">Coin key</span> <span class="mono" title={chosen.coinKey}>{short(chosen.coinKey)}</span><Copy value={chosen.coinKey} icon />
          <span class="soft"> · what a coins machine pays it by</span></p>
        {#if state?.status}
          {@const poor = BigInt(state.status.headBalance) < BigInt(state.fund)}
          <p class="note" class:bad={poor && !state.status.deployed}>
            Send ETH to the vault to fund it. Its transactions are sent by its relay chain's head, which the vault funds from
            then on{#if !state.status.deployed}; the first needs {ether(BigInt(state.fund))} ETH there, sent once to
            <span class="mono">{state.status.head}</span><Copy value={state.status.head} icon />{/if}.
          </p>
        {:else if state?.error}<p class="note bad">{state.error}</p>{/if}
        <div class="row">
          {#if local}<button type="button" disabled={!!working} onclick={() => devFund(chosenId)}>Fund from the development account</button>{/if}
          <button type="button" disabled={!!working} onclick={() => backup(chosenId)}>Back up</button>
          <button type="button" disabled={!!working} onclick={() => lock(chosenId)}>Lock</button>
          <button type="button" disabled={!!working} onclick={() => remove(chosenId)}>Remove</button>
        </div>
      {/if}
    </div>
  {/if}

  {#if making}
    <form class="making" onsubmit={(e) => { e.preventDefault(); void make(); }}>
      <input type="text" placeholder="name" aria-label="Name" maxlength="40" spellcheck="false" bind:value={name} />
      {#if making === 'import'}<textarea rows="3" spellcheck="false" placeholder="an Ark backup: the sealed keystore" aria-label="Backup" bind:value={sealed}></textarea>{/if}
      <input type="password" placeholder={making === 'make' ? 'password, ' + MIN_PASSWORD + ' characters or more' : 'the backup\'s password'} aria-label="Password" autocomplete="new-password" bind:value={newPassword} />
      {#if making === 'make'}<input type="password" placeholder="the password again" aria-label="The password again" autocomplete="new-password" bind:value={again} />{/if}
      <div class="row">
        <button type="submit" class="primary" disabled={!!working}>{making === 'make' ? 'Make the wallet' : 'Import'}</button>
        <button type="button" onclick={() => (making = null)}>Cancel</button>
      </div>
    </form>
  {:else}
    <div class="row">
      <button type="button" onclick={() => (making = 'make')}>New wallet</button>
      <button type="button" onclick={() => (making = 'import')}>Import a backup</button>
    </div>
  {/if}
  {#if working}<p class="note">{working} …</p>{/if}
  {#if note}<p class="note" class:bad={note.bad} class:good={!note.bad}>{note.text}</p>{/if}
</section>
