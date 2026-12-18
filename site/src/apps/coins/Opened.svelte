<script lang="ts">
  import Fact from '../../components/Fact.svelte';
  import { etherExact, number, plural } from '../../lib/format';
  import { hub } from '../../lib/hub.svelte';
  import type { Message } from '../../lib/survey';
  import { wallets } from '../../lib/wallets.svelte';
  import { coins, type Payment } from './app';

  let { message: e }: { message: Message<Payment> } = $props();

  // A private commitment or a cancel asks for nothing of the coins: its asks are `neither`.
  const a = $derived(e.asks ?? { what: 'neither' });
  const all = $derived(hub.whole(e.machine, e.id));
  const named = (key: string) => wallets.of(key)?.name ?? '';
</script>

{#if a.what === 'deposit'}
  <Fact label={'Deposit to ' + named(a.owner)} value={a.owner} />
  <Fact label="Coin" value={a.id} />
{:else if a.what === 'transfer' || a.what === 'withdrawal'}
  <Fact label={'From ' + named(a.owner ?? '')} value={a.owner ?? 'no key its credential discloses'} />
  <Fact label={a.coins[0] === a.coins[1] ? 'Coin spent' : 'Coins spent'} value={a.coins[0] === a.coins[1] ? a.coins[0] : a.coins.join(' ')} />
  <Fact label={a.what === 'withdrawal' ? 'To the account' : 'To ' + named(a.to)} value={a.to} />
  <Fact label="Amount" value={a.amount === null ? 'not a number' : etherExact(String(a.amount)) + ' Ether'} />
{/if}
<Fact label="Result" value={coins.did(e)} />
{#if e.first !== undefined}<Fact label={'First part, ' + plural(e.first_len, 'byte')} value={all && e.first_len <= 512 ? all.first : e.first.slice(0, 514) + ' …'} />{/if}
{#if e.second_len}
  <Fact label={(a.what === 'transfer' || a.what === 'withdrawal' ? 'Signature, ' : 'Second part, ') + plural(e.second_len, 'byte')} value={(all ? all.second.slice(0, 258) : '') + (e.second_len > 128 ? ' …' : '')} />
{/if}
