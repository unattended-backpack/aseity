// What the page is still waiting to hear, so that it shows a skeleton where that goes rather than drawing what it has
// and then drawing again (components/Skeleton.svelte).
import { account } from './account.svelte';
import { connection } from './connect.svelte';
import { wallets } from './embedded/wallets.svelte';
import { hub } from './hub.svelte';
import { link } from './link.svelte';
import { session } from './session.svelte';

export const known = {
  /** The wallet chosen on the last visit has answered, or there is none to wait for. */
  get wallet(): boolean {
    if (!session.connected) return true;
    return !account.pending && (account.chosen !== account.embeddedId || wallets.state !== null);
  },
  /** The operator chosen has said how things stand, or none was chosen, or the one chosen does not answer. */
  get operator(): boolean {
    return !!hub.cfg && known.wallet && connection.checked && link.phase !== 'connecting' && !(link.phase === 'open' && !hub.op);
  },
};
