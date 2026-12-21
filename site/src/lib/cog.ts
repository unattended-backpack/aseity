// "Set Operator": the operators for this hub are chosen in the wallet (connect.svelte.ts), so the button opens it
// there. It once opened a settings panel at the top of the page, which is gone; the press then did nothing.
import { connection } from './connect.svelte';
import { link } from './link.svelte';

/** No operator answers, and none is being reached: none chosen, or the one chosen does not answer. */
export const noOperator = () => link.phase === 'none' || link.phase === 'away';

/** Open the wallet where this hub's operators are chosen. */
export function setOperator() {
  void connection.openWallet();
}

/** The same for the node: the wallet asks for one when it has none. */
export const setNode = setOperator;
