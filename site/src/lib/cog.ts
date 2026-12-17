// "Set Operator": the operators for this hub are chosen in the wallet (connect.svelte.ts), so the button opens it
// there. It once opened a settings panel at the top of the page, which is gone; the press then did nothing.
import { connection } from './connect.svelte';

/** Open the wallet where this hub's operators are chosen. */
export function setOperator() {
  void connection.openWallet();
}
