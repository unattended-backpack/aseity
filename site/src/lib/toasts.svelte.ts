// The page's one way of saying how something it did went: toasts, at the bottom left, the newest at the bottom, the
// stack growing upwards. A toast is said in place as its work goes on (waiting for the wallet, sent, mined), and ends
// as a success or an error; a press dismisses it. Nothing is said in the page's own boxes.

export interface Toast {
  id: number;
  text: string;
  kind: '' | 'good' | 'bad';
  /** The transaction it is about, once there is one. */
  tx: string;
}

export const toasts = $state<{ list: Toast[] }>({ list: [] });

let next = 1;

/** Says `text` in a new toast; its id, to say more in the same one. */
export function toast(text: string, kind: Toast['kind'] = '', tx = ''): number {
  const id = next++;
  toasts.list.push({ id, text, kind, tx });
  return id;
}

/**
 * Says `text` in toast `id`, if it is still shown; else in a new one. Its id either way. Once a toast has ended (a
 * success or an error), what is said next is a new toast.
 */
export function retoast(id: number | null, text: string, kind: Toast['kind'] = '', tx?: string): number {
  const shown = id === null ? undefined : toasts.list.find((t) => t.id === id);
  if (!shown || shown.kind) return toast(text, kind, tx ?? '');
  shown.text = text;
  shown.kind = kind;
  if (tx !== undefined) shown.tx = tx;
  return shown.id;
}

/** Adds the transaction to toast `id`. */
export function toastTx(id: number | null, tx: string): void {
  const shown = toasts.list.find((t) => t.id === id);
  if (shown) shown.tx = tx;
}

export function dismiss(id: number): void {
  toasts.list = toasts.list.filter((t) => t.id !== id);
}
