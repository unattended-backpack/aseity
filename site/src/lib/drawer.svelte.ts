// The wallet drawer: Ark's own views, at the page's right edge (WalletDrawer.svelte). Open or shut, and how wide,
// kept for the next visit. The page beside it makes room for it, and scrolls on its own.

const OPEN = 'wallet-drawer-open';
const WIDTH = 'wallet-drawer-width';
export const NARROWEST = 340;
export const WIDEST = 760;

const kept = (key: string): string | null => {
  try { return localStorage.getItem(key); } catch { return null; }
};

class Drawer {
  open = $state(kept(OPEN) === '1');
  width = $state(Math.min(WIDEST, Math.max(NARROWEST, Number(kept(WIDTH)) || 420)));

  toggle() {
    this.show(!this.open);
  }
  show(open = true) {
    this.open = open;
    try { localStorage.setItem(OPEN, open ? '1' : '0'); } catch { /* for this visit */ }
  }
  /** As wide as asked, within what the window leaves the page. */
  resize(width: number) {
    const most = Math.max(NARROWEST, Math.min(WIDEST, innerWidth - 320));
    this.width = Math.round(Math.min(most, Math.max(NARROWEST, width)));
    try { localStorage.setItem(WIDTH, String(this.width)); } catch { /* for this visit */ }
  }
}
export const drawer = new Drawer();
