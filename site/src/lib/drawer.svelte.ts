// The wallet drawer: Ark's own views, at the page's right edge (WalletDrawer.svelte). Shut on every visit until the
// reader opens it; how wide, kept for the next. The page beside it makes room for it, and scrolls on its own.

const WIDTH = 'wallet-drawer-width';
// As narrow as Chrome lets Ark's side panel be, so that Ark has one narrowest width wherever it is drawn, and is made to
// fit it: its addresses shrink to their line by the drawer's width (`cqw`), as in the panel by the panel's.
export const NARROWEST = 320;
export const WIDEST = 760;

const kept = (key: string): string | null => {
  try { return localStorage.getItem(key); } catch { return null; }
};

class Drawer {
  open = $state(false);
  width = $state(Math.min(WIDEST, Math.max(NARROWEST, Number(kept(WIDTH)) || NARROWEST)));

  toggle() {
    this.show(!this.open);
  }
  show(open = true) {
    this.open = open;
  }
  /** As wide as asked, within what the window leaves the page. */
  resize(width: number) {
    const most = Math.max(NARROWEST, Math.min(WIDEST, innerWidth - 320));
    this.width = Math.round(Math.min(most, Math.max(NARROWEST, width)));
    try { localStorage.setItem(WIDTH, String(this.width)); } catch { /* for this visit */ }
  }
}
export const drawer = new Drawer();
