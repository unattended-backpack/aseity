// Whether whoever reads the page has chosen to connect, in this browser: until they first do, the page reads nothing
// and asks the wallet nothing, and shows the choice (Site.svelte). Once they have, a visit connects as the last did,
// to the wallet chosen then, until they disconnect.
const KEPT = 'connected';

const kept = (): boolean => {
  try { return localStorage.getItem(KEPT) === '1'; } catch { return false; }
};

class Session {
  #connected = $state(kept());
  get connected(): boolean {
    return this.#connected;
  }
  set connected(on: boolean) {
    this.#connected = on;
    try {
      if (on) localStorage.setItem(KEPT, '1');
      else localStorage.removeItem(KEPT);
    } catch { /* for this visit only */ }
  }
}
export const session = new Session();
