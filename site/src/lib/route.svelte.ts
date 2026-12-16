// Which view is open is in the address, after the #: #/machine/3, or anything else for the hub. Machines are found as
// the page runs, so they can have no pages of their own in a build; this works on any static host.
class Route {
  #hash = $state(location.hash);
  /** The machine whose view is open, or null for the hub's own. */
  machine = $derived.by(() => {
    const found = /^#\/machine\/(\d{1,9})$/.exec(this.#hash);
    return found ? Number(found[1]) : null;
  });
  constructor() {
    addEventListener('hashchange', () => {
      this.#hash = location.hash;
      document.body.scrollTo(0, 0);
    });
  }
}
export const route = new Route();
export const hrefOf = (machine: number) => '#/machine/' + machine;
