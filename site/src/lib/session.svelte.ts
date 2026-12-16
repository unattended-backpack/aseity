// Whether whoever reads the page chose, on this visit, to connect: until they do, the page reads nothing and asks the
// wallet nothing, whatever was chosen on an earlier visit. Every visit starts at the choice (Site.svelte).
class Session {
  connected = $state(false);
}
export const session = new Session();
