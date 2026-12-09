// An operator's address, as someone types it, and the WebSocket addresses it may mean.

const LOCAL = /^(localhost|127(\.\d+){3}|\[::1\])$/;

/**
 * The WebSocket addresses to try, in order. A ws or wss address is taken as it is. The address of an operator's page
 * (http://127.0.0.1:18550) means the port after it, where an operator listens for pages, and then that port itself.
 */
export function addresses(typed: string): string[] {
  const given = typed.trim();
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(given)?.[1].toLowerCase();
  if (scheme && !['ws', 'wss', 'http', 'https'].includes(scheme)) throw new Error('an address starts with wss://, ws://, https:// or http://');
  let url: URL;
  try {
    url = new URL(scheme ? given : 'http://' + given);
  } catch {
    throw new Error('that is no address');
  }
  // (No scheme: a machine's own address is plain, and any other is not.)
  const secure = scheme ? scheme === 'wss' || scheme === 'https' : !LOCAL.test(url.hostname);
  const at = (port: string) => (secure ? 'wss' : 'ws') + '://' + url.hostname + (port ? ':' + port : '') + (url.pathname === '/' ? '' : url.pathname) + url.search;
  if (scheme === 'ws' || scheme === 'wss' || !url.port || Number(url.port) > 65534) return [at(url.port)];
  return [at(String(Number(url.port) + 1)), at(url.port)];
}

/** Whether a page served over `protocol` may open an address: one served over https opens a plain one only on its own machine. */
export function allowed(address: string, protocol: string): boolean {
  return protocol !== 'https:' || address.startsWith('wss:') || LOCAL.test(new URL(address).hostname);
}
