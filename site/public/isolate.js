// Cross-origin isolation for a page served without the headers that grant it.
//
// The prover runs its threads on shared memory, which a browser lends only to a page that is cross-origin isolated:
// one served with `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy`. The operator sends
// both. A static host, an IPFS gateway above all, sends neither, and there the prover runs on one thread, about fifty
// times slower. So this file is two things at once. Run as a page's script, it registers itself as the page's
// service worker and loads the page again once, under it. Run as that service worker, it serves every response of
// the page's own origin with those headers added. A page already isolated, or a browser without service workers, is
// left as it is.
if (typeof window === 'undefined') {
  // Chromium isolates under `credentialless`, which leaves other origins' files as they are; the others need
  // `require-corp`, under which the page's requests to other origins (a node, the operator) are made with CORS.
  const embedder = /Chrom(e|ium)\//.test(self.navigator.userAgent) ? 'credentialless' : 'require-corp';
  self.addEventListener('install', () => self.skipWaiting());
  self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
  self.addEventListener('fetch', (event) => {
    const request = event.request;
    // A request the cache alone may answer, made across origins, cannot be fetched again from here.
    if (request.cache === 'only-if-cached' && request.mode !== 'same-origin') return;
    if (new URL(request.url).origin !== self.location.origin) return;
    event.respondWith(
      fetch(request).then((response) => {
        if (response.status === 0) return response;
        const headers = new Headers(response.headers);
        headers.set('Cross-Origin-Opener-Policy', 'same-origin');
        headers.set('Cross-Origin-Embedder-Policy', embedder);
        headers.set('Cross-Origin-Resource-Policy', 'cross-origin');
        return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
      }),
    );
  });
} else {
  (() => {
    if (window.crossOriginIsolated || !window.isSecureContext || !('serviceWorker' in navigator)) return;
    const script = document.currentScript && document.currentScript.src;
    if (!script) return;
    // Loaded again once only: a browser that will not isolate the page under the worker is not reloaded forever.
    const tried = 'isolate-reloaded';
    const reload = () => {
      if (sessionStorage.getItem(tried)) return;
      sessionStorage.setItem(tried, '1');
      location.reload();
    };
    navigator.serviceWorker.register(script, { scope: new URL('./', script).pathname }).then(
      (registration) => {
        if (registration.active && navigator.serviceWorker.controller) {
          // Under the worker already, and still not isolated: this browser does not isolate this way.
          return;
        }
        if (registration.active) return reload();
        const worker = registration.installing || registration.waiting;
        if (worker) worker.addEventListener('statechange', () => worker.state === 'activated' && reload());
      },
      (error) => console.warn('The page could not be isolated across origins; the prover runs on one thread.', error),
    );
  })();
}
