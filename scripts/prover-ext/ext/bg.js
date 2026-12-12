// The service worker cannot start workers: it opens an offscreen document, which can.
const report = (l) => fetch(`http://127.0.0.1:${PORT}/log`, { method: 'POST', body: `[service worker] ${l}` });
importScripts('config.js');
report(`Worker in service worker: ${typeof Worker}; SharedArrayBuffer: ${typeof SharedArrayBuffer}; crossOriginIsolated ${self.crossOriginIsolated}`);
chrome.offscreen.createDocument({ url: 'offscreen.html', reasons: ['WORKERS'], justification: 'the spend prover runs on workers' })
  .catch((e) => report(`error: ${e}`));
