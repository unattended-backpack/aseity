import { startProver } from './prover.js';
const say = (l) => fetch(`http://127.0.0.1:${PORT}/log`, { method: 'POST', body: `[offscreen] ${l}` });
try {
  const prover = await startProver({ threaded: 'prover-threaded.wasm', plain: 'prover-plain.wasm', threads: THREADS });
  await say(`started ${JSON.stringify(prover.info)}`);
  const { apps } = await prover.identity();
  await prover.check(apps);
  for (let i = 0; i < 2; i++) { const t = performance.now(); const p = await prover.call('selftest'); await say(`proof ${i}: ${((performance.now() - t) / 1000).toFixed(2)} s, ${p.length} bytes`); }
  await say('DONE');
} catch (e) { await say(`error: ${e}`); }
