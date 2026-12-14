// The client's prover in this page (crates/prover-wasm, the files `make site-ark` puts under /ark/prover): a coin
// transfer's credential is proven here, in zero knowledge, from the coin secret of an unlocked embedded wallet.
let started: Promise<{ call: (name: string, input?: Uint8Array) => Promise<Uint8Array> }> | null = null;

function prover() {
  // Served beside the page (`make site-ark`), not bundled: its URL is a value, so the build leaves it alone.
  const url: string = '/ark/prover/prover.js';
  started ??= import(/* @vite-ignore */ url).then((m) =>
    m.startProver({ threaded: '/ark/prover/prover-threaded.wasm', plain: '/ark/prover/prover-plain.wasm' }),
  );
  return started;
}

/** A call of the prover with JSON in and out. */
export async function proverCall<T>(name: string, input: unknown): Promise<T> {
  const answer = await (await prover()).call(name, new TextEncoder().encode(JSON.stringify(input)));
  return JSON.parse(new TextDecoder().decode(answer)) as T;
}
