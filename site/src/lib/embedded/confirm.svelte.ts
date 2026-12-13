// What an embedded wallet asks before it does anything: one dialog per operation, and one for a settlement's
// transactions sent in sequence. The page draws it, so it guards against a slip, never against the page itself.

export interface Line {
  text: string;
  warning: boolean;
}

export interface Asking {
  title: string;
  wallet: string;
  lines: Line[];
  button: string;
}

class Confirm {
  asking = $state.raw<Asking | null>(null);
  #answer: ((yes: boolean) => void) | null = null;
  #queue: Promise<unknown> = Promise.resolve();

  /** Asks, one dialog at a time, and resolves with the answer. */
  ask(asking: Asking): Promise<boolean> {
    const next = this.#queue.then(
      () =>
        new Promise<boolean>((resolve) => {
          this.asking = asking;
          this.#answer = resolve;
        }),
    );
    this.#queue = next.catch(() => undefined);
    return next;
  }

  answer(yes: boolean) {
    const answer = this.#answer;
    this.asking = null;
    this.#answer = null;
    answer?.(yes);
  }
}
export const confirm = new Confirm();
