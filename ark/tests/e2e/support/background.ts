// A handle on the extension's background in either browser: Chrome's service
// worker, reached through Playwright, or Firefox's background page, reached
// through Firefox's remote debugging protocol (Playwright cannot reach a
// Firefox extension's background; see firefox.ts). `run` evaluates an async
// expression there and returns its value, carried as JSON.
export interface Background {
  browser: 'chrome' | 'firefox'
  run<T>(expression: string): Promise<T>
  close(): Promise<void>
}

/** The expression, awaited, as a JSON string. */
export const asJson = (expression: string): string =>
  `(async () => JSON.stringify(await (${expression})))()`
