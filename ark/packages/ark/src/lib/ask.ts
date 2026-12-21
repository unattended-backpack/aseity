// A page's question to the background: the answer, or its error thrown.

import { browser } from '#imports'
import type { Answer, Answers, Request } from './messages'

/** How a request reaches the background: the extension's message, or a host's own (a page that runs Ark itself). */
let send: (request: Request) => Promise<unknown> = (request) => browser.runtime.sendMessage(request)
export function askWith(transport: (request: Request) => Promise<Answer<unknown>>): void {
  send = transport
}

export async function ask<R extends Request>(request: R): Promise<Answers[R['type']]> {
  const answer = (await send(request)) as Answer<Answers[R['type']]> | undefined
  if (!answer) throw new Error('the background did not answer')
  if (!answer.ok) throw new Error(answer.error)
  return answer.value
}
