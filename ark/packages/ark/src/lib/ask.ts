// A page's question to the background: the answer, or its error thrown.

import { browser } from '#imports'
import type { Answer, Answers, Request } from './messages'

export async function ask<R extends Request>(request: R): Promise<Answers[R['type']]> {
  const answer = (await browser.runtime.sendMessage(request)) as Answer<Answers[R['type']]> | undefined
  if (!answer) throw new Error('the background did not answer')
  if (!answer.ok) throw new Error(answer.error)
  return answer.value
}
