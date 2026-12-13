import { describe, expect, it } from 'vitest'
import { exclusive } from './exclusive'

describe('exclusive', () => {
  it('runs one at a time, in order, past failures', async () => {
    const seen: string[] = []
    const step = (name: string, ms: number, fail = false) =>
      exclusive(async () => {
        seen.push(`${name} start`)
        await new Promise((r) => setTimeout(r, ms))
        seen.push(`${name} end`)
        if (fail) throw new Error(name)
        return name
      })
    const results = await Promise.allSettled([step('a', 20), step('b', 1, true), step('c', 5)])
    expect(seen).toEqual(['a start', 'a end', 'b start', 'b end', 'c start', 'c end'])
    expect(results.map((r) => r.status)).toEqual(['fulfilled', 'rejected', 'fulfilled'])
  })
})
