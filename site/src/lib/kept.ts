// What outlives a view: a half-written message, the rows opened in a table, where a tape was scrolled to. A view is
// thrown away when another is opened, and finds these again by name when it comes back.
const things = new Map<string, unknown>();

export function kept<T>(name: string, make: () => T): T {
  if (!things.has(name)) things.set(name, make());
  return things.get(name) as T;
}
export const forgetKept = () => things.clear();
