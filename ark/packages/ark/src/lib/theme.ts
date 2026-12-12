// The theme: the system's until one is chosen, then that one, kept for the next
// opening. As the pcs site's, which sets it before anything paints; here the
// popup's script sets it first thing.
const root = document.documentElement

export const current = (): 'dark' | 'light' => (root.dataset.theme === 'dark' ? 'dark' : 'light')

export function apply(): void {
  let chosen: string | null = null
  try {
    chosen = localStorage.getItem('theme')
  } catch {
    // No storage: follow the system.
  }
  root.dataset.theme =
    chosen === 'light' || chosen === 'dark'
      ? chosen
      : matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light'
}

export function toggle(): void {
  root.dataset.theme = current() === 'dark' ? 'light' : 'dark'
  try {
    localStorage.setItem('theme', current())
  } catch {
    // Chosen for this opening only.
  }
}
