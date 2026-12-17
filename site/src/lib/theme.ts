// The theme: the system's until one is chosen here, then that one, kept for the next visit. Base.astro sets it before
// anything paints; this is for the button.
// The page's root, asked for when needed: the button is drawn on the server too, as the page loads (index.astro).
const root = () => document.documentElement;
export const current = () => (typeof document !== 'undefined' && root().dataset.theme === 'dark' ? 'dark' : 'light');

export function toggle() {
  root().dataset.theme = current() === 'dark' ? 'light' : 'dark';
  try { localStorage.setItem('theme', current()); } catch { /* chosen for this visit only */ }
}

/** Follow the system's theme as it changes, unless one has been chosen. */
export function follow(changed: () => void) {
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (event) => {
    let chosen = null;
    try { chosen = localStorage.getItem('theme'); } catch { /* nothing kept */ }
    if (chosen === 'light' || chosen === 'dark') return;
    root().dataset.theme = event.matches ? 'dark' : 'light';
    changed();
  });
}
