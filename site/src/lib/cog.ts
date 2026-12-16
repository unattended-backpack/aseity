/** Open the settings at the operator's box. */
export function setOperator() {
  // Once the click that asked is over: a click outside the settings shuts them.
  setTimeout(() => {
    const cog = document.getElementById('settings');
    if (cog?.getAttribute('aria-expanded') !== 'true') cog?.click();
    document.body.scrollTo({ top: 0 });
    setTimeout(() => document.querySelector<HTMLInputElement>('.panel .operator-address')?.focus());
  });
}
