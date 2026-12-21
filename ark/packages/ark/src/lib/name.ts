/**
 * What Ark calls itself to the holder: Ark, in the extension. Where a page runs it as its own signer it has no name
 * (the page sets it empty before its views are mounted): it is a part of the page, and its sentences say "the wallet".
 */
export const signer = { name: 'Ark' }

/** The signer as a sentence's subject or object: its name, or "the wallet" where it has none. */
export const it = (start = false): string => signer.name || (start ? 'The wallet' : 'the wallet')
/** The signer's, in a sentence: "Ark's", or "the wallet's". */
export const its = (start = false): string => (signer.name ? `${signer.name}'s` : start ? "The wallet's" : "the wallet's")
