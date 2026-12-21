// The page as it loads (index.astro) holds every skeleton at once, each list at its longest and each alternative there,
// and a script there cuts them to the shape kept from the last visit. In the page itself a skeleton is drawn as it is.
import { getContext, setContext } from 'svelte';

const KEY = 'skeleton-every';
export const drawEvery = () => setContext(KEY, true);
export const every = (): boolean => getContext<boolean>(KEY) === true;
