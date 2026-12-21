// Three chains have names; any other is its id. Ark works on any chain where the EntryPoint
// v0.9, the verifier and the factory are deployed: CreateX puts them at the same
// addresses on each, so the vault's address is the same on each; its key may
// differ after a rotation on one. This list only names the three, links
// their explorers and says how many bytes a transaction takes.
//
// The chain is the node's: Ark asks a node the holder gives it for its chain id,
// and pins the node to that chain. There is no chain until a node is given. A
// node learns every address the vault asks about, so Ark asks none that its
// holder did not give it: until one is given, it reads nothing at all.

export interface Chain {
  id: number
  name: string
  explorer?: string
  /** The most bytes a transaction takes, whole, as the chain's public pool takes it (a node's `txMaxSize`). */
  txBytes?: number
}

/** A transaction's most bytes, whole, where a chain says none: what the public pool takes. */
export const TX_BYTES = 131_072

export const CHAINS: Chain[] = [
  { id: 1, name: 'Ethereum', explorer: 'https://etherscan.io', txBytes: TX_BYTES },
  { id: 11155111, name: 'Sepolia', explorer: 'https://sepolia.etherscan.io', txBytes: TX_BYTES },
  { id: 560048, name: 'Hoodi', explorer: 'https://hoodi.etherscan.io', txBytes: TX_BYTES },
]

/** The most bytes a transaction takes on chain `id`. */
export const txBytes = (id: number): number => CHAINS.find((c) => c.id === id)?.txBytes ?? TX_BYTES

/** The vault factory: a node is used only once it is seen to hold it. */
export const FACTORY = '0x000000000679e95F81F4a492806BE8A5877D2878'

/** A chain in a sentence: "Sepolia", or "chain 1337" for one with no name. */
export const chainName = (id: number): string => CHAINS.find((c) => c.id === id)?.name ?? `chain ${id}`

/** No chain: Ark has no node, so it has no chain (`Settings.chainId`). */
export const NO_CHAIN = 0

/** A chain as the views show it, under its label: its name or its id, or "None" with no node. */
export const chainLabel = (id: number): string => (id === NO_CHAIN ? 'None' : (CHAINS.find((c) => c.id === id)?.name ?? String(id)))

export const explorerTx = (id: number, hash: string): string | undefined => {
  const explorer = CHAINS.find((c) => c.id === id)?.explorer
  return explorer ? `${explorer}/tx/${hash}` : undefined
}
