// The chains Ark offers. Every one has the EntryPoint v0.9, the verifier and the
// factory at the same addresses (CreateX puts them there), so the vault's
// address is the same on each; its key may differ after a rotation on one.

//
// Ark gives no chain a node. A node learns every address the vault asks about,
// so Ark asks none that its holder did not give it: until one is given, it
// reads nothing at all.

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
  { id: 11155111, name: 'Sepolia', explorer: 'https://sepolia.etherscan.io', txBytes: TX_BYTES },
  { id: 1337, name: 'Local development chain', txBytes: TX_BYTES },
]

/** The most bytes a transaction takes on chain `id`. */
export const txBytes = (id: number): number => CHAINS.find((c) => c.id === id)?.txBytes ?? TX_BYTES

/** The vault factory: a node is used only once it is seen to hold it. */
export const FACTORY = '0x0000000063a9c5AE0D5f1F24a389D17143b82007'

export const chainName = (id: number): string => CHAINS.find((c) => c.id === id)?.name ?? `Chain ${id}`

export const explorerTx = (id: number, hash: string): string | undefined => {
  const explorer = CHAINS.find((c) => c.id === id)?.explorer
  return explorer ? `${explorer}/tx/${hash}` : undefined
}
