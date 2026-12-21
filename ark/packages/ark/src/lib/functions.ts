// The names of the functions Ark knows by selector: the tokens' (as the core reads them, wallet/core/src/clear.rs),
// the vault's own, and the hub's contracts' (background/ours.ts). A history row shows the name, else the selector.

const NAMES: Record<string, string> = {
  '0xa9059cbb': 'transfer',
  '0x23b872dd': 'transferFrom',
  '0x095ea7b3': 'approve',
  '0xa22cb465': 'setApprovalForAll',
  '0x33d0c265': 'rotate',
  '0x0503b557': 'settleTree',
  '0x011ee053': 'land',
  '0xc391cf23': 'applyPart',
  '0x51ba4828': 'postMessages',
  '0xb2e8ef1a': 'pin',
  '0x565c9a49': 'record',
  '0x55509386': 'create',
  '0x7aba3849': 'createWithPrograms',
  '0x91a1e32e': 'open',
  '0xa06e16d5': 'openCommitted',
  '0x7b67a6d7': 'advance',
  '0x82fbdc9c': 'register',
  '0xff8d44dc': 'append',
  '0x0aebeb4e': 'close',
  '0x372b7f42': 'appendEntry',
  '0x5c79f4ff': 'appendEntries',
  '0x36489243': 'closeBatch',
  '0xbaf9b369': 'post',
  '0x40e58ee5': 'cancel',
  '0x7c712db2': 'execute',
  '0xf4e7fd48': 'abandon',
}

/** The function a call's data calls: its name if Ark knows it, else its selector; none for data that names none. */
export function functionOf(data: string): string | null {
  if (!/^0x[0-9a-fA-F]{8}/.test(data)) return null
  const selector = data.slice(0, 10).toLowerCase()
  return NAMES[selector] ?? selector
}
