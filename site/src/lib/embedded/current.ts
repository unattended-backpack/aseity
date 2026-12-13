// The embedded wallet Ark's modules run on now, by name, for the dialogs.
let name = '';
export const walletName = (): string => name;
export const nameWallet = (given: string): void => void (name = given);
