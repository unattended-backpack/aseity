//! Clear signing: what a vault's calls do, in words, decoded here from the calls themselves and never taken from the
//! page that asked for them. A call this module cannot read is shown as such, with a warning: its target, its
//! selector, and how much data it carries.

use crate::abi::{address_at, word_at};
use crate::account::{Call, VERIFIER, key_words};
use crate::eth::{Address, checksum, ether_short, hex};

/// One line of the view: what a call does, and whether it asks for the holder's care.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub warning: bool,
}

fn line(text: String) -> Line {
    Line { text, warning: false }
}

fn warning(text: String) -> Line {
    Line { text, warning: true }
}

/// A 256-bit amount in decimal, the unlimited allowance by name.
fn amount(word: &[u8; 32]) -> String {
    if word.iter().all(|&b| b == 0xff) {
        return "an unlimited amount".into();
    }
    // Long division by ten, on the word's bytes.
    let mut digits = Vec::new();
    let mut n = word.to_vec();
    while n.iter().any(|&b| b != 0) {
        let mut rest = 0u32;
        for byte in n.iter_mut() {
            let value = (rest << 8) | u32::from(*byte);
            *byte = (value / 10) as u8;
            rest = value % 10;
        }
        digits.push(char::from(b'0' + rest as u8));
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.iter().rev().collect()
}

fn with_value(text: String, value: u128) -> String {
    if value == 0 { text } else { format!("{text}, sending {} Ether with it", ether_short(value)) }
}

/// What one call does.
pub fn describe(account: &Address, call: &Call) -> Line {
    let target = checksum(&call.target);
    let data = &call.data;
    if data.is_empty() {
        if call.target == *account {
            return warning(format!("Send {} Ether to this vault itself", ether_short(call.value)));
        }
        return line(format!("Send {} Ether to {target}", ether_short(call.value)));
    }
    if data.len() < 4 {
        return warning(with_value(format!("Call {target} with {} bytes that name no function", data.len()), call.value));
    }
    let arguments = &data[4..];
    let selector: [u8; 4] = data[..4].try_into().expect("four bytes");
    let read = || -> Option<Line> {
        Some(match selector {
            // transfer(address,uint256)
            [0xa9, 0x05, 0x9c, 0xbb] if arguments.len() == 64 => line(with_value(
                format!(
                    "Transfer {} base units of the token at {target} to {}",
                    amount(&word_at(arguments, 32).ok()?),
                    checksum(&address_at(arguments, 0).ok()?)
                ),
                call.value,
            )),
            // transferFrom(address,address,uint256)
            [0x23, 0xb8, 0x72, 0xdd] if arguments.len() == 96 => line(with_value(
                format!(
                    "Move {} of the token at {target} from {} to {}",
                    amount(&word_at(arguments, 64).ok()?),
                    checksum(&address_at(arguments, 0).ok()?),
                    checksum(&address_at(arguments, 32).ok()?)
                ),
                call.value,
            )),
            // approve(address,uint256)
            [0x09, 0x5e, 0xa7, 0xb3] if arguments.len() == 64 => warning(with_value(
                format!(
                    "Allow {} to spend {} of the token at {target}",
                    checksum(&address_at(arguments, 0).ok()?),
                    amount(&word_at(arguments, 32).ok()?)
                ),
                call.value,
            )),
            // setApprovalForAll(address,bool)
            [0xa2, 0x2c, 0xb4, 0x65] if arguments.len() == 64 => {
                let operator = checksum(&address_at(arguments, 0).ok()?);
                let approved = word_at(arguments, 32).ok()?;
                if approved[31] == 1 && approved[..31].iter().all(|&b| b == 0) {
                    warning(format!("Allow {operator} to move every token you hold of the collection at {target}"))
                } else {
                    line(format!("Revoke {operator}'s leave to move your tokens of the collection at {target}"))
                }
            }
            // rotate(address,bytes32,bytes32,bytes)
            [0x33, 0xd0, 0xc2, 0x65] if call.target == *account => {
                let verifier = address_at(arguments, 0).ok()?;
                let seed = word_at(arguments, 32).ok()?;
                let root = word_at(arguments, 64).ok()?;
                let mut key: crate::account::PublicKey = [0u8; 40];
                key[..20].copy_from_slice(&seed[..20]);
                key[20..].copy_from_slice(&root[..20]);
                if key_words(&key) != (seed, root) {
                    return None;
                }
                let verifier = if verifier == VERIFIER {
                    "the leanSPHINCS verifier".to_string()
                } else {
                    format!("the verifier at {}, which is not Ark's", checksum(&verifier))
                };
                warning(format!(
                    "Rotate this vault to a new key, {}, checked by {verifier}. The old key stops signing for it.",
                    hex(&key)
                ))
            }
            _ => return None,
        })
    };
    if let Some(line) = read() {
        return line;
    }
    let whom = if call.target == *account { "this vault itself".to_string() } else { format!("`{target}`") };
    let text = with_value(format!("Calling unknown function `{}` on {whom}", hex(&selector)), call.value);
    warning(format!("{text}."))
}

/// The view of a send: one line for each call. The relay chain's fund, which the vault pays its chain's next address
/// with every send, is Ark's own working and not shown with what the holder approves.
pub fn describe_send(account: &Address, calls: &[Call], _next: Option<(&Address, u128)>) -> Vec<Line> {
    calls.iter().map(|call| describe(account, call)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{Token, call};
    use crate::account::rotate;

    const VAULT: Address = [0xaa; 20];

    fn of(target: Address, value: u128, data: Vec<u8>) -> Line {
        describe(&VAULT, &Call { target, value, data })
    }

    #[test]
    fn ether_and_tokens() {
        let to = [0x11; 20];
        assert_eq!(of(to, 10u128.pow(16), vec![]).text, format!("Send 0.01 Ether to {}", checksum(&to)));
        let transfer = call("transfer(address,uint256)", &[Token::Address(to), Token::Uint(1_234_567)]);
        let shown = of([0x22; 20], 0, transfer);
        assert!(!shown.warning && shown.text.contains("Transfer 1234567 base units"), "{}", shown.text);
        let unlimited = call("approve(address,uint256)", &[Token::Address(to), Token::Word([0xff; 32])]);
        let shown = of([0x22; 20], 0, unlimited);
        assert!(shown.warning && shown.text.contains("an unlimited amount"), "{}", shown.text);
    }

    #[test]
    fn large_amounts_in_decimal() {
        let mut word = [0u8; 32];
        word[0] = 1; // 2^248
        assert_eq!(amount(&word), "452312848583266388373324160190187140051835877600158453279131187530910662656");
        assert_eq!(amount(&[0; 32]), "0");
    }

    #[test]
    fn rotation_and_the_unknown() {
        let key = [7u8; 40];
        let shown = of(VAULT, 0, rotate(&VERIFIER, &key, &[1, 2, 3]));
        assert!(shown.warning && shown.text.contains(&hex(&key)) && shown.text.contains("leanSPHINCS"));
        let shown = of([0x33; 20], 5, vec![0xde, 0xad, 0xbe, 0xef, 1, 2]);
        assert_eq!(
            shown.text,
            format!("Calling unknown function `0xdeadbeef` on `{}`, sending 0.000000000000000005 Ether with it.", checksum(&[0x33; 20]))
        );
        assert!(shown.warning);
        // A known selector with arguments of the wrong length is not read as that function.
        let shown = of([0x22; 20], 0, vec![0xa9, 0x05, 0x9c, 0xbb, 1]);
        assert!(shown.warning && shown.text.starts_with("Calling unknown function `0xa9059cbb`"));
        let shown = of(VAULT, 0, vec![1, 2, 3, 4]);
        assert_eq!(shown.text, "Calling unknown function `0x01020304` on this vault itself.");
        // The relay chain's fund is not a line of the view.
        let lines = describe_send(&VAULT, &[Call { target: [0x11; 20], value: 1, data: vec![] }], Some((&[0x44; 20], 10u128.pow(16))));
        assert_eq!(lines.len(), 1);
    }
}
