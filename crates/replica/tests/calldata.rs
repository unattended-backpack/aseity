//! The vault's calls as the replica writes them, checked against the contract's own encoding: an execution of a call
//! with data and a giving up, decoded by `cast calldata-decode` against `MachineVault`'s signatures, and pinned here.

use replica::{Envelope, abandon_calldata, execute_calldata, hex};

fn envelope() -> Envelope {
    Envelope { app: [1; 32], inbox: [2; 32], held: aseity::number(3), outbox: [4; 32], exits: 5, escrow: [6; 32], posted: [7; 32] }
}

fn exit() -> aseity::Exit {
    aseity::Exit {
        to: aseity::address(&[0xc0; 20]),
        value: aseity::number(9),
        // 40 bytes: a word and a part, so the tail is padded.
        data: (0..40).collect(),
        origin: [0x0a; 32],
        owner: aseity::address(&[0xd0; 20]),
    }
}

#[test]
fn the_vaults_calls_are_encoded_as_the_contract_reads_them() {
    let path: [[u8; 32]; aseity::DEPTH] = std::array::from_fn(|k| [k as u8; 32]);
    let execute = execute_calldata(&envelope(), 2, &exit(), &path);
    assert_eq!(execute[..4], [0x7c, 0x71, 0x2d, 0xb2], "MachineVault.execute's selector (forge inspect)");
    assert_eq!(execute.len(), 4 + 32 * (7 + 3 + 1 + 2 + 32) + 32 + 64, "the head, the data's length, and its 40 bytes padded");
    let abandon = abandon_calldata(&envelope(), 2, &exit(), &path, &[0xee; 20]);
    assert_eq!(abandon[..4], [0xf4, 0xe7, 0xfd, 0x48], "MachineVault.abandon's selector (forge inspect)");
    assert_eq!(abandon.len(), 4 + 32 * (7 + 3 + 3 + 32 + 1));
    if std::env::var_os("SHOW_CALLDATA").is_some() {
        println!("execute {}\nabandon {}", hex(&execute), hex(&abandon));
    }
}
