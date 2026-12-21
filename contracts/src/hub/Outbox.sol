// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Codec } from "../machine/Codec.sol";

/**
  The configuration of a machine of the standard, opened: its hash is
  `H(H(app, inbox), H(H(held, escrow), H(H(outbox, exits), posted)))`.

  @param app The kind's own word.
  @param inbox The inbox word: the accumulator of the messages consumed, with
    the verdict chain once it is not zero (`Hub.inboxWord`).
  @param held The wei deposited and not paid out.
  @param outbox The root of the outbox.
  @param exits How many exits the outbox holds.
  @param escrow The escrow's word: `H(root, entries)`, of the root of its
    tree and how many entries it has had.
  @param posted The posted part's word: the spent tags, the batch cursor and
    the latest batch end (`docs/posted-standard.md`), opaque to the vault.
*/
struct Envelope {
  bytes32 app;
  bytes32 inbox;
  uint256 held;
  bytes32 outbox;
  uint256 exits;
  bytes32 escrow;
  bytes32 posted;
}

/**
  An exit, whole: a call the machine makes on L1.

  @param to The account it calls, as a word: the address in its low twenty
    bytes.
  @param value The wei it sends.
  @param data The data it calls with: none for a payment.
  @param origin The account inside the machine it is from: zero for the
    machine itself.
  @param owner The account that may give it up, as a word.
*/
struct Exit {
  bytes32 to;
  uint256 value;
  bytes data;
  bytes32 origin;
  bytes32 owner;
}

/**
  What a settlement publishes of a step beside it (`Hub.settleTree`): the
  configuration the step reaches, opened, and the exits its outbox gained, so
  that every machine's exits stand on the chain for anyone to execute, the
  page running the machine's program or not.

  @param envelope The configuration the step reaches, opened.
  @param edge The outbox's nodes left of its first new exit, the lowest first:
    at each height `k` where bit `k` of the first new exit's index is set, the
    node to its left.
  @param exits The exits the step added, in the outbox's order.
*/
struct Opening {
  Envelope envelope;
  bytes32[] edge;
  Exit[] exits;
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Outbox
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The standard's configuration as the hub and a vault read it: its hash, its
  outbox, a Merkle tree of depth `DEPTH` whose leaf `i` is exit `i`, and an
  exit's leaf.

  @custom:date December 21st, 2026.
*/
library Outbox {

  /// The depth of the outbox's tree.
  uint256 internal constant DEPTH = 32;

  /// The roots of empty subtrees, `z_0` to `z_31`, where `z_0` is the zero
  /// word and `z_(k+1) = H(z_k, z_k)`, side by side.
  bytes internal constant ZEROS = hex"0000000000000000000000000000000000000000000000000000000000000000ad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5b4c11951957c6f8f642c4af61cd6b24640fec6dc7fc607ee8206a99e92410d3021ddb9a356815c3fac1026b6dec5df3124afbadb485c9ba5a3e3398a04b7ba85e58769b32a1beaf1ea27375a44095a0d1fb664ce2dd358e7fcbfb78c26a193440eb01ebfc9ed27500cd4dfc979272d1f0913cc9f66540d7e8005811109e1cf2d887c22bd8750d34016ac3c66b5ff102dacdd73f6b014e710b51e8022af9a1968ffd70157e48063fc33c97a050f7f640233bf646cc98d9524c6b92bcf3ab56f839867cc5f7f196b93bae1e27e6320742445d290f2263827498b54fec539f756afcefad4e508c098b9a7e1d8feb19955fb02ba9675585078710969d3440f5054e0f9dc3e7fe016e050eff260334f18a5d4fe391d82092319f5964f2e2eb7c1c3a5f8b13a49e282f609c317a833fb8d976d11517c571d1221a265d25af778ecf8923490c6ceeb450aecdc82e28293031d10c7d73bf85e57bf041a97360aa2c5d99cc1df82d9c4b87413eae2ef048f94b4d3554cea73d92b0f7af96e0271c691e2bb5c67add7c6caf302256adedf7ab114da0acfe870d449a3a489f781d659e8beccda7bce9f4e8618b6bd2f4132ce798cdc7a60e7e1460a7299e3c6342a579626d22733e50f526ec2fa19a22b31e8ed50f23cd1fdf94c9154ed3a7609a2f1ff981fe1d3b5c807b281e4683cc6d6315cf95b9ade8641defcb32372f1c126e398ef7a5a2dce0a8a7f68bb74560f8f71837c2c2ebbcbf7fffb42ae1896f13f7c7479a0b46a28b6f55540f89444f63de0378e3d121be09e06cc9ded1c20e65876d36aa0c65e9645644786b620e2dd2ad648ddfcbf4a7e5b1a3a4ecfe7f64667a3f0b7e2f4418588ed35a2458cffeb39b93d26f18d2ab13bdce6aee58e7b99359ec2dfd95a9c16dc00d6ef18b7933a6f8dc65ccb55667138776f7dea101070dc8796e3774df84f40ae0c8229d0d6069e5c8f39a7c299677a09d367fc7b05e3bc380ee652cdc72595f74c7b1043d0e1ffbab734648c838dfb0527d971b602bc216c9619ef0abf5ac974a1ed57f4050aa510dd9c74f508277b39d7973bb2dfccc5eeb0618db8cd74046ff337f0a7bf2c8e03e10f642c1886798d71806ab1e888d9e5ee87d0838c5655cb21c6cb83313b5a631175dff4963772cce9108188b34ac87c81c41e662ee4dd2dd7b2bc707961b1e646c4047669dcb6584f0d8d770daf5d7e7deb2e388ab20e2573d171a88108e79d820e98f26c0b84aa8b2f4aa4968dbb818ea32293237c50ba75ee485f4c22adf2f741400bdf8d6a9cc7df7ecae576221665d7358448818bb4ae4562849e949e17ac16e0be16688e156b5cf15e098c627c0056a9";

  /// The root of an empty outbox, `z_32`.
  bytes32 internal constant EMPTY = 0x27ae5ba08d7291c96c8cbddcc148bf48a6d68c7974b94356f53754ef6171d757;

  /**
    The hash of a configuration.

    @param _e The configuration, opened.

    @return _ `H(H(app, inbox), H(H(held, escrow), H(H(outbox, exits), posted)))`.
  */
  function configuration (
    Envelope memory _e
  ) internal pure returns (bytes32) {
    return Codec.hash(
      Codec.hash(_e.app, _e.inbox),
      Codec.hash(
        Codec.hash(bytes32(_e.held), _e.escrow),
        Codec.hash(Codec.hash(_e.outbox, bytes32(_e.exits)), _e.posted)
      )
    );
  }

  /**
    The root of an outbox of no exit: `z_32`, where `z_0` is the zero word and
    `z_(k+1) = H(z_k, z_k)`.

    @return _node The root.
  */
  function empty () internal pure returns (bytes32) {
    return EMPTY;
  }

  /**
    The leaf of an exit.

    @param _to The account the exit calls, as a word.
    @param _value The wei it sends.
    @param _data The digest of the data it calls with (`Codec.flat`).
    @param _origin The account inside the machine it is from.
    @param _owner The account that may give it up, as a word.

    @return _ `H(H(to, value), H(H(data, origin), owner))`.
  */
  function leaf (
    bytes32 _to,
    uint256 _value,
    bytes32 _data,
    bytes32 _origin,
    bytes32 _owner
  ) internal pure returns (bytes32) {
    return Codec.hash(
      Codec.hash(_to, bytes32(_value)),
      Codec.hash(Codec.hash(_data, _origin), _owner)
    );
  }

  /**
    The root of the outbox whose exits from index `from` on are `exits`, and no
    more, and whose nodes left of `from` are `edge`.

    @param _edge At each height `k` where bit `k` of `from` is set, the lowest
      first, the node left of the path from leaf `from`.
    @param _from The index of the first of the exits.
    @param _exits The exits from `from` on, the last of the outbox.

    @return _ok Whether `edge` holds exactly one node for each set bit of
      `from`, and `from` and the exits fit the tree.
    @return _root The root.
  */
  function root (
    bytes32[] calldata _edge,
    uint256 _from,
    Exit[] calldata _exits
  ) internal pure returns (bool _ok, bytes32 _root) {
    if (_from >> DEPTH != 0 || _exits.length > (1 << DEPTH) - _from) {
      return (false, 0);
    }
    // The nodes known at the height climbed so far, from position `lo` on, with a place either side to spare.
    bytes32[] memory _row = new bytes32[](_exits.length + 3);
    uint256 _length = _exits.length;
    for (uint256 i = 0; i < _length; ++i) {
      Exit calldata _x = _exits[i];
      _row[i] = leaf(_x.to, _x.value, Codec.flat(_x.data), _x.origin, _x.owner);
    }
    // With no new exit, the root is the one with an empty leaf at `from`: the outbox ends there.
    if (_length == 0) {
      _length = 1;
    }
    uint256 _used = 0;
    uint256 _edges = _edge.length;
    uint256 _edgeAt;
    assembly ("memory-safe") {
      _edgeAt := _edge.offset
    }
    bytes memory _zeros = ZEROS;
    /*
      A height at a time: the nodes known stand side by side from the row's
      first word, the first at position `lo`. Each pair is hashed where it
      stands, and its parent written over the row's front.
    */
    assembly ("memory-safe") {
      let row := add(_row, 0x20)
      let lo := _from
      let zeros := add(_zeros, 0x20)
      for { let k := 0 } lt(k, 32) { k := add(k, 1) } {
        let zero := mload(add(zeros, mul(k, 0x20)))
        // A first node that is a right child takes its left sibling from the edge.
        if and(lo, 1) {
          if eq(_used, _edges) {
            _used := add(_edges, 1)
            break
          }
          mcopy(add(row, 0x20), row, mul(_length, 0x20))
          mstore(row, calldataload(add(_edgeAt, mul(_used, 0x20))))
          _used := add(_used, 1)
          _length := add(_length, 1)
          lo := sub(lo, 1)
        }
        // A last node that is a left child has only empty leaves to its right.
        if and(_length, 1) {
          mstore(add(row, mul(_length, 0x20)), zero)
          _length := add(_length, 1)
        }
        let pairs := shr(1, _length)
        for { let i := 0 } lt(i, pairs) { i := add(i, 1) } {
          mstore(add(row, mul(i, 0x20)), keccak256(add(row, mul(i, 0x40)), 0x40))
        }
        _length := pairs
        lo := shr(1, lo)
      }
    }
    return (_used == _edges, _row[0]);
  }
}
