// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { F } from "../verifier/F.sol";

/// A program or an input longer than `Codec.MAX_BYTES`.
error TooLong ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Codec
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The machine's words and hashes, as `crates/machine` defines them.

  Everything hashed is a 32-byte word and every hash is Keccak-256 of two words.
  A number `n` is kept as `g^n`, `g` the generator of GF(2^64)'s units, which is
  how a leanVM guest carries an index: a tape cell, an opcode and an input byte
  are each the word `(g^n, 0)`, and the machine's counters travel two to a word.

  @custom:date December 9th, 2026.
*/
library Codec {

  /// The depth of the tape's tree, of a program's and of an input's.
  uint256 internal constant DEPTH = 15;

  /**
    The longest program, and the longest input: one leaf is left for the padding
    that ends it.
  */
  uint256 internal constant MAX_BYTES = (1 << DEPTH) - 1;

  /**
    What stands for a witnessed message's second stream in its commitment: the
    tag "pcs/witn" as a cell, then a zero cell. No stream's `flat` is it.
  */
  bytes32 internal constant WITNESSED = bytes32(bytes8("pcs/witn"));

  /**
    What a reveal's commitment `c` is hashed with, for its second half: the tag
    "pcs/rvel" as a cell, then a zero cell (`Hub.stage`, `REVEAL`).
  */
  bytes32 internal constant REVEALED = bytes32(bytes8("pcs/rvel"));

  /**
    What a fact entry's commitment ends with, for its second half: the tag
    "pcs/fact" as a cell, then a zero cell (`Hub.route`, `Hub.stage`, `FACT`).
    A fact entry commits to `H(H(flat(first), word), FACTED)`.
  */
  bytes32 internal constant FACTED = bytes32(bytes8("pcs/fact"));

  /**
    The bytes a stream is hashed in at a time: two blocks of Keccak-256,
    seventeen cells of a guest.
  */
  uint256 internal constant CHUNK = 272;

  /// Any byte of source that is no command.
  uint256 internal constant NOP = 8;

  /// Past the program's last byte: the padding of its tree.
  uint256 internal constant END = 9;

  /// The machine's mode between messages.
  uint256 internal constant IDLE = 3;

  /**
    The machine's one hash: Keccak-256 of two words, `left` then `right`.

    @param _left The left word.
    @param _right The right word.

    @return _ The digest of the two words.
  */
  function hash (
    bytes32 _left,
    bytes32 _right
  ) internal pure returns (bytes32) {
    bytes32 _outOutput;
    assembly ("memory-safe") {
      mstore(0x00, _left)
      mstore(0x20, _right)
      _outOutput := keccak256(0x00, 0x40)
    }
    return _outOutput;
  }

  /**
    The word of the cells `(g^a, g^b)`: each cell sixteen bytes, its low limb
    first and little-endian.

    @param _a The exponent of the first cell.
    @param _b The exponent of the second cell.

    @return _ The word `(g^a, g^b)`.
  */
  function pair (
    uint256 _a,
    uint256 _b
  ) internal pure returns (bytes32) {
    return bytes32(
      (F.swap64(F.gpow(_a)) << 192) | (F.swap64(F.gpow(_b)) << 64)
    );
  }

  /**
    The word `(g^n, 0)`.

    @param _n The exponent.

    @return _ The word `(g^n, 0)`.
  */
  function power (
    uint256 _n
  ) internal pure returns (bytes32) {
    return bytes32(F.swap64(F.gpow(_n)) << 192);
  }

  /**
    The opcode of a byte of source: the eight commands in the order `><+-.,[]`,
    and every other byte a no-op.

    @param _source The byte of source.

    @return _ The opcode, from 0 to 7 for a command and `NOP` for any other
      byte.
  */
  function opcode (
    bytes1 _source
  ) internal pure returns (uint256) {
    if (_source == ">") {
      return 0;
    }

    if (_source == "<") {
      return 1;
    }

    if (_source == "+") {
      return 2;
    }

    if (_source == "-") {
      return 3;
    }

    if (_source == ".") {
      return 4;
    }

    if (_source == ",") {
      return 5;
    }

    if (_source == "[") {
      return 6;
    }

    if (_source == "]") {
      return 7;
    }
    return NOP;
  }

  /**
    The root of the tree of `2^DEPTH` leaves that starts with `leaves` and goes
    on with `padding`. Overwrites `leaves`.

    @param _leaves The leaves the tree starts with, at most `2^DEPTH` of them;
      overwritten.
    @param _padding The leaf every position past `leaves` holds.

    @return _ The root of the tree.
  */
  function root (
    bytes32[] memory _leaves,
    bytes32 _padding
  ) internal pure returns (bytes32) {
    uint256 _count = _leaves.length;

    // The root of the subtree of this height whose leaves are all the padding.
    bytes32 _uniform = _padding;
    for (uint256 _height = 0; _height < DEPTH; ++_height) {
      uint256 _parents = (_count + 1) >> 1;
      for (uint256 k = 0; k < _parents; ++k) {
        _leaves[k] = hash(
          _leaves[2 * k], 2 * k + 1 < _count ? _leaves[2 * k + 1] : _uniform
        );
      }
      _count = _parents;
      _uniform = hash(_uniform, _uniform);
    }
    return _count == 0 ? _uniform : _leaves[0];
  }

  /**
    What the inbox hashes of a program or an input (`flat` of `crates/machine`):
    Keccak-256 of its bytes, zero-padded to whole chunks of `CHUNK` bytes (none
    for an empty stream), then 32 bytes that start with its length,
    little-endian, and are zero after. The length tells a stream's last zero
    bytes from the padding; the chunks are what a guest absorbs without a block
    whose length it would learn only as it runs. The machine builds the stream's
    tree itself, in the proof that consumes the message. The limit on the length
    is what keeps that possible: a longer stream has no tree, and no proof could
    take it in, which would stop the machine at that message for good.

    @param _stream The program's or the input's bytes, at most `MAX_BYTES` long;
      reverts with `TooLong` otherwise.

    @return _ The stream's digest, as the inbox chains it.
  */
  function flat (
    bytes calldata _stream
  ) internal pure returns (bytes32) {
    if (_stream.length > MAX_BYTES) {
      revert TooLong();
    }
    bytes32 _outOutput;
    assembly ("memory-safe") {
      let n := _stream.length
      let _padded := mul(div(add(n, 271), 272), 272)

      /*
        In memory this leaves unallocated, which may hold anything: the padding
        and the length's word are zeroed by a copy from past the end of the
        calldata, which reads as zeros.
      */
      let _buf := mload(0x40)
      calldatacopy(_buf, _stream.offset, n)
      calldatacopy(add(_buf, n), calldatasize(), add(sub(_padded, n), 0x20))

      // The length is below 2^15: two bytes of it, the low one first.
      mstore8(add(_buf, _padded), and(n, 0xff))
      mstore8(add(_buf, add(_padded, 1)), shr(8, n))
      _outOutput := keccak256(_buf, add(_padded, 0x20))
    }
    return _outOutput;
  }

  /**
    The hash of a configuration: the root of the tree of its eight words.

    @param _words The configuration's eight words, in the order of the tree's
      leaves.

    @return _ The configuration's hash.
  */
  function configuration (
    bytes32[8] memory _words
  ) internal pure returns (bytes32) {
    return hash(
      hash(hash(_words[0], _words[1]), hash(_words[2], _words[3])),
      hash(hash(_words[4], _words[5]), hash(_words[6], _words[7]))
    );
  }

  /**
    Where a statement is settled.

    @param _chainId The chain's id.
    @param _settlement The address of the contract that settles.

    @return _ `hash(chainId, settlement)`.
  */
  function domain (
    uint256 _chainId,
    address _settlement
  ) internal pure returns (bytes32) {
    return hash(bytes32(_chainId), bytes32(uint256(uint160(_settlement))));
  }

  /**
    What a proof states, as its public input: in `domain_`, the machine went
    from the configuration of hash `before` to the one of hash `afterwards`,
    whose inbox accumulator is `inbox`.

    @param _domain_ The domain the statement is settled in.
    @param _before The hash of the configuration before the step.
    @param _afterwards The hash of the configuration after the step.
    @param _inbox The inbox accumulator the step has consumed up to.

    @return _ `hash(hash(domain_, before), hash(afterwards, inbox))`.
  */
  function statement (
    bytes32 _domain_,
    bytes32 _before,
    bytes32 _afterwards,
    bytes32 _inbox
  ) internal pure returns (bytes32) {
    return hash(hash(_domain_, _before), hash(_afterwards, _inbox));
  }

  /**
    The configuration before any message: a tape of zeros, nothing consumed,
    nothing output, the machine idle.

    @return _ The hash of the genesis configuration.
  */
  function genesis () internal pure returns (bytes32) {
    bytes32 _tape = power(0);
    for (uint256 _height = 0; _height < DEPTH; ++_height) {
      _tape = hash(_tape, _tape);
    }
    return configuration(
      [_tape, bytes32(0), bytes32(0), bytes32(0), bytes32(0), pair(0, 0),
      pair(IDLE, 0), pair(0, 0)]
    );
  }

  /**
    The public input of a node of the proof tree (`crates/tree`,
    `statement_digest_bytes`): the hash of the program's IV, the node's
    statement, then the claim on the program's bytecode the node defers, its
    point and then its value, each an element of the field in its sixteen
    transport bytes.

    @param _iv The program's Fiat-Shamir IV.
    @param _statement_ The node's statement (`statement`).
    @param _claim The deferred claim on the program's bytecode: the point's
      field elements, then the value.

    @return _ The node's public input.
  */
  function publicInput (
    bytes32 _iv,
    bytes32 _statement_,
    uint256[] memory _claim
  ) internal pure returns (bytes32) {
    bytes32 _outOutput;
    unchecked {
      uint256 _cells = _claim.length;

      /*
        A cell is written as the top of a word: the last one spills sixteen
        bytes.
      */
      bytes memory _buffer = new bytes(80 + 16 * _cells);
      for (uint256 k = 0; k < _cells; ++k) {
        uint256 _cell = F.swap128(_claim[k]) << 128;
        assembly ("memory-safe") {
          mstore(add(_buffer, add(96, shl(4, k))), _cell)
        }
      }
      assembly ("memory-safe") {
        mstore(add(_buffer, 32), _iv)
        mstore(add(_buffer, 64), _statement_)
        _outOutput := keccak256(add(_buffer, 32), add(64, shl(4, _cells)))
      }
    }
    return _outOutput;
  }
}

