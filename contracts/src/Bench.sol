// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { GF128 } from "./GF128.sol";
import { KeccakF } from "./KeccakF.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Bench
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Phase 0 only: runs a primitive `n` times in one transaction, so that a receipt
  from a real Fusaka node prices it. Each function stores its result, so no call
  can be skipped, and returns it for a check against the reference.

  @custom:date December 9th, 2026.
*/
contract Bench {

  /// The result of the most recent call, stored so that no call can be skipped.
  uint256 public last;

  /**
    `n` chained products in E by `GF128.mulELoop`: each turn replaces `a` with
    `a * b`.

    @param _n The number of products.
    @param _a The starting element of E.
    @param _b The fixed multiplier, an element of E.

    @return _ `a * b^n` in E, also stored in `last`.
  */
  function mulELoop (
    uint256 _n,
    uint256 _a,
    uint256 _b
  ) external returns (uint256) {
    for (uint256 i = 0; i < _n; ++i) {
      _a = GF128.mulELoop(_a, _b);
    }
    return last = _a;
  }

  /**
    `n` chained products in E by `GF128.mulEHoles`: each turn replaces `a` with
    `a * b`.

    @param _n The number of products.
    @param _a The starting element of E.
    @param _b The fixed multiplier, an element of E.

    @return _ `a * b^n` in E, also stored in `last`.
  */
  function mulEHoles (
    uint256 _n,
    uint256 _a,
    uint256 _b
  ) external returns (uint256) {
    for (uint256 i = 0; i < _n; ++i) {
      _a = GF128.mulEHoles(_a, _b);
    }
    return last = _a;
  }

  /**
    `n` permutations of the state whose every lane is `seed`, folded to one
    word.

    @param _n The number of permutations.
    @param _seed The value of every lane; only its low 64 bits are used.

    @return _ The Keccak-256 of the final state, also stored in `last`.
  */
  function permute (
    uint256 _n,
    uint256 _seed
  ) external returns (uint256) {
    uint256[25] memory _state;
    for (uint256 i = 0; i < 25; ++i) {
      _state[i] = _seed & GF128.MASK64;
    }
    for (uint256 i = 0; i < _n; ++i) {
      KeccakF.permute(_state);
    }
    return last = uint256(keccak256(abi.encodePacked(_state)));
  }

  /**
    `n` Merkle pair hashes with the native opcode, for scale.

    @param _n The number of hashes.
    @param _node The starting node.

    @return _ The node after `n` rounds of `keccak256(node, node)`, also stored
      in `last`.
  */
  function pairs (
    uint256 _n,
    bytes32 _node
  ) external returns (bytes32) {
    for (uint256 i = 0; i < _n; ++i) {
      _node = keccak256(abi.encodePacked(_node, _node));
    }
    last = uint256(_node);
    return _node;
  }
}

