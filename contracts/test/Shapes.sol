// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Shapes
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The canonical shape of a settlement's tree, as `hubsettle` builds it
  (`canonical_tree`), for tests: the hub takes any shape and builds none.

  @custom:date December 11th, 2026.
*/
library Shapes {

  /// The words a list holds, at most (`Hub.FANOUT`).
  uint256 internal constant FANOUT = 16;

  /**
    The canonical shape over `steps` steps and no fact: the steps in lists of
    `FANOUT`, the last list shorter, and those lists in lists of `FANOUT` the
    same way, until one is left. Up to `FANOUT` steps this is one list of them
    all.

    @param _steps How many steps; none gives the empty shape.

    @return _ The shape, as `Hub.settleTree` takes it.
  */
  function canonical (
    uint256 _steps
  ) internal pure returns (bytes memory) {
    if (_steps == 0) {
      return "";
    }
    uint256 _span = FANOUT;
    while (_span < _steps) {
      _span *= FANOUT;
    }
    bytes memory _shape = new bytes(2 * _steps + 1);
    uint256 _at = _canonical(_shape, 0, _steps, _span);
    assembly ("memory-safe") {
      mstore(_shape, _at)
    }
    return _shape;
  }

  /**
    Write at `at` of `shape` the canonical subtree over `steps` steps whose
    lists each take `span / FANOUT` steps' worth.

    @param _shape Where the bytes go.
    @param _at Where the subtree starts.
    @param _steps Its steps, at least one, at most `span`.
    @param _span What it may hold.

    @return _ Where the subtree ends.
  */
  function _canonical (
    bytes memory _shape,
    uint256 _at,
    uint256 _steps,
    uint256 _span
  ) private pure returns (uint256) {
    uint256 _children;
    if (_span == FANOUT) {
      for (uint256 k = 0; k < _steps; ++k) {
        _shape[_at++] = bytes1(0);
      }
      _children = _steps;
    } else {
      uint256 _below = _span / FANOUT;
      for (uint256 _left = _steps; _left > 0; ) {
        uint256 _take = _left < _below ? _left : _below;
        _at = _canonical(_shape, _at, _take, _below);
        _left -= _take;
        ++_children;
      }
    }
    _shape[_at++] = bytes1(uint8(2 + _children - 1));
    return _at;
  }
}
