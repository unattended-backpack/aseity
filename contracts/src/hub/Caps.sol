// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { Hd, Lay } from "../verifier/S.sol";

/// A posted proof's announced shape is outside the caps, or does not read.
error OutOfCaps ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Caps
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The shapes a posted aggregate may have (`docs/posted-batches.md`, "Caps";
  `crates/hub`, `shape::caps` and `check_shape`, the same predicate): read
  from the proof's own first 192 bytes, the eight scalars it announces first,
  when its first block arrives. A proof inside the caps is one every judge can
  verify within a transaction's gas and size; one outside is never uploaded,
  so no batch can be posted that a judge could not decide.

  @custom:date December 14th, 2026.
*/
library Caps {

  /// The code rate every posted aggregate is proven at: `2^-4`.
  uint256 internal constant LOG_INV_RATE = 4;

  /// The stacked commitment's log size.
  uint256 internal constant STACK_LOG = 28;

  /// Each bus side's GKR depth.
  uint256 internal constant BUS_DEPTH = 26;

  /// The memory's log size, and each table's log row count.
  uint256 internal constant LOG_ROWS = 26;

  /// The bytes the shape is read from: eight scalars of 24 bytes, each its
  /// three limbs little-endian, low first.
  uint256 internal constant SHAPE_BYTES = 192;

  /**
    Revert unless the shape `first` announces is inside the caps, for the hub's
    program of `logBytecode`: with `OutOfCaps`, or with the layout's own
    `AnnouncedTableSizes` or `CommittedSize` for sizes no layout takes.

    @param _first The proof's first `SHAPE_BYTES` bytes.
    @param _logBytecode The program's log size in instructions.
  */
  function check (
    bytes calldata _first,
    uint256 _logBytecode
  ) internal pure {
    if (_first.length < SHAPE_BYTES) {
      revert OutOfCaps();
    }
    uint256[] memory _head = new uint256[](Hd.WORDS);
    _head[Hd.LOG_BYTECODE] = _logBytecode;
    for (uint256 k = 0; k < 8; ++k) {
      uint256 _value;
      for (uint256 b = 0; b < 24; ++b) {
        uint256 _byte = uint8(_first[24 * k + b]);
        if (b >= 8 && _byte != 0) {
          revert OutOfCaps();
        }
        _value |= _byte << (8 * b);
      }
      if (k == 0) {
        _head[Hd.LOG_MEMORY] = _value;
      } else if (k < 7) {
        _head[Hd.ROWS + k - 1] = _value;
      } else {
        _head[Hd.LOG_INV_RATE] = _value;
      }
    }
    if (_head[Hd.LOG_INV_RATE] != LOG_INV_RATE || _head[Hd.LOG_MEMORY] > LOG_ROWS) {
      revert OutOfCaps();
    }
    for (uint256 t = 0; t < 6; ++t) {
      if (_head[Hd.ROWS + t] > 1 << LOG_ROWS) {
        revert OutOfCaps();
      }
    }
    Lay.check(_head);
    (uint256 _stackLog, ) = Lay.stackShape(_head);
    if (_stackLog > STACK_LOG) {
      revert OutOfCaps();
    }
    (, uint256 _push) = Lay.busSide(Tables.PUSH, true, _head);
    (, uint256 _pull) = Lay.busSide(Tables.PULL, true, _head);
    (, uint256 _count) = Lay.busSide(Tables.COUNT, false, _head);
    if (_push > BUS_DEPTH || _pull > BUS_DEPTH || _count > BUS_DEPTH) {
      revert OutOfCaps();
    }
  }
}
