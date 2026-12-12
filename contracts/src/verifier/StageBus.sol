// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { GkrLayer, BusCountZero, BytecodeShare, AnnouncedTableSizes,
AnnouncedHighLimb, PcsInverseRate, WrongStage } from "./Errors.sol";
import { F } from "./F.sol";
import { P } from "./P.sol";
import { State, Ph, Hd, Vl, Lay } from "./S.sol";
import { Stage } from "./Stage.sol";
import { T } from "./T.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title StageBus
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Stages 1 to 3 of `walk`: the announced sizes, the commitment and its
  out-of-domain sample, then the bus: one batched GKR over the push, pull and
  count trees and the leaf decomposition (`bus.rs`).

  What it leaves the table sumcheck in `State.w`: the sixteen tuple weights,
  beta, what the tables owe each tree, then every table block's selector at
  zeta, the push side's, the pull side's, the count side's.

  @custom:date December 9th, 2026.
*/
contract StageBus is
  Stage {

  /// The bus's trees: push, pull and count.
  uint256 internal constant N_TREES = 3;

  /// The slots of a bus tuple, each with its weight in the fingerprint.
  uint256 internal constant SLOTS = 16;

  /**
    One unit: the one its phase names, `ANNOUNCE` to `BUS_TAIL`. Reverts on any
    other phase.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function step (
    State memory _s,
    T.Tr memory _t,
    bytes calldata
  ) internal pure override {
    uint256 _phase = _s.phase;
    if (_phase == Ph.ANNOUNCE) {
      announce(_s, _t);
    } else if (_phase == Ph.BUS_HEAD) {
      busHead(_s, _t);
    } else if (_phase == Ph.GKR) {
      gkr(_s, _t);
    } else if (_phase == Ph.BUS_TAIL) {
      busTail(_s, _t);
    } else {
      revert WrongStage(_phase);
    }
  }

  /**
    1] The memory's log size, the tables' row counts and WHIR's log inverse
    rate. 2] The commitment's root and its out-of-domain sample.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function announce (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256[] memory _head = _s.head;
      T.init(_t, bytes32(_head[Hd.IV]), bytes32(_head[Hd.PUBLIC_INPUT]));
      uint256[] memory _announced = T.scalars(_t, 2 + Lay.N_TABLES);
      for (uint256 k = 0; k < _announced.length; ++k) {
        if (_announced[k] >> 64 != 0) {
          revert AnnouncedHighLimb();
        }
        _head[Hd.LOG_MEMORY + k] = _announced[k];
      }
      uint256 _rate = _head[Hd.LOG_INV_RATE];
      if (_rate < Tables.MIN_LOG_INV_RATE || _rate > Tables.MAX_LOG_INV_RATE) {
        revert PcsInverseRate();
      }
      Lay.check(_head);
      (uint256 _stackLog, ) = Lay.stackShape(_head);
      _head[Hd.ROOT] = uint256(T.digest(_t));
      T.grind(_t, Tables.OOD_GRINDING_BITS);
      _s.oodz = T.samples(_t, _stackLog);
      _head[Hd.OOD_VALUE] = T.scalar(_t);
      _s.phase = Ph.BUS_HEAD;
    }
  }

  /**
    The grind and the fingerprint `(weights, beta)`, then the GKR's roots: the
    push and pull trees' one, the count tree's.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function busHead (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      (, uint256 _depth) = Lay.busSide(Tables.PUSH, true, _s.head);

      // The announced sizes' caps keep the depth far below this.
      if (_depth >= 64) {
        revert AnnouncedTableSizes();
      }
      T.grind(_t, T.grindingBits(1 << _depth));
      _s.w = T.samples(_t, SLOTS + 1);
      uint256 _shared = T.scalar(_t);
      uint256 _count = T.scalar(_t);
      _s.x = new uint256[](N_TREES);
      (_s.x[0], _s.x[1], _s.x[2]) = (_shared, _shared, _count);
      _s.head[Hd.COUNT_ROOT] = _count;
      _s.zeta = new uint256[](0);
      _s.i = _depth;
      _s.phase = _depth == 0 ? Ph.BUS_TAIL : Ph.GKR;
    }
  }

  /**
    One step of the batched GKR, two levels of the trees, or one where the depth
    left is odd: the combiner, the sumcheck, every tree's children, `y`.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function gkr (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _layer = _s.i;
      uint256 _levels = _layer % 2 == 1 ? 1 : 2;
      uint256 _width = 1 << _levels;

      // The combiner batches the trees' claims, degree N_TREES - 1 in it.
      T.grind(_t, T.grindingBits(N_TREES - 1));
      uint256 _combiner = T.sample(_t);
      uint256 _claim = P.polyEval(_s.x, 0, N_TREES, _combiner);
      uint256[] memory x;
      (x, _claim) = T.sumcheckEq(
        _t, _claim, _width + 1, _s.zeta, 0, _s.zeta.length
      );
      uint256[] memory _children = T.scalars(_t, N_TREES * _width);
      uint256[] memory _products = new uint256[](N_TREES);
      for (uint256 _tree = 0; _tree < N_TREES; ++_tree) {
        uint256 _product = 1;
        for (uint256 k = 0; k < _width; ++k) {
          _product = F.mul(_product, _children[_tree * _width + k]);
        }
        _products[_tree] = _product;
      }
      if (_claim != P.polyEval(_products, 0, N_TREES, _combiner)) {
        revert GkrLayer(_layer);
      }

      /*
        `y`: each child's multilinear is degree `levels` in it. The last layer's
        are zeta's first coordinates, which the table sumcheck's zerocheck also
        reads, `levels` more.
      */
      T.grind(_t, T.grindingBits(_layer == _levels ? _levels << 1 : _levels));
      uint256[] memory y = T.samples(_t, _levels);
      uint256[] memory _child = new uint256[](_width);
      for (uint256 _tree = 0; _tree < N_TREES; ++_tree) {
        for (uint256 k = 0; k < _width; ++k) {
          _child[k] = _children[_tree * _width + k];
        }
        _s.x[_tree] = P.mlEval(_child, y, 0, _levels);
      }
      uint256[] memory _zeta = new uint256[](_levels + x.length);
      for (uint256 k = 0; k < _levels; ++k) {
        _zeta[k] = y[k];
      }
      for (uint256 k = 0; k < x.length; ++k) {
        _zeta[_levels + k] = x[k];
      }
      _s.zeta = _zeta;
      _s.i = _layer - _levels;
      if (_layer == _levels) {
        _s.phase = Ph.BUS_TAIL;
      }
    }
  }

  /**
    The framework blocks' committed columns at zeta, the bytecode's share and
    its sumcheck, then what the tables owe each tree: the GKR's leaf value less
    the framework's fingerprints and the padding.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function busTail (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256[] memory _head = _s.head;
      uint256[] memory _zeta = _s.zeta;
      if (_head[Hd.COUNT_ROOT] == 0) {
        revert BusCountZero();
      }
      uint256 _logMemory = _head[Hd.LOG_MEMORY];
      uint256 _logBytecode = _head[Hd.LOG_BYTECODE];

      /*
        The memory image, each array's final count, the bytecode's share: the
        values the fingerprints read.
      */
      uint256[] memory _read = new uint256[](5);
      uint256[] memory _vals = new uint256[](Vl.WORDS);
      for (uint256 k = 0; k < 4; ++k) {
        _read[k] = _vals[Vl.FRAMEWORK + k] = T.scalar(_t);
      }
      _read[4] = T.scalar(_t);
      {

        /*
          The program's share of a bytecode leaf, then a sumcheck over the tuple
          slot down to one evaluation of the stacked bytecode, checked last.
        */
        (uint256[] memory _slot, uint256 _claim) = T.sumcheck(
          _t, _read[4], 3, Tables.BUS_BITS
        );
        uint256 _bytecodeValue = T.scalar(_t);
        if (
          _claim !=
          F.mul(
            P.dot(P.eqKernel(_slot, 0, Tables.BUS_BITS), 0, _s.w, 0, SLOTS),
            _bytecodeValue
          )
        ) {
          revert BytecodeShare();
        }
        _head[Hd.BYTECODE_VALUE] = _bytecodeValue;
        _s.bslot = _slot;
      }
      uint256[] memory _out = totals(_s, _read, _logMemory, _logBytecode);
      _s.w = _out;
      _s.x = new uint256[](0);
      _s.vals = _vals;
      _zeta;
      _s.phase = Ph.TABLE_HEAD;
    }
  }

  /**
    The framework's three fingerprints on one side: the boundary state, the
    memory, the bytecode.

    @param _w The tuple weights.
    @param _read The values the fingerprints read: two of the memory image, each
      array's final count, the bytecode's share.
    @param _pc The boundary state's pc, as a power of the generator.
    @param _memoryCount The memory's count on this side: one on push, its final
      count on pull.
    @param _bytecodeCount The bytecode's count on this side: one on push, its
      final count on pull.
    @param _memoryIndex The memory's index multilinear at zeta.
    @param _bytecodeIndex The bytecode's index multilinear at zeta.

    @return _ The boundary state's, the memory's and the bytecode's
      fingerprints.
  */
  function fingerprints (
    uint256[] memory _w,
    uint256[] memory _read,
    uint256 _pc,
    uint256 _memoryCount,
    uint256 _bytecodeCount,
    uint256 _memoryIndex,
    uint256 _bytecodeIndex
  ) private pure returns (uint256[3] memory) {
    uint256[3] memory _fOutput;

    /*
      SEP_STATE = 1, SEP_MEM = g, SEP_BYTECODE = g^2; the state tuple ends on
      frame g^0.
    */
    _fOutput[0] = _w[0] ^ F.mul(_w[1], _pc) ^ _w[2];
    _fOutput[1] = F.mulK(_w[0], 2) ^ F.mul(_w[1], _memoryIndex) ^ F.mul(
      _w[2], _memoryCount
    ) ^ F.mul(_w[3], _read[0]) ^ F.mul(_w[4], _read[1]);
    _fOutput[2] = F.mulK(_w[0], 4) ^ F.mul(_w[1], _bytecodeIndex) ^ F.mul(
      _w[2], _bytecodeCount
    ) ^ _read[4];
    return _fOutput;
  }

  /**
    What the bus leaves the table sumcheck: per tree, the GKR's leaf value less
    the framework blocks, the leaves outside every block and the tables' padding
    rows; then every table block's selector at zeta.

    @param _s The state at the bus's leaves.
    @param _read The values the fingerprints read: two of the memory image, each
      array's final count, the bytecode's share.
    @param _logMemory The memory's log size.
    @param _logBytecode The bytecode's log size in instructions.

    @return _ The new `State.w`: the sixteen tuple weights, beta, what the
      tables owe each tree, then the blocks' selectors, the push side's, the
      pull side's, the count side's.
  */
  function totals (
    State memory _s,
    uint256[] memory _read,
    uint256 _logMemory,
    uint256 _logBytecode
  ) private pure returns (uint256[] memory) {
    uint256[] memory _outOutput;
    unchecked {
      uint256[] memory _zeta = _s.zeta;
      uint256[] memory w = _s.w;
      uint256 _beta = w[SLOTS];
      uint256[6] memory h = Lay.heights(_s.head);

      /*
        A padding row is zero, but for KECCAK's output words: a padding row
        permutes zeros.
      */
      uint256[][] memory _padding = new uint256[][](Lay.N_TABLES);
      uint256[6] memory _paddingWeights;
      {
        uint8[6] memory _widths = Tables.widths();
        for (uint256 _table = 0; _table < Lay.N_TABLES; ++_table) {
          _padding[_table] = new uint256[](_widths[_table]);
          _paddingWeights[_table] = P.paddingWeight(
            _zeta, h[_table], _s.head[Hd.ROWS + _table]
          );
        }
        bytes memory _words = Tables.KECCAK_PADDING;
        for (uint256 _index = 0; _index < Tables.OUTPUT_WORDS; ++_index) {
          uint256 _word;
          assembly ("memory-safe") {
            _word := shr(192, mload(add(add(_words, 32), shl(3, _index))))
          }
          _padding[Lay.OP_KECCAK][Tables.KECCAK_OUT + _index] = _word;
        }
      }
      uint256[3][2] memory _framework;
      {
        uint256 _memoryIndex = P.indexMle(_zeta, _logMemory);
        uint256 _bytecodeIndex = P.indexMle(_zeta, _logBytecode);

        /*
          Push seeds each array at count one; pull finalizes it with the
          committed final count and ends at the last pc.
        */
        _framework[0] = fingerprints(
          w, _read, 1, 1, 1, _memoryIndex, _bytecodeIndex
        );
        _framework[1] = fingerprints(
          w, _read, F.gpow((1 << _logBytecode) - 1), _read[2], _read[3],
          _memoryIndex, _bytecodeIndex
        );
      }
      uint256[] memory _one = new uint256[](1);
      _one[0] = 1;
      uint256 _pos = SLOTS + 1 + N_TREES;
      {
        uint256 _blocks =
          uint256(uint8(Tables.PUSH[0])) + uint8(Tables.PULL[0]) + uint8(
            Tables.COUNT[0]
          );
        _outOutput = new uint256[](_pos + _blocks);
      }
      for (uint256 k = 0; k <= SLOTS; ++k) {
        _outOutput[k] = w[k];
      }
      for (uint256 _side = 0; _side < N_TREES; ++_side) {
        bytes memory _blob =
          _side == 0 ? Tables.PUSH : _side == 1 ? Tables.PULL : Tables.COUNT;
        (uint256[] memory _offsets, ) = Lay.busSide(_blob, _side < 2, _s.head);
        uint256 _lead;

        // The leaves outside every block hold 1.
        uint256 _owed = _s.x[_side] ^ 1;
        if (_side < 2) {
          _lead = 3;
          uint256[3] memory _sizes = [uint256(0), _logMemory, _logBytecode];
          for (uint256 k = 0; k < 3; ++k) {
            uint256 _selector =
              P.eqAbove(_zeta, _zeta.length, _sizes[k], _offsets[k]);
            _owed ^= _selector ^ F.mul(_selector, _beta ^ _framework[_side][k]);
          }
        }

        /*
          A table's blocks stay symbolic, a form its sumcheck settles over its
          own columns. That form is summed over the padding rows too, whose
          leaves hold 1 instead: the difference is public.
        */
        uint256 _blocks = uint8(_blob[0]);
        uint256 _cursor = 1;
        for (uint256 b = 0; b < _blocks; ++b) {
          uint256 _owner = Lay.blockOwner(_blob, _cursor);
          uint256 _selector =
            P.eqAbove(_zeta, _zeta.length, h[_owner], _offsets[_lead + b]);
          _outOutput[_pos++] = _selector;
          uint256 _value;
          (_value, _cursor) = Lay.blockValue(
            _blob, _cursor, _padding[_owner], _side < 2 ? w : _one,
            _side < 2 ? _beta : 0
          );
          _owed ^= _selector ^ F.mul(
            F.mul(_selector, _paddingWeights[_owner]), _value ^ 1
          );
        }
        _outOutput[SLOTS + 1 + _side] = _owed;
      }
    }
    return _outOutput;
  }
}

