// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { TableSumcheckTerminal, WrongStage } from "./Errors.sol";
import { F } from "./F.sol";
import { P } from "./P.sol";
import { State, Ph, Hd, Vl, Lay } from "./S.sol";
import { Stage } from "./Stage.sol";
import { T } from "./T.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title StageTables
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Stages 4 and 5 of `walk`: the batched table sumcheck at the bus point
  (`bus.rs`, `table_sumcheck`), a table's row of evaluations a unit, then the
  public input's two claims.

  It reads `State.w` as the bus stage left it. While it runs, `State.x` holds
  the six tables' weights and the terminal's running sum, and `Hd.A` the
  batching challenge xi.

  @custom:date December 9th, 2026.
*/
contract StageTables is
  Stage {

  /// The bus's trees: push, pull and count.
  uint256 internal constant N_TREES = 3;

  /**
    A bus tuple's slots, `2^BUS_BITS`: `State.w` holds their sixteen weights,
    then beta at index `SLOTS`, then what the tables owe each tree.
  */
  uint256 internal constant SLOTS = 16;

  /// JUMP's table index, `OP_JUMP` in `layout.rs`.
  uint256 internal constant OP_JUMP = 4;

  /// JUMP's two constraints read its columns `v_cond`, `w` and `b`.
  uint256 internal constant JUMP_COND = 5;

  /// JUMP's column `w`, the condition's claimed inverse.
  uint256 internal constant JUMP_INVERSE = 12;

  /// JUMP's column `b`, the flag that the condition is nonzero.
  uint256 internal constant JUMP_FLAG = 13;

  /**
    Constraints over all six tables: JUMP's two. A table takes a disjoint range
    of xi powers for its constraints, then every table shares one power per bus
    tree.
  */
  uint256 internal constant N_CONSTRAINTS = 2;

  /**
    One unit of the stage, by `_s.phase`: the sumcheck's head, or one table's
    row. Reverts with `WrongStage` on any other phase.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function step (
    State memory _s,
    T.Tr memory _t,
    bytes calldata
  ) internal pure override {
    uint256 _phase = _s.phase;
    if (_phase == Ph.TABLE_HEAD) {
      head(_s, _t);
    } else if (_phase == Ph.TABLE_ROW) {
      row(_s, _t);
    } else {
      revert WrongStage(_phase);
    }
  }

  /**
    The batching challenge, then the sumcheck's rounds, back-loaded: its point
    is the challenges reversed.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function head (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256[6] memory h = Lay.heights(_s.head);
      T.grind(_t, T.grindingBits(N_CONSTRAINTS + N_TREES - 1));
      uint256 _xi = T.sample(_t);
      uint256 _target;
      {
        uint256 _power = F.mul(_xi, _xi);
        for (uint256 _tree = 0; _tree < N_TREES; ++_tree) {
          _target ^= F.mul(_power, _s.w[SLOTS + 1 + _tree]);
          _power = F.mul(_power, _xi);
        }
      }
      uint256 _rounds;
      for (uint256 _table = 0; _table < Lay.N_TABLES; ++_table) {
        if (h[_table] > _rounds) {
          _rounds = h[_table];
        }
      }
      (uint256[] memory _challenges, uint256 _claim) = T.sumcheck(
        _t, _target, 4, _rounds
      );
      uint256[] memory _point = new uint256[](_rounds);
      uint256[] memory _weights = new uint256[](Lay.N_TABLES + 1);
      for (uint256 _table = 0; _table < Lay.N_TABLES; ++_table) {
        _weights[_table] = 1;
      }
      for (uint256 _variable = 0; _variable < _rounds; ++_variable) {
        uint256 _challenge = _challenges[_rounds - 1 - _variable];
        _point[_variable] = _challenge;
        uint256 _equality = 1 ^ _s.zeta[_variable] ^ _challenge;
        for (uint256 _table = 0; _table < Lay.N_TABLES; ++_table) {
          _weights[_table] = F.mul(
            _weights[_table], h[_table] > _variable ? _equality : _challenge
          );
        }
      }
      _s.tpoint = _point;
      _s.x = _weights;
      _s.head[Hd.CLAIM] = _claim;
      _s.head[Hd.A] = _xi;
      _s.i = 0;
      _s.phase = Ph.TABLE_ROW;
    }
  }

  /**
    One table's columns at its point: its share of the terminal. After the last
    table, the terminal check, then 5] the public input, each memory limb's
    claim its public line at a challenge.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function row (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _table = _s.i;
      uint256 _xi = _s.head[Hd.A];
      uint256[] memory _evaluations = T.scalars(_t, Tables.widths()[_table]);
      {
        uint256 _base = Vl.TABLES + Tables.bases()[_table] - Tables.bases()[0];
        for (uint256 k = 0; k < _evaluations.length; ++k) {
          _s.vals[_base + k] = _evaluations[k];
        }
      }
      uint256 _summand;
      if (_table == OP_JUMP) {
        uint256 _condition = _evaluations[JUMP_COND];
        uint256 _flag = _evaluations[JUMP_FLAG];
        _summand = _flag ^ F.mul(_condition, _evaluations[JUMP_INVERSE]) ^ F.mul
        (
          _xi, F.mul(_condition, _flag ^ 1)
        );
      }
      uint256 _power = F.mul(_xi, _xi);
      uint256 _selector = SLOTS + 1 + N_TREES;
      uint256[] memory _one = new uint256[](1);
      _one[0] = 1;
      for (uint256 _side = 0; _side < N_TREES; ++_side) {
        bytes memory _blob =
          _side == 0 ? Tables.PUSH : _side == 1 ? Tables.PULL : Tables.COUNT;
        uint256 _blocks = uint8(_blob[0]);
        uint256 _cursor = 1;
        uint256 _form;
        for (uint256 b = 0; b < _blocks; ++b) {
          if (Lay.blockOwner(_blob, _cursor) == _table) {
            uint256 _value;
            (_value, _cursor) = Lay.blockValue(
              _blob, _cursor, _evaluations, _side < 2 ? _s.w : _one,
              _side < 2 ? _s.w[SLOTS] : 0
            );
            _form ^= F.mul(_s.w[_selector + b], _value);
          } else {
            _cursor = Lay.blockSkip(_blob, _cursor);
          }
        }
        _selector += _blocks;
        _summand ^= F.mul(_power, _form);
        _power = F.mul(_power, _xi);
      }
      _s.x[Lay.N_TABLES] ^= F.mul(_s.x[_table], _summand);
      _s.i = _table + 1;
      if (_table + 1 < Lay.N_TABLES) {
        return;
      }
      if (_s.x[Lay.N_TABLES] != _s.head[Hd.CLAIM]) {
        revert TableSumcheckTerminal();
      }

      /*
        A line: numerator one, no grind. The public input's halves are its two
        cells; limb `k` of the first is the line's value at 0, of the second its
        value at 1.
      */
      uint256 _challenge = T.sample(_t);
      (uint256 _first, uint256 _second) = F.halves(
        bytes32(_s.head[Hd.PUBLIC_INPUT])
      );
      for (uint256 _limb = 0; _limb < 2; ++_limb) {
        uint256 _low = (_first >> (64 * _limb)) & F.M64;
        uint256 _high = (_second >> (64 * _limb)) & F.M64;
        _s.vals[Vl.PUBLIC + _limb] = _low ^ F.mulK(_challenge, _low ^ _high);
      }
      _s.head[Hd.PUBLIC_CHALLENGE] = _challenge;
      _s.w = new uint256[](0);
      _s.x = new uint256[](0);
      _s.i = 0;
      _s.phase = Ph.K_HEAD;
    }
  }
}

