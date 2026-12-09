// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { StackedClaims, WrongStage } from "./Errors.sol";
import { F } from "./F.sol";
import { P } from "./P.sol";
import { State, Ph, Hd, Vl, Lay } from "./S.sol";
import { Stage } from "./Stage.sol";
import { T } from "./T.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title StageRing
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Stage 7 of `walk`, up to WHIR: the ring switch (`ring_switch.rs`), by which
  the 64 slice claims the Keccak reduction leaves become one claim on the
  committed column, then the stacked opening's batching (`lib.rs`,
  `verify_stacked_opening`): the powers of one challenge batch every claim's
  value into WHIR's target.

  It reads the 64 slices in `State.y` and the ring switch's point in
  `State.ring`, and appends the map's 64 Frobenius coefficients to it.

  @custom:date December 9th, 2026.
*/
contract StageRing is
  Stage {

  /// Phi's challenges come in two rows of this many: `f_p` then `g_b`.
  uint256 internal constant WIDTH = 8;

  /**
    One unit of the stage, by `_s.phase`: the ring switch's head, its map, or
    the stacked opening's batching. Reverts with `WrongStage` on any other
    phase.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function step (
    State memory _s,
    T.Tr memory _t,
    bytes calldata
  ) internal pure override {
    uint256 _phase = _s.phase;
    if (_phase == Ph.RING_HEAD) {
      head(_s, _t);
    } else if (_phase == Ph.RING_MAP) {
      map(_s);
    } else if (_phase == Ph.BATCH) {
      batch(_s, _t);
    } else {
      revert WrongStage(_phase);
    }
  }

  /**
    One grind covers the map's challenges and the stacked opening's batching
    challenge, drawn next.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function head (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    T.grind(_t, Tables.BATCH_GRINDING_BITS);
    _s.w = T.samples(_t, 2 * WIDTH);
    _s.phase = Ph.RING_MAP;
  }

  /**
    `value^(2^8)`.

    @param _value A field element.

    @return _ `_value^(2^8)`.
  */
  function frobenius8 (
    uint256 _value
  ) private pure returns (uint256) {
    unchecked {
      for (uint256 k = 0; k < WIDTH; ++k) {
        _value = F.sq(_value);
      }
      return _value;
    }
  }

  /**
    The map `Phi(v) = sum_p f_p Psi(v)^(2^(8p))`, `Psi(v) = sum_b g_b v^(2^b)`:
    its target `T = sum_i x^i Phi(s_i)` over the slices, and its coefficients as
    a Frobenius sum, `Phi(v) = sum_k c_k v^(2^k)` with `c_(8p+b) = f_p
    g_b^(2^(8p))`.

    @param _s The verifier's state, advanced in place.
  */
  function map (
    State memory _s
  ) private pure {
    unchecked {
      uint256[] memory w = _s.w;
      uint256 _variables = _s.ring.length;
      uint256[] memory _ring = new uint256[](_variables + 64);
      for (uint256 k = 0; k < _variables; ++k) {
        _ring[k] = _s.ring[k];
      }
      {
        uint256[] memory _powers = new uint256[](WIDTH);
        for (uint256 b = 0; b < WIDTH; ++b) {
          _powers[b] = w[WIDTH + b];
        }
        for (uint256 p = 0; p < WIDTH; ++p) {
          for (uint256 b = 0; b < WIDTH; ++b) {
            _ring[_variables + WIDTH * p + b] = F.mul(w[p], _powers[b]);
            _powers[b] = frobenius8(_powers[b]);
          }
        }
      }

      /*
        `T = sum_p f_p (sum_i z_p^i Psi(s_i))^(2^(8p))`, with `z_p = x^(2^(64 -
        8p))`, so each slice takes `Psi` alone.
      */
      uint256[] memory _images = new uint256[](64);
      for (uint256 i = 0; i < 64; ++i) {
        uint256 _power = _s.y[i];
        uint256 _psi;
        for (uint256 b = 0; b < WIDTH; ++b) {
          _psi ^= F.mul(w[WIDTH + b], _power);
          _power = F.sq(_power);
        }
        _images[i] = _psi;
      }
      uint256 _target;
      uint256 z = 2;
      for (uint256 p = WIDTH; p > 0; --p) {
        z = frobenius8(z);
        uint256 _value = P.polyEval(_images, 0, 64, z);
        for (uint256 k = 1; k < p; ++k) {
          _value = frobenius8(_value);
        }
        _target ^= F.mul(w[p - 1], _value);
      }
      _s.ring = _ring;
      _s.head[Hd.A] = _target;
      _s.w = new uint256[](0);
      _s.y = new uint256[](0);
      _s.phase = Ph.BATCH;
    }
  }

  /**
    The batching challenge, one verifier message with the map's under their one
    grind. The ring-switched claim leads the batch, every column claim follows,
    and the commitment's out-of-domain claim ends it.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function batch (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      bytes memory _columns = Tables.COLUMNS;
      uint256 _count = 2;
      for (uint256 k = 0; k < Vl.WORDS; ++k) {
        if (Lay.committed(_columns, Lay.claimColumn(k))) {
          ++_count;
        }
      }
      if (_count > Tables.MAX_STACKED_CLAIMS) {
        revert StackedClaims();
      }
      uint256 _gamma = T.sample(_t);
      uint256 _target = _s.head[Hd.A];
      uint256 _scale = _gamma;
      for (uint256 k = 0; k < Vl.WORDS; ++k) {
        if (!Lay.committed(_columns, Lay.claimColumn(k))) {
          continue;
        }
        _target ^= F.mul(_scale, _s.vals[k]);
        _scale = F.mul(_scale, _gamma);
      }
      _target ^= F.mul(_scale, _s.head[Hd.OOD_VALUE]);

      // The opening's shape, checked here as `verify_whir` checks it first.
      Lay.whirConfig(_s.oodz.length, _s.head[Hd.LOG_INV_RATE]);
      _s.head[Hd.GAMMA] = _gamma;
      _s.head[Hd.CLAIM] = _target;
      _s.vals = new uint256[](0);
      _s.alphas = new uint256[](0);
      _s.glue = new uint256[](0);
      _s.i = 0;
      _s.phase = Ph.W_FOLD;
    }
  }
}

