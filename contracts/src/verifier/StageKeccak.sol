// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { AnnouncedTableSizes, KeccakProduct, KeccakLayer, KeccakOpening, WrongStage } from
  "./Errors.sol";
import { F } from "./F.sol";
import { P } from "./P.sol";
import { State, Ph, Hd, Vl, Lay } from "./S.sol";
import { Stage } from "./Stage.sol";
import { T } from "./T.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title StageKeccak
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Stage 6 of `walk`: KECCAK validity, by GKR over the permutation's rounds
  (`keccak.rs`). A claim is a weighted sum of the bits of one state per segment:
  the weight of bit `j` of instance `i` of pack `y` in segment `m` is `eq(point,
  (y, m)) * weights[j] * mu[i]`.

  The claim's 1600 bit weights are never a table here (`factored.rs`, the
  verifier's feature `factored`). The first claim's are its output word
  weights: lane `l` weighs `words[l] * x^z`, and each window of a word past the
  lanes weighs that word's weight times `x^(to + z)` on its bits. Every later
  one's are the transpose of theta, rho and pi on `lanes[l] * eq(point, z)`,
  each lane a few rotations of the one kernel, scaled; the three things a layer
  asks of them follow from the 25 lane weights and the point.

  While it runs: `State.y` is empty under the first claim, and under a later one
  its 25 lane weights, the six coordinates of its point, and that point's kernel
  of 64 (`HELD` words); `State.x` is the claim's sixteen instance weights, its
  point (a pack index, then the segment), then the first claim's
  `OUTPUT_WORDS` word weights and the input words' `INPUT_WORDS` weights, which
  the first layer and the one opening read; `Hd.CLAIM` is its value; `Hd.B` is
  the segment challenge of the first claim, `Hd.C` the committed outputs'
  claimed sum and `Hd.D` the input words'. `State.i` counts the layers done, so
  the claim is the first one while it is zero. A layer takes three units.

  @custom:date December 9th, 2026.
*/
contract StageKeccak is
  Stage {

  /// The variables of an instance's place in its pack.
  uint256 internal constant PACK_BITS = 4;

  /// A pack's instances: sixteen consecutive steps, `2^PACK_BITS`.
  uint256 internal constant PACK = 16;

  /**
    The RMFE embedding's coefficients: sixteen bits embed in a binary polynomial
    of degree at most 23.
  */
  uint256 internal constant EMBED_BITS = 24;

  /**
    A product of two embeddings' coefficients, `2 * EMBED_BITS - 1`: the product
    polynomial's.
  */
  uint256 internal constant PRODUCT_BITS = 47;

  /// A Keccak state's lanes.
  uint256 internal constant LANES = 25;

  /**
    The variables of the cube a bit position embeds in, `z` low, then the lane.
  */
  uint256 internal constant LOCAL_BITS = 11;

  /// The variables of a lane's index.
  uint256 internal constant LANE_BITS = 5;

  /// `x^61`, the first power of `x` of absolute trace one (`POINT_OFFSET`).
  uint256 internal constant POINT_OFFSET = 1 << 61;

  /// `1 / y = 1 + y^2` (`Y_INV`).
  uint256 internal constant Y_INV = 1 | (1 << 128);

  /// A window of `Tables.OUTPUT_WINDOWS` or `Tables.INPUT_WINDOWS`: five bytes.
  uint256 internal constant WINDOW = 5;

  /// Keccak-f's rounds.
  uint256 internal constant ROUNDS = 24;

  /**
    A state is committed every `KECCAK_DEPTH` rounds: two segments, one
    variable.
  */
  uint256 internal constant SEGMENTS = ROUNDS / Tables.KECCAK_DEPTH;

  /// The variables of a segment's index.
  uint256 internal constant SEGMENT_BITS = 1;

  /// Where the claim's point starts in `State.x`.
  uint256 internal constant POINT = PACK;

  /// The variables of `z`, a bit's place in its lane.
  uint256 internal constant Z_BITS = 6;

  /**
    A later claim's weights in `State.y`: the lane weights, then the point from
    `HELD_POINT`, then its kernel from `HELD_KERNEL`.
  */
  uint256 internal constant HELD_POINT = LANES;

  /// Where a later claim's kernel of 64 starts in `State.y`.
  uint256 internal constant HELD_KERNEL = LANES + Z_BITS;

  /**
    A later claim's words in `State.y`: 25 lane weights, six point coordinates,
    64 kernel words.
  */
  uint256 internal constant HELD = LANES + Z_BITS + 64;

  /**
    One unit of the stage, by `_s.phase`: the first claim, a layer's three
    parts, the opening, the last claim's row, or the opening's check. Reverts
    with `WrongStage` on any other phase.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function step (
    State memory _s,
    T.Tr memory _t,
    bytes calldata
  ) internal pure override {
    uint256 _phase = _s.phase;
    if (_phase == Ph.K_HEAD) {
      head(_s, _t);
    } else if (_phase == Ph.K_PRODUCT) {
      product(_s, _t);
    } else if (_phase == Ph.K_SUMCHECK) {
      sumchecks(_s, _t);
    } else if (_phase == Ph.K_WEIGHTS) {
      weights(_s, _t);
    } else if (_phase == Ph.K_OPEN) {
      open(_s, _t);
    } else if (_phase == Ph.K_ROW) {
      row(_s);
    } else if (_phase == Ph.K_SLICES) {
      slices(_s, _t);
    } else {
      revert WrongStage(_phase);
    }
  }

  /**
    The variables of a pack's index: the table's log height less a pack's.

    @param _s The verifier's state, whose head holds the announced heights.

    @return _ `log2` of KECCAK's height, less `PACK_BITS`.
  */
  function packBits (
    State memory _s
  ) private pure returns (uint256) {
    // KECCAK's floor keeps it past a pack; were it not, the proof's announced sizes would be at fault.
    uint256 _height = Lay.heights(_s.head)[Lay.OP_KECCAK];
    if (_height < PACK_BITS) {
      revert AnnouncedTableSizes();
    }
    return _height - PACK_BITS;
  }

  /**
    Where the first claim's word weights start in `State.x`, after the point;
    the input words' weights follow them.

    @param _s The verifier's state, whose head holds the announced heights.

    @return _ The index of output word 0's weight.
  */
  function wordsAt (
    State memory _s
  ) private pure returns (uint256) {
    unchecked {
      return POINT + packBits(_s) + SEGMENT_BITS;
    }
  }

  /**
    The `index`th window of `windows`, its five bytes as one number: the word
    it belongs to in bits 32 on, its lane or slot of q_keccak in bits 24 on,
    its first bit there in bits 16 on, its length in bits 8 on, and the bit of
    the word its first bit lands on in bits 0 on.

    @param _windows `Tables.OUTPUT_WINDOWS` or `Tables.INPUT_WINDOWS`.
    @param _index The window's index.

    @return _ The window's five bytes, big-endian.
  */
  function window (
    bytes memory _windows,
    uint256 _index
  ) private pure returns (uint256) {
    uint256 _wordOutput;
    unchecked {
      uint256 _at = WINDOW * _index;
      assembly ("memory-safe") {
        _wordOutput := shr(216, mload(add(add(_windows, 32), _at)))
      }
    }
    return _wordOutput;
  }

  /**
    `sum_z values[from + z] x^(to + z)` over a window's bits.

    @param _values The values the window's bits index, by bit.
    @param _win The window (`window`).

    @return _ The window's run.
  */
  function run (
    uint256[] memory _values,
    uint256 _win
  ) private pure returns (uint256) {
    uint256 _runOutput;
    unchecked {
      uint256 _from = (_win >> 16) & 0xff;
      uint256 _len = (_win >> 8) & 0xff;
      uint256 _to = _win & 0xff;
      for (uint256 z = 0; z < _len; ++z) {
        _runOutput ^= F.mulK(_values[_from + z], 1 << (_to + z));
      }
    }
    return _runOutput;
  }

  /**
    Adds `scaled * x^(to + z)` to `rows[from + z]` over a window's bits.

    @param _rows The rows, by slice. Changed in place.
    @param _win The window (`window`).
    @param _scaled What the window's bits are scaled by.
  */
  function spread (
    uint256[] memory _rows,
    uint256 _win,
    uint256 _scaled
  ) private pure {
    unchecked {
      uint256 _from = (_win >> 16) & 0xff;
      uint256 _len = (_win >> 8) & 0xff;
      uint256 _to = _win & 0xff;
      for (uint256 z = 0; z < _len; ++z) {
        _rows[_from + z] ^= F.mulK(_scaled, 1 << (_to + z));
      }
    }
  }

  /**
    The first claim. The table's claims on its output words and its input words
    at its point are batched by an eq table over the word index (`lib.rs`,
    `keccak_claims`); the output words' then become a random combination of
    every segment's output. The last segment's output is the permutation's,
    which the table's columns claim; the others are committed.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function head (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _pack = packBits(_s);
      uint256 _words = POINT + _pack + SEGMENT_BITS;
      uint256[] memory _weights = P.eqKernel(
        T.samples(_t, Tables.KECCAK_WORD_BITS), 0, Tables.KECCAK_WORD_BITS
      );

      // The public input's, the words' and the segment's challenges.
      uint256 _segment = T.sample(_t);
      uint256[] memory x = new uint256[](
        _words + Tables.OUTPUT_WORDS + Tables.INPUT_WORDS
      );
      {
        uint256[] memory _mu = P.eqKernel(_s.tpoint, 0, PACK_BITS);
        for (uint256 i = 0; i < PACK; ++i) {
          x[i] = _mu[i];
        }
        for (uint256 k = 0; k < _pack; ++k) {
          x[POINT + k] = _s.tpoint[PACK_BITS + k];
        }
        x[POINT + _pack] = _segment;
      }
      uint256 _output;
      uint256 _input;
      {
        uint256 _base =
          Vl.TABLES + Tables.bases()[Lay.OP_KECCAK] - Tables.bases()[0];
        for (uint256 w = 0; w < Tables.OUTPUT_WORDS; ++w) {
          uint256 _weight = _weights[w];
          x[_words + w] = _weight;
          _output ^= F.mul(_weight, _s.vals[_base + Tables.KECCAK_OUT + w]);
        }
        for (uint256 v = 0; v < Tables.INPUT_WORDS; ++v) {
          uint256 _weight = _weights[Tables.KECCAK_INPUT_BASE + v];
          x[_words + Tables.OUTPUT_WORDS + v] = _weight;
          _input ^= F.mul(_weight, _s.vals[_base + Tables.KECCAK_INW + v]);
        }
      }

      // eq(segment, SEGMENTS - 1) is the challenge itself.
      uint256 _committed = T.scalar(_t);
      _s.head[Hd.CLAIM] = _committed ^ F.mul(_segment, _output);
      _s.head[Hd.B] = _segment;
      _s.head[Hd.C] = _committed;
      _s.head[Hd.D] = _input;
      _s.x = x;
      _s.y = new uint256[](0);
      _s.i = 0;
      _s.phase = Ph.K_PRODUCT;
    }
  }

  /**
    A layer, first part. The product polynomial, the claim's weighted sum of the
    packs' unprojected chi, must carry the claim. At a random point a pack is
    one field element, and the polynomial's value a sumcheck claim.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function product (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256[] memory x = _s.x;
      uint256[] memory _coefficients = T.scalars(_t, PRODUCT_BITS);
      {
        bytes memory _project = Tables.RMFE_PROJECT;
        uint256 _projected;
        uint256 _total;
        for (uint256 c = 0; c < PRODUCT_BITS; ++c) {
          uint256 _functional;
          for (uint256 i = 0; i < PACK; ++i) {
            if ((F.item(_project, i, 8) >> c) & 1 == 1) {
              _functional ^= x[i];
            }
          }
          _projected ^= F.mul(_functional, _coefficients[c]);
        }
        for (uint256 i = 0; i < PACK; ++i) {
          _total ^= x[i];
        }

        // iota flips known positions of lane 0 in every instance.
        uint256 _challenge = x[POINT + packBits(_s)];
        bytes memory _constants = Tables.KECCAK_RC;
        uint256 _iota;
        for (uint256 _segment = 0; _segment < SEGMENTS; ++_segment) {
          uint256 _constant_ =
            F.item(
              _constants, Tables.KECCAK_DEPTH * (_segment + 1) - _s.i - 1, 8
            );

          uint256 _flipped =
            _s.i == 0 ? firstConstantSum(x, wordsAt(_s), _constant_)
              : constantSum(_s.y, _constant_);
          _iota ^= F.mul(_segment == 0 ? 1 ^ _challenge : _challenge, _flipped);
        }
        if (_projected ^ F.mul(_iota, _total) != _s.head[Hd.CLAIM]) {
          revert KeccakProduct();
        }
      }

      /*
        The layer's point `s = (t^2 + t + x^61) / y` from its challenge `t`
        (`layer_point`): `1 / y = 1 + y^2`.
      */
      uint256 _point = T.sample(_t);
      _point = F.mul(F.sq(_point) ^ _point ^ POINT_OFFSET, Y_INV);
      {

        /*
          The instance weights of a claim made at the polynomial point: each
          unit vector's embedding there.
        */
        uint256[] memory _powers = new uint256[](EMBED_BITS);
        _powers[0] = 1;
        for (uint256 b = 1; b < EMBED_BITS; ++b) {
          _powers[b] = F.mul(_powers[b - 1], _point);
        }
        bytes memory _embed = Tables.RMFE_EMBED;
        for (uint256 i = 0; i < PACK; ++i) {
          uint256 _bits = F.item(_embed, i, 4);
          uint256 _weight;
          for (uint256 b = 0; b < EMBED_BITS; ++b) {
            if ((_bits >> b) & 1 == 1) {
              _weight ^= _powers[b];
            }
          }
          x[i] = _weight;
        }
      }
      _s.head[Hd.CLAIM] = P.polyEval(_coefficients, 0, PRODUCT_BITS, _point);
      _s.phase = Ph.K_SUMCHECK;
    }
  }

  /**
    A layer, second part: the sumcheck over the pack and the segment, then over
    the bit position, and the three evaluations it ends on.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function sumchecks (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _variables = packBits(_s) + SEGMENT_BITS;
      (uint256[] memory _point, uint256 _value) = T.sumcheckEq(
        _t, _s.head[Hd.CLAIM], 3, _s.x, POINT, _variables
      );
      for (uint256 k = 0; k < _variables; ++k) {
        _s.x[POINT + k] = _point[k];
      }
      uint256[] memory _local;
      (_local, _value) = T.sumcheck(_t, _value, 4, LOCAL_BITS);
      uint256[] memory w = new uint256[](LOCAL_BITS + 3);
      for (uint256 k = 0; k < LOCAL_BITS; ++k) {
        w[k] = _local[k];
      }
      for (uint256 k = 0; k < 3; ++k) {
        w[LOCAL_BITS + k] = T.scalar(_t);
      }
      _s.w = w;
      _s.head[Hd.CLAIM] = _value;
      _s.phase = Ph.K_WEIGHTS;
    }
  }

  /**
    A layer, third part: the evaluations against the sumcheck, `sum_j w[j]
    (kappa T[j] + (kappa + T[j + 1]) T[j + 2])` with the weights one more
    multilinear factor; then one claim on the state before chi, and on the
    round's input through the transpose of theta, rho and pi.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function weights (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256[] memory w = _s.w;

      /*
        Position `j = 64 lane + z` splits the point in two, so `eq(local, j) =
        eqZ[z] * eqLane[lane]`.
      */
      uint256[] memory _eqLane = P.eqKernel(w, Z_BITS, LANE_BITS);
      layerCheck(_s, _eqLane);

      /*
        `t[k] = sum_j eq[j] T[j + k]`. Position `j` is `k` columns along from
        the position `5 - k` columns along, which moves the lane and keeps `z`.
        The next claim is quadratic in beta.
      */
      uint256 _beta = T.sample(_t);

      /*
        The next claim's weights are the transpose of theta, rho and pi on
        `laneWeights[lane] * eqZ[z]`: `<w, L(a)> = <L^T(w), a>`. They are held
        as those lane weights, the point of `z` and its kernel.
      */
      uint256[] memory _lanes = laneWeights(_eqLane, _beta);
      uint256[] memory _eqZ = P.eqKernel(w, 0, Z_BITS);
      uint256[] memory y = new uint256[](HELD);
      for (uint256 _lane = 0; _lane < LANES; ++_lane) {
        y[_lane] = _lanes[_lane];
      }
      for (uint256 k = 0; k < Z_BITS; ++k) {
        y[HELD_POINT + k] = w[k];
      }
      for (uint256 z = 0; z < 64; ++z) {
        y[HELD_KERNEL + z] = _eqZ[z];
      }
      _s.y = y;
      _s.head[Hd.CLAIM] = w[LOCAL_BITS] ^ F.mul(
        _beta, w[LOCAL_BITS + 1] ^ F.mul(_beta, w[LOCAL_BITS + 2])
      );
      _s.w = new uint256[](0);
      _s.i += 1;
      _s.phase = _s.i == Tables.KECCAK_DEPTH ? Ph.K_OPEN : Ph.K_PRODUCT;
    }
  }

  /**
    Reverts with `KeccakLayer` unless `Hd.CLAIM` equals the claim's weights at
    the local point times chi at the three evaluations, `kappa T0 + (kappa + T1)
    T2`, `kappa` the sum of the instance weights.

    @param _s The verifier's state: the claim, its weights, and the layer's
      evaluations in `State.w`.
    @param _eqLane The kernel of the local point's lane variables.
  */
  function layerCheck (
    State memory _s,
    uint256[] memory _eqLane
  ) private pure {
    unchecked {
      uint256 _kappa;
      for (uint256 i = 0; i < PACK; ++i) {
        _kappa ^= _s.x[i];
      }

      // The claim's weights at the local point.
      uint256 _atLocal =
        _s.i == 0 ? firstAtLocalPoint(_s.x, wordsAt(_s), _s.w, _eqLane)
          : atLocalPoint(_s.y, _s.w, _eqLane);
      uint256 _t0 = _s.w[LOCAL_BITS];
      uint256 _inner =
        F.mul(_kappa, _t0) ^ F.mul(
          _kappa ^ _s.w[LOCAL_BITS + 1], _s.w[LOCAL_BITS + 2]
        );
      if (F.mul(_atLocal, _inner) != _s.head[Hd.CLAIM]) {
        revert KeccakLayer();
      }
    }
  }

  /**
    The first claim's weights at the local point, `sum_{lane, z} eqLane[lane] *
    eqZ[z] * weight[lane][z]`. The lanes give their weights' dot with `eqLane`
    times `sum_z eqZ[z] x^z`, the extension of the powers of x; a window gives
    its word's weight times its lane's `eqLane` times `sum_z eqZ[from + z]
    x^(to + z)`.

    @param _x `State.x`, the word weights from `words`.
    @param _words Where the word weights start in `x`.
    @param _w The local point; `z`'s are its first six words.
    @param _eqLane The kernel of the local point's lane variables.

    @return _ The claim's weights at the local point.
  */
  function firstAtLocalPoint (
    uint256[] memory _x,
    uint256 _words,
    uint256[] memory _w,
    uint256[] memory _eqLane
  ) private pure returns (uint256) {
    uint256 _sumOutput;
    unchecked {
      _sumOutput = F.mul(
        P.dot(_eqLane, 0, _x, _words, LANES), P.indexMle(_w, Z_BITS)
      );
      uint256[] memory _eqZ = P.eqKernel(_w, 0, Z_BITS);
      bytes memory _windows = Tables.OUTPUT_WINDOWS;
      uint256 n = _windows.length / WINDOW;
      for (uint256 k = 0; k < n; ++k) {
        uint256 _win = window(_windows, k);
        _sumOutput ^= F.mul(
          F.mul(_x[_words + (_win >> 32)], _eqLane[(_win >> 24) & 0xff]),
          run(_eqZ, _win)
        );
      }
    }
    return _sumOutput;
  }

  /**
    The sum of lane 0's weights over the bits of `constant_`, under the first
    claim: lane 0 weighs `x^z` times its word weight, and the sum of `x^z` over
    the constant's bits is the constant, read as an element of K. A window on
    lane 0 adds its word's weight times the constant's run of bits it covers,
    moved to where they land.

    @param _x `State.x`, the word weights from `words`.
    @param _words Where the word weights start in `x`.
    @param _constant_ A round constant.

    @return _ The weight on the positions iota flips.
  */
  function firstConstantSum (
    uint256[] memory _x,
    uint256 _words,
    uint256 _constant_
  ) private pure returns (uint256) {
    uint256 _sumOutput;
    unchecked {
      _sumOutput = F.mulK(_x[_words], _constant_);
      bytes memory _windows = Tables.OUTPUT_WINDOWS;
      uint256 n = _windows.length / WINDOW;
      for (uint256 k = 0; k < n; ++k) {
        uint256 _win = window(_windows, k);
        if ((_win >> 24) & 0xff != 0) {
          continue;
        }
        uint256 _bits = (_constant_ >> ((_win >> 16) & 0xff)) & (
          (1 << ((_win >> 8) & 0xff)) - 1
        );
        _sumOutput ^= F.mulK(
          _x[_words + (_win >> 32)], (_bits << (_win & 0xff)) & F.M64
        );
      }
    }
    return _sumOutput;
  }

  /**
    The 25 lane weights of the claim `t[0] + beta t[1] + beta^2 t[2]` on the
    state before chi: lane `l` weighs `eqLane[l]`, plus beta times the `eqLane`
    of the lane four columns along in its row, plus beta^2 times that of the
    lane three columns along.

    @param _eqLane The kernel of the local point's lane variables.
    @param _beta The challenge that batches `t[0]`, `t[1]` and `t[2]`.

    @return _ The lane weights.
  */
  function laneWeights (
    uint256[] memory _eqLane,
    uint256 _beta
  ) private pure returns (uint256[] memory) {
    uint256[] memory _outOutput;
    unchecked {
      _outOutput = new uint256[](LANES);
      for (uint256 _lane = 0; _lane < LANES; ++_lane) {
        uint256 _row_ = 5 * (_lane / 5);
        uint256 _four = _eqLane[(_lane % 5 + 4) % 5 + _row_];
        uint256 _three = _eqLane[(_lane % 5 + 3) % 5 + _row_];
        _outOutput[_lane] = _eqLane[_lane] ^ F.mul(
          _beta, _four ^ F.mul(_beta, _three)
        );
      }
    }
    return _outOutput;
  }

  /**
    `c[k] = sum_z eq(fresh, z) * eq(held, (z + k) mod 64)` for every rotation
    `k`, `fresh` the local point in `w[0..6]` and `held` the claim's in `y`.
    Adding `k` to `z` is a carry chain over the six bits, low bit first. With
    `k`'s low bits fixed, `a` sums the terms whose chain carries nothing into
    the next bit and `b` those that carry one. At a bit, `e` weighs a `z` bit
    equal to the sum's bit, `p` a `z` bit of 0 under a sum bit of 1, and `q` a
    `z` bit of 1 under a sum bit of 0. The carry out of the last bit is dropped:
    the rotation.

    @param _w The local point; `fresh` is its first six words.
    @param _y The held claim's words; `held` starts at `HELD_POINT`.

    @return _ `c[0..64]`, by rotation.
  */
  function correlations (
    uint256[] memory _w,
    uint256[] memory _y
  ) private pure returns (uint256[] memory) {
    uint256[] memory _aOutput;
    unchecked {
      _aOutput = new uint256[](64);
      uint256[] memory b = new uint256[](64);
      _aOutput[0] = 1;
      for (uint256 _bit = 0; _bit < Z_BITS; ++_bit) {
        uint256 _fresh = _w[_bit];
        uint256 _held = _y[HELD_POINT + _bit];
        uint256 _both = F.mul(_fresh, _held);
        uint256 e = 1 ^ _fresh ^ _held;
        uint256 _half = 1 << _bit;
        if (_bit + 1 < Z_BITS) {
          uint256 p = _held ^ _both;
          uint256 q = _fresh ^ _both;
          for (uint256 k = 0; k < _half; ++k) {
            uint256 _ak = _aOutput[k];
            uint256 _bk = b[k];

            /*
              `k`'s bit 0: no carry stays none, a carry stays one only under a
              `z` bit of 1.
            */
            _aOutput[k] = F.mul(_ak, e) ^ F.mul(_bk, p);
            b[k] = F.mul(_bk, q);

            /*
              `k`'s bit 1: no carry becomes one under a `z` bit of 1, a carry
              stays one.
            */
            _aOutput[_half + k] = F.mul(_ak, p);
            b[_half + k] = F.mul(_ak, q) ^ F.mul(_bk, e);
          }
        } else {

          /*
            The last bit: both carries out count, so `p` and `q` meet as their
            sum.
          */
          uint256 _unequal = _fresh ^ _held;
          for (uint256 k = 0; k < _half; ++k) {
            uint256 _ak = _aOutput[k];
            uint256 _bk = b[k];
            _aOutput[k] = F.mul(_ak, e) ^ F.mul(_bk, _unequal);
            _aOutput[_half + k] = F.mul(_ak, _unequal) ^ F.mul(_bk, e);
          }
        }
      }
    }
    return _aOutput;
  }

  /**
    A later claim's weights at the local point. A lane of the transpose is its
    own rotation of the kernel, the column one along, and the column four along
    a bit on; against `eqZ` a rotation is one of `correlations`.

    @param _y The claim's held words.
    @param _w The local point.
    @param _eqLane The kernel of the local point's lane variables.

    @return _ The claim's weights at the local point.
  */
  function atLocalPoint (
    uint256[] memory _y,
    uint256[] memory _w,
    uint256[] memory _eqLane
  ) private pure returns (uint256) {
    uint256 _atLocalOutput;
    unchecked {
      uint256[] memory c = correlations(_w, _y);
      bytes memory _pi = Tables.KECCAK_PI;
      bytes memory _rho = Tables.KECCAK_RHO;
      uint256[] memory _own = new uint256[](LANES);
      uint256[] memory _column = new uint256[](5);
      uint256[] memory _columnOn = new uint256[](5);
      for (uint256 _lane = 0; _lane < LANES; ++_lane) {
        uint256 _weight = _y[uint8(_pi[_lane])];
        uint256 _rotation = uint8(_rho[_lane]);
        uint256 _value = F.mul(_weight, c[_rotation]);
        _own[_lane] = _value;
        _column[_lane % 5] ^= _value;
        _columnOn[_lane % 5] ^= F.mul(_weight, c[(_rotation + 1) & 63]);
      }
      for (uint256 _lane = 0; _lane < LANES; ++_lane) {
        _atLocalOutput ^= F.mul(
          _eqLane[_lane],
          _own[_lane] ^ _column[(_lane % 5 + 1) % 5] ^ _columnOn[
            (_lane % 5 + 4) % 5
          ]
        );
      }
    }
    return _atLocalOutput;
  }

  /**
    The sum of lane 0's weights over the bits of `constant_`, under a later
    claim: what iota's flips of a round constant weigh. Lane 0 of the transpose
    is its own rotation, the column one along, and the column four along a bit
    on.

    @param _y The claim's held words.
    @param _constant_ A round constant; its set bits are the positions iota
      flips.

    @return _ The weight on those positions.
  */
  function constantSum (
    uint256[] memory _y,
    uint256 _constant_
  ) private pure returns (uint256) {
    uint256 _sumOutput;
    unchecked {
      bytes memory _pi = Tables.KECCAK_PI;
      bytes memory _rho = Tables.KECCAK_RHO;
      for (uint256 _lane = 0; _lane < LANES; ++_lane) {
        uint256 _along = _lane % 5;
        if (_lane != 0 && _along != 1 && _along != 4) {
          continue;
        }
        uint256 _rotation = uint8(_rho[_lane]) + (_along == 4 ? 1 : 0);
        uint256 _bits;
        for (uint256 z = 0; z < 64; ++z) {
          if ((_constant_ >> z) & 1 == 1) {
            _bits ^= _y[HELD_KERNEL + ((z + _rotation) & 63)];
          }
        }
        _sumOutput ^= F.mul(_y[uint8(_pi[_lane])], _bits);
      }
    }
    return _sumOutput;
  }

  /**
    The one opening (`keccak.rs`, the end of `verify_keccak`). Three claims on
    q_keccak: the inputs' the layers leave, and at the table's point the
    committed outputs' and the input words'. Batched by the powers of gamma:
    one sumcheck over the step then the slot, then the 64 slices there. The
    sumcheck's point is the ring switch's.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function open (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _gamma = T.sample(_t);
      uint256 _value = _s.head[Hd.CLAIM] ^ F.mul(
        _gamma, _s.head[Hd.C] ^ F.mul(_gamma, _s.head[Hd.D])
      );
      (uint256[] memory _at, uint256 _claim) = T.sumcheck(
        _t, _value, 3, PACK_BITS + packBits(_s) + Lay.SLOT_BITS
      );
      _s.w = T.scalars(_t, 64);
      _s.ring = _at;
      _s.head[Hd.A] = _gamma;
      _s.head[Hd.CLAIM] = _claim;
      _s.phase = Ph.K_ROW;
    }
  }

  /**
    The weight the last claim puts on each of q_keccak's 64 slices at the
    opening's slot point: segment `m` holds lane `l` of the state it starts from
    at slot `25 m + l`, so `row[z] = sum_lane scale[lane] * weight[lane][z]`. A
    lane's rotation of the kernel is read by its own lane and, through its
    column's sum, by the lanes of the column before; the same rotation a bit on,
    by the lanes of the column after. Rotations that meet share a sweep of the
    kernel, and one that no lane has is skipped.

    @param _s The verifier's state, advanced in place.
  */
  function row (
    State memory _s
  ) private pure {
    unchecked {
      uint256[] memory y = _s.y;
      uint256[] memory _byRotation = new uint256[](64);
      {
        uint256 _pack = packBits(_s);
        uint256 _challenge = _s.x[POINT + _pack];
        uint256[] memory _slots =
          P.eqKernel(_s.ring, PACK_BITS + _pack, Lay.SLOT_BITS);
        uint256[] memory _scale = new uint256[](LANES);
        uint256[] memory _column = new uint256[](5);
        for (uint256 _lane = 0; _lane < LANES; ++_lane) {
          uint256 _value =
            F.mul(1 ^ _challenge, _slots[_lane]) ^ F.mul(
              _challenge, _slots[LANES + _lane]
            );
          _scale[_lane] = _value;
          _column[_lane % 5] ^= _value;
        }
        bytes memory _pi = Tables.KECCAK_PI;
        bytes memory _rho = Tables.KECCAK_RHO;
        for (uint256 _lane = 0; _lane < LANES; ++_lane) {
          uint256 _weight = y[uint8(_pi[_lane])];
          uint256 _rotation = uint8(_rho[_lane]);
          _byRotation[_rotation] ^= F.mul(
            _weight, _scale[_lane] ^ _column[(_lane % 5 + 4) % 5]
          );
          _byRotation[(_rotation + 1) & 63] ^= F.mul(
            _weight, _column[(_lane % 5 + 1) % 5]
          );
        }
      }
      uint256[] memory _out = new uint256[](64);
      for (uint256 _rotation = 0; _rotation < 64; ++_rotation) {
        uint256 _weight = _byRotation[_rotation];
        if (_weight == 0) {
          continue;
        }
        for (uint256 z = 0; z < 64; ++z) {
          _out[z] ^= F.mul(_weight, y[HELD_KERNEL + ((z + _rotation) & 63)]);
        }
      }
      _s.y = _out;
      _s.phase = Ph.K_SLICES;
    }
  }

  /**
    The opening's check: the slices against the batch's weight on each, `sum_z
    (onInputs * inputs[z] + onInstance * gamma * (committed[z] + gamma *
    words[z])) * slice[z]`. `onInputs` is the last claim's instance weights and
    pack point at the opening's step, `onInstance` eq of the table's point and
    that step. The committed row is the first claim's on segment 0's output, at
    slot `25 + lane`; the words row the input words' on their slots.

    @param _s The verifier's state, advanced in place.
  */
  function slices (
    State memory _s,
    T.Tr memory
  ) private pure {
    unchecked {
      uint256 _pack = packBits(_s);
      uint256 _steps = PACK_BITS + _pack;
      uint256[] memory x = _s.x;
      uint256[] memory _at = _s.ring;
      uint256[] memory _slots = P.eqKernel(_at, _steps, Lay.SLOT_BITS);
      uint256 _gamma = _s.head[Hd.A];
      uint256 _onInputs;
      {
        uint256[] memory _mu = new uint256[](PACK);
        for (uint256 i = 0; i < PACK; ++i) {
          _mu[i] = x[i];
        }
        _onInputs = F.mul(
          P.mlEval(_mu, _at, 0, PACK_BITS),
          P.eqEval(x, POINT, _at, PACK_BITS, _pack)
        );
      }
      uint256 _onInstance = P.eqEval(_s.tpoint, 0, _at, 0, _steps);

      /*
        The committed and the words rows as one, `committed + gamma * words`:
        every window adds a scaled power of x to the slice its bit is on.
      */
      uint256[] memory _rows = new uint256[](64);
      uint256 _words = POINT + _pack + SEGMENT_BITS;
      {
        uint256 _segment = 1 ^ _s.head[Hd.B];
        uint256[] memory _scale = new uint256[](LANES);
        uint256 _sum;
        for (uint256 _lane = 0; _lane < LANES; ++_lane) {
          _scale[_lane] = F.mul(_segment, _slots[LANES + _lane]);
          _sum ^= F.mul(_scale[_lane], x[_words + _lane]);
        }
        for (uint256 z = 0; z < 64; ++z) {
          _rows[z] = F.mulK(_sum, 1 << z);
        }
        bytes memory _windows = Tables.OUTPUT_WINDOWS;
        uint256 n = _windows.length / WINDOW;
        for (uint256 k = 0; k < n; ++k) {
          uint256 _win = window(_windows, k);
          spread(
            _rows, _win,
            F.mul(x[_words + (_win >> 32)], _scale[(_win >> 24) & 0xff])
          );
        }
      }
      {
        uint256 _inputs = _words + Tables.OUTPUT_WORDS;
        bytes memory _windows = Tables.INPUT_WINDOWS;
        uint256 n = _windows.length / WINDOW;
        for (uint256 k = 0; k < n; ++k) {
          uint256 _win = window(_windows, k);
          spread(
            _rows, _win,
            F.mul(
              _gamma,
              F.mul(x[_inputs + (_win >> 32)], _slots[(_win >> 24) & 0xff])
            )
          );
        }
      }
      uint256[] memory _read = _s.w;
      uint256 _total =
        F.mul(_onInputs, P.dot(_s.y, 0, _read, 0, 64)) ^ F.mul(
          F.mul(_onInstance, _gamma), P.dot(_rows, 0, _read, 0, 64)
        );
      if (_total != _s.head[Hd.CLAIM]) {
        revert KeccakOpening();
      }
      _s.y = _read;
      _s.w = new uint256[](0);
      _s.x = new uint256[](0);
      _s.i = 0;
      _s.phase = Ph.RING_HEAD;
    }
  }
}
