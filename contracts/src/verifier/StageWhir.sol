// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { MerkleRootMismatch, WhirFinalQuery, WrongStage } from "./Errors.sol";
import { F } from "./F.sol";
import { P } from "./P.sol";
import { State, Ph, Hd, Lay } from "./S.sol";
import { Stage } from "./Stage.sol";
import { T } from "./T.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title StageWhir
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  WHIR's levels (`whir.rs`, `verify_whir`), down to the final level's queries. A
  level is: its fold rounds; its head, everything up to the query positions; its
  opened rows, one a unit, in ascending position; the Merkle climb from the
  rows' leaves to the root.

  The Rust verifier opens a level's Merkle paths in one call and then folds each
  query's row. Here a row is hashed and folded as it is read, since no
  transaction could hold a level, and the climb comes after: the proof bytes are
  read in the same order, the same values are computed, and a check that Rust
  makes after the root check is held back until the root has been checked.

  While a level runs: `State.w` is its rounds' betas (the alphas end
  `State.alphas`); `State.x` is the folded lane's high part, or the whole of it
  at the final level; `State.y` is the distinct query positions, ascending, then
  the hash of each one's leaf; `Hd.D` is the level's shape (`Shape`); `Hd.A` is
  the batched query sum, or at the final level whether a query failed; `Hd.B` is
  lambda and `Hd.C` the next level's root.

  A non-final level appends a record to `State.glue`, which the terminal reads:
  lambda, the level's message variables `mu`, its distinct query count, its
  out-of-domain point (`mu` words), then per distinct position the position and
  the sum of its queries' powers of lambda.

  @custom:date December 9th, 2026.
*/
contract StageWhir is
  Stage {

  /**
    A level's shape, as `Hd.D` packs it.

    @param mu the variables left after the level's folds
    @param depth the Merkle tree's height, the log of the level's domain
    @param fold the level's fold rounds
    @param last whether the level is the final one, whose folded lane the proof
      sends whole
    @param rowWords the words of a leaf the proof carries
    @param leafWords the words of a leaf
    @param queries the distinct query positions
  */
  struct Shape {
    uint256 mu;
    uint256 depth;
    uint256 fold;
    bool last;
    uint256 rowWords;
    uint256 leafWords;
    uint256 queries;
  }

  /**
    Packs a shape into one word for `Hd.D`: `mu`, `depth`, `fold` and `last` a
    byte each, `rowWords` and `leafWords` two bytes each, `queries` above bit
    64.

    @param _shape The level's shape.

    @return _ The packed word.
  */
  function pack (
    Shape memory _shape
  ) private pure returns (uint256) {
    return _shape.mu | (_shape.depth << 8) | (_shape.fold << 16) | (
      uint256(_shape.last ? 1 : 0) << 24
    ) | (_shape.rowWords << 32) | (_shape.leafWords << 48) | (
      _shape.queries << 64
    );
  }

  /**
    The shape `pack` packed into `_word`.

    @param _word A packed shape, as `Hd.D` holds it.

    @return _ The shape.
  */
  function unpack (
    uint256 _word
  ) private pure returns (Shape memory) {
    Shape memory _shapeOutput;
    _shapeOutput.mu = _word & 0xff;
    _shapeOutput.depth = (_word >> 8) & 0xff;
    _shapeOutput.fold = (_word >> 16) & 0xff;
    _shapeOutput.last = (_word >> 24) & 0xff != 0;
    _shapeOutput.rowWords = (_word >> 32) & 0xffff;
    _shapeOutput.leafWords = (_word >> 48) & 0xffff;
    _shapeOutput.queries = _word >> 64;
    return _shapeOutput;
  }

  /**
    One unit of the stage, by `_s.phase`: a level's folds, its head, one opened
    row, or its Merkle climb. Reverts with `WrongStage` on any other phase.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function step (
    State memory _s,
    T.Tr memory _t,
    bytes calldata
  ) internal pure override {
    uint256 _phase = _s.phase;
    if (_phase == Ph.W_FOLD) {
      fold(_s, _t);
    } else if (_phase == Ph.W_HEAD) {
      head(_s, _t);
    } else if (_phase == Ph.W_ROW) {
      row(_s, _t);
    } else if (_phase == Ph.W_CLIMB) {
      climb(_s, _t);
    } else {
      revert WrongStage(_phase);
    }
  }

  /**
    A level's fold rounds: the lanes fold by the affine combiner `G + (alpha +
    beta X) F`, the claim carried by four scalars a round.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function fold (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256[] memory _levels =
        Lay.whirConfig(_s.oodz.length, _s.head[Hd.LOG_INV_RATE]);
      uint256 _rounds = _levels[_s.i] & 0xff;
      uint256 _before = _s.alphas.length;
      uint256[] memory _alphas = new uint256[](_before + _rounds);
      for (uint256 k = 0; k < _before; ++k) {
        _alphas[k] = _s.alphas[k];
      }
      uint256[] memory _betas = new uint256[](_rounds);
      uint256 _claim = _s.head[Hd.CLAIM];
      for (uint256 _round = 0; _round < _rounds; ++_round) {
        uint256 _u0 = T.scalar(_t);
        uint256 w = T.scalar(_t);
        uint256 _c0 = T.scalar(_t);
        uint256 _c1 = T.scalar(_t);
        T.grind(_t, Tables.FOLD_GRINDING_BITS);
        uint256 _alpha = T.sample(_t);
        uint256 _beta = T.sample(_t);
        _claim = _u0 ^ F.mul(_beta, _c0) ^ F.mul(
          _alpha, _u0 ^ _claim ^ F.mul(_alpha, w) ^ F.mul(_beta, _c0 ^ _c1)
        );
        _alphas[_before + _round] = _alpha;
        _betas[_round] = _beta;
      }
      _s.alphas = _alphas;
      _s.w = _betas;
      _s.head[Hd.CLAIM] = _claim;
      _s.phase = Ph.W_HEAD;
    }
  }

  /**
    `count` positions in a domain of `2^depth`, as many to a challenge as fit in
    its 128 bits.

    @param _t The transcript the challenges are drawn from.
    @param _depth The log of the domain's size, the bits a position takes.
    @param _count The positions to draw.

    @return _ The positions, in the order drawn.
  */
  function sampleQueries (
    T.Tr memory _t,
    uint256 _depth,
    uint256 _count
  ) private pure returns (uint256[] memory) {
    uint256[] memory _outOutput;
    unchecked {
      uint256 _perWord = 128 / _depth;
      uint256 _mask = (1 << _depth) - 1;
      _outOutput = new uint256[](_count);
      uint256 _filled;
      while (_filled < _count) {
        uint256 _word = T.sample(_t);
        for (uint256 _chunk = 0; _chunk < _perWord && _filled < _count; ++_chunk) {
          _outOutput[_filled++] = (_word >> (_chunk * _depth)) & _mask;
        }
      }
    }
    return _outOutput;
  }

  /**
    Ascending, in place.

    @param _a The array to sort.
    @param _lo The first index of the range sorted.
    @param _hi The index one past the range sorted.
  */
  function sort (
    uint256[] memory _a,
    uint256 _lo,
    uint256 _hi
  ) private pure {
    unchecked {

      // An insertion sort below a dozen entries, a heapsort above: no recursion, so no depth a proof could reach.
      if (_hi - _lo < 12) {
        for (uint256 i = _lo + 1; i < _hi; ++i) {
          uint256 _key = _a[i];
          uint256 j = i;
          while (j > _lo && _a[j - 1] > _key) {
            _a[j] = _a[j - 1];
            --j;
          }
          _a[j] = _key;
        }
        return;
      }
      uint256 _n = _hi - _lo;
      for (uint256 _start = _n / 2; _start > 0;) {
        --_start;
        sift(_a, _lo, _start, _n);
      }
      for (uint256 _end = _n - 1; _end > 0; --_end) {
        (_a[_lo], _a[_lo + _end]) = (_a[_lo + _end], _a[_lo]);
        sift(_a, _lo, 0, _end);
      }
    }
  }

  /**
    Restore the max-heap below `root` in the heap of `n` entries from `lo`.

    @param _a The array.
    @param _lo The heap's first index.
    @param _root The entry to sift down.
    @param _n The heap's size.
  */
  function sift (
    uint256[] memory _a,
    uint256 _lo,
    uint256 _root,
    uint256 _n
  ) private pure {
    unchecked {
      while (true) {
        uint256 _child = 2 * _root + 1;
        if (_child >= _n) {
          return;
        }
        if (_child + 1 < _n && _a[_lo + _child] < _a[_lo + _child + 1]) {
          ++_child;
        }
        if (_a[_lo + _root] >= _a[_lo + _child]) {
          return;
        }
        (_a[_lo + _root], _a[_lo + _child]) = (_a[_lo + _child], _a[_lo + _root]);
        _root = _child;
      }
    }
  }

  /**
    A level, from its folds to its query positions. A non-final level commits
    the folded lane's low part, sends its high part, and glues its out-of-domain
    claim; the queries and lambda are one message. The final level sends the
    whole folded lane.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function head (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      Shape memory _shape;
      uint256 _count;
      {
        uint256 _stackLog = _s.oodz.length;
        uint256[] memory _levels =
          Lay.whirConfig(_stackLog, _s.head[Hd.LOG_INV_RATE]);
        uint256 _level = _s.i;
        _shape.fold = _levels[_level] & 0xff;
        _shape.mu = _stackLog - _s.alphas.length;
        _shape.depth = _shape.mu + ((_levels[_level] >> 8) & 0xff);
        _shape.last = _level + 1 == _levels.length;
        _count = _levels[_level] >> 16;

        /*
          Level 0 committed the K witness, one leaf word per lane, the first
          `lanes` of its lanes; every deeper level a folded E one, two words per
          lane.
        */
        _shape.leafWords = _level == 0 ? 1 << _shape.fold : 2 << _shape.fold;
        _shape.rowWords = _shape.leafWords;
        if (_level == 0) {
          (, _shape.rowWords) = Lay.stackShape(_s.head);
        }
      }
      uint256[] memory _queries;
      uint256[] memory z;
      uint256 _lambda;
      if (_shape.last) {
        _s.x = T.scalars(_t, (1 << _shape.mu) + _shape.fold);
        T.grind(_t, Tables.QUERY_GRINDING_BITS);
        _queries = sampleQueries(_t, _shape.depth, _count);
      } else {
        _s.head[Hd.C] = uint256(T.digest(_t));
        _s.x = T.scalars(_t, _shape.fold);
        T.grind(_t, Tables.OOD_GRINDING_BITS);
        z = T.samples(_t, _shape.mu);
        uint256 _value = T.scalar(_t);
        T.grind(_t, Tables.QUERY_GRINDING_BITS);
        _queries = sampleQueries(_t, _shape.depth, _count);
        _lambda = T.sample(_t);

        /*
          The out-of-domain claim takes lambda, the query batch lambda^2 times
          its own powers of lambda.
        */
        _s.head[Hd.CLAIM] ^= F.mul(_lambda, _value);
        _s.head[Hd.B] = _lambda;
      }

      /*
        The distinct positions, ascending, each with the sum of its queries'
        weights.
      */
      uint256[] memory _weights = new uint256[](_count);
      {
        uint256 _power = 1;
        for (uint256 k = 0; k < _count; ++k) {
          _weights[k] = _power;
          _power = F.mul(_power, _lambda);
          _queries[k] = (_queries[k] << 16) | k;
        }
        sort(_queries, 0, _count);
      }
      uint256 _distinct;
      for (uint256 k = 0; k < _count; ++k) {
        if (k == 0 || _queries[k] >> 16 != _queries[k - 1] >> 16) {
          ++_distinct;
        }
      }
      _shape.queries = _distinct;
      uint256[] memory y = new uint256[](2 * _distinct);
      if (_shape.last) {
        uint256 _slot;
        for (uint256 k = 0; k < _count; ++k) {
          if (k == 0 || _queries[k] >> 16 != _queries[k - 1] >> 16) {
            y[_slot++] = _queries[k] >> 16;
          }
        }
      } else {
        uint256 _before = _s.glue.length;
        uint256[] memory _glue =
          new uint256[](_before + 3 + _shape.mu + 2 * _distinct);
        for (uint256 k = 0; k < _before; ++k) {
          _glue[k] = _s.glue[k];
        }
        (_glue[_before], _glue[_before + 1], _glue[_before + 2]) = (_lambda,
        _shape.mu, _distinct);
        for (uint256 k = 0; k < _shape.mu; ++k) {
          _glue[_before + 3 + k] = z[k];
        }
        uint256 _base = _before + 3 + _shape.mu;
        uint256 _slot = type(uint256).max;
        for (uint256 k = 0; k < _count; ++k) {
          if (k == 0 || _queries[k] >> 16 != _queries[k - 1] >> 16) {
            ++_slot;
            y[_slot] = _glue[_base + 2 * _slot] = _queries[k] >> 16;
          }
          _glue[_base + 2 * _slot + 1] ^= _weights[_queries[k] & 0xffff];
        }
        _s.glue = _glue;
      }
      _s.y = y;
      _s.head[Hd.A] = 0;
      _s.head[Hd.D] = pack(_shape);
      _s.j = 0;
      _s.phase = Ph.W_ROW;
    }
  }

  /**
    `What_i(x)` for `i <= mu`, the normalized subspace polynomials at a point of
    the domain, by `W_(i+1) = W_i^2 + W_i(beta_i) W_i`.

    @param _x A point of the domain, a word of K.
    @param _mu The highest index evaluated.

    @return _ `What_0(x)` to `What_mu(x)`, words of K.
  */
  function subspaceAt (
    uint256 _x,
    uint256 _mu
  ) private pure returns (uint256[] memory) {
    uint256[] memory _valuesOutput;
    unchecked {
      bytes memory _roots = Tables.SUBSPACE_ROOTS;
      bytes memory _inverses = Tables.SUBSPACE_INVERSES;
      _valuesOutput = new uint256[](_mu + 1);
      uint256 _basis = _x;
      for (uint256 i = 0; i <= _mu; ++i) {
        _valuesOutput[i] = F.kmul(_basis, F.item(_inverses, i, 8));
        _basis = F.ksq(_basis) ^ F.kmul(F.item(_roots, i, 8), _basis);
      }
    }
    return _valuesOutput;
  }

  /**
    `P(x) = sum_c p_c X_c(x)`, `p = coefficients[0..count]` in the novel basis
    `X_c(x) = prod_{i: c_i = 1} What_i(x)`.

    @param _coefficients The coefficients `p`, words of E.
    @param _count The coefficients used, `p_0` to `p_(count - 1)`.
    @param _what `What_i(x)` from `subspaceAt`.

    @return _ `P(x)`.
  */
  function novelEval (
    uint256[] memory _coefficients,
    uint256 _count,
    uint256[] memory _what
  ) private pure returns (uint256) {
    uint256 _totalOutput;
    unchecked {
      uint256[] memory _basis = new uint256[](_count);
      _basis[0] = 1;
      uint256 _size = 1;
      for (uint256 k = 0; _size < _count; ++k) {
        uint256 _value = _what[k];
        for (uint256 c = 0; c < _size && _size + c < _count; ++c) {
          _basis[_size + c] = F.kmul(_basis[c], _value);
        }
        _size <<= 1;
      }
      _totalOutput = _coefficients[0];
      for (uint256 c = 1; c < _count; ++c) {
        _totalOutput ^= F.mulK(_coefficients[c], _basis[c]);
      }
    }
    return _totalOutput;
  }

  /**
    One opened row: its leaf's hash, and the row folded at its domain point
    round by round as the prover folds the lanes, `F` and `G` the lanes `2m` and
    `2m + 1`. Below the final level the fold, less the high part, joins the
    batched query sum; at the final level it must be the folded lane at the
    point.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function row (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      Shape memory _shape = unpack(_s.head[Hd.D]);
      uint256 _index = _s.j;
      uint256 _position = _s.y[_index];
      uint256 _lanes = 1 << _shape.fold;
      uint256[] memory _values = new uint256[](_lanes);
      {
        uint256 _token = T.back(_t, 8 * _shape.rowWords);
        uint256 _prefix = _shape.leafWords - _shape.rowWords;
        bytes32 _digest;
        uint256 _rowBytes = 8 * _shape.rowWords;
        uint256 _leafBytes = 8 * _shape.leafWords;
        assembly ("memory-safe") {

          /*
            A leaf is its row behind the zero words of the lanes the commitment
            leaves out.
          */
          let _buffer := mload(0x40)
          calldatacopy(_buffer, calldatasize(), sub(_leafBytes, _rowBytes))
          calldatacopy(
            add(_buffer, sub(_leafBytes, _rowBytes)), _token, _rowBytes
          )
          _digest := keccak256(_buffer, _leafBytes)
        }
        _s.y[_shape.queries + _index] = uint256(_digest);
        if (_s.i == 0) {

          // The lanes in eq_kernel order: level 0's leaf image reversed.
          for (uint256 _lane = 0; _lane < _lanes; ++_lane) {
            uint256 _word = _shape.leafWords - 1 - _lane;
            if (_word < _prefix) {
              continue;
            }
            uint256 _raw;
            uint256 _from = _token + 8 * (_word - _prefix);
            assembly ("memory-safe") {
              _raw := shr(192, calldataload(_from))
            }
            _values[_lane] = F.swap64(_raw);
          }
        } else {
          for (uint256 _lane = 0; _lane < _lanes; ++_lane) {
            uint256 _raw;
            uint256 _from = _token + 16 * _lane;
            assembly ("memory-safe") {
              _raw := shr(128, calldataload(_from))
            }
            _values[_lane] = F.swap128(_raw);
          }
        }
      }
      {
        uint256 _first = _s.alphas.length - _shape.fold;
        uint256 _length = _lanes;
        for (uint256 _round = 0; _round < _shape.fold; ++_round) {
          uint256 _affine =
            _s.alphas[_first + _round] ^ F.mulK(_s.w[_round], _position);
          _length >>= 1;

          /*
            Level 0's lanes are words of K until its first round has folded
            them.
          */
          if (_round == 0 && _s.i == 0) {
            for (uint256 k = 0; k < _length; ++k) {
              _values[k] = _values[2 * k + 1] ^ F.mulK(_affine, _values[2 * k]);
            }
          } else {
            for (uint256 k = 0; k < _length; ++k) {
              _values[k] = _values[2 * k + 1] ^ F.mul(_affine, _values[2 * k]);
            }
          }
        }
      }
      uint256[] memory _what = subspaceAt(_position, _shape.mu);
      if (_shape.last) {
        if (
          _values[0] != novelEval(_s.x, (1 << _shape.mu) + _shape.fold, _what)
        ) {
          _s.head[Hd.A] = 1;
        }
      } else {

        /*
          The row folds to the folded lane at its point; less the high part,
          `What_mu(x) sum_j p_(2^mu + j) X_j(x)`, it is the low part's value
          there.
        */
        uint256 _correction =
          F.mulK(novelEval(_s.x, _shape.fold, _what), _what[_shape.mu]);
        uint256 _weight =
          _s.glue[_s.glue.length - 2 * _shape.queries + 2 * _index + 1];
        _s.head[Hd.A] ^= F.mul(_weight, _values[0] ^ _correction);
      }
      _s.j = _index + 1;
      if (_index + 1 == _shape.queries) {
        _s.phase = Ph.W_CLIMB;
      }
    }
  }

  /**
    From the opened leaves to the root: level by level, every node the paths
    climb through beside its sibling, read from the proof where no path gives
    it. Then the level's queries join the claim.

    @param _s The verifier's state, advanced in place.
    @param _t The transcript.
  */
  function climb (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      Shape memory _shape = unpack(_s.head[Hd.D]);
      uint256[] memory y = _s.y;
      uint256 _nodes = _shape.queries;
      uint256 _digests = _shape.queries;
      for (uint256 _height = 0; _height < _shape.depth; ++_height) {
        uint256 _parents;
        uint256 k;
        while (k < _nodes) {
          uint256 _index = y[k];
          uint256 _node = y[_digests + k];
          uint256 _sibling;
          if (k + 1 < _nodes && y[k + 1] == _index ^ 1) {
            _sibling = y[_digests + k + 1];
            k += 2;
          } else {
            uint256 _token = T.back(_t, 32);
            assembly ("memory-safe") {
              _sibling := calldataload(_token)
            }
            k += 1;
          }
          uint256 _parent;
          assembly ("memory-safe") {
            switch and(_index, 1)
            case 0 {
              mstore(0x00, _node)
              mstore(0x20, _sibling)
            }
            default {
              mstore(0x00, _sibling)
              mstore(0x20, _node)
            }
            _parent := keccak256(0x00, 0x40)
          }
          y[_parents] = _index >> 1;
          y[_digests + _parents] = _parent;
          ++_parents;
        }
        _nodes = _parents;
      }
      for (uint256 k = 0; k < _nodes; ++k) {
        if (y[_digests + k] != _s.head[Hd.ROOT]) {
          revert MerkleRootMismatch();
        }
      }
      _s.y = new uint256[](0);
      _s.w = new uint256[](0);
      _s.j = 0;
      if (_shape.last) {
        if (_s.head[Hd.A] != 0) {
          revert WhirFinalQuery();
        }
        _s.phase = Ph.T_SUMCHECK;
      } else {
        uint256 _lambda = _s.head[Hd.B];
        _s.head[Hd.CLAIM] ^= F.mul(F.mul(_lambda, _lambda), _s.head[Hd.A]);
        _s.head[Hd.ROOT] = _s.head[Hd.C];
        _s.x = new uint256[](0);
        _s.i += 1;
        _s.phase = Ph.W_FOLD;
      }
    }
  }
}

