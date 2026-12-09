// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { F } from "./F.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title P
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Multilinear helpers over E, on arrays of one element a word. Ported from
  `vendor/leanVM/crates/verifier/src/multilinear.rs`. Points are LSB-first.

  @custom:date December 9th, 2026.
*/
library P {

  /**
    `eq(i, point[from..from + n])` for every index `i`, at one product per
    entry.

    @param _point The point, one element of E a word.
    @param _from The index of the first coordinate used.
    @param _n The number of coordinates, `n`.

    @return _ The `2^n` eq weights, index bit `k` against coordinate `from + k`.
  */
  function eqKernel (
    uint256[] memory _point,
    uint256 _from,
    uint256 _n
  ) internal pure returns (uint256[] memory) {
    uint256[] memory _outOutput;
    unchecked {
      _outOutput = new uint256[](1 << _n);
      _outOutput[0] = 1;
      for (uint256 k = 0; k < _n; ++k) {
        uint256 r = _point[_from + k];
        uint256 _half = 1 << k;
        for (uint256 i = 0; i < _half; ++i) {
          uint256 h = F.mul(_outOutput[i], r);
          _outOutput[i + _half] = h;
          _outOutput[i] ^= h;
        }
      }
    }
    return _outOutput;
  }

  /**
    The multilinear with values `mle[0..2^n]` at `point[from..from + n]`.
    Overwrites `mle`.

    @param _mle The `2^n` values on the hypercube, LSB-first. Overwritten.
    @param _point The point.
    @param _from The index of the first coordinate used.
    @param _n The number of variables, `n`.

    @return _ The multilinear's value at the point.
  */
  function mlEval (
    uint256[] memory _mle,
    uint256[] memory _point,
    uint256 _from,
    uint256 _n
  ) internal pure returns (uint256) {
    unchecked {
      uint256 _len = 1 << _n;
      for (uint256 k = 0; k < _n; ++k) {
        uint256 r = _point[_from + k];
        _len >>= 1;
        for (uint256 i = 0; i < _len; ++i) {
          uint256 _low = _mle[2 * i];
          _mle[i] = _low ^ F.mul(r, _low ^ _mle[2 * i + 1]);
        }
      }
      return _mle[0];
    }
  }

  /**
    `prod_i (1 + a[ao + i] + b[bo + i])` over `n` coordinates.

    @param _a The first point.
    @param _ao The index of its first coordinate.
    @param _b The second point.
    @param _bo The index of its first coordinate.
    @param _n The number of coordinates.

    @return _ `eq(a[ao..ao + n], b[bo..bo + n])`.
  */
  function eqEval (
    uint256[] memory _a,
    uint256 _ao,
    uint256[] memory _b,
    uint256 _bo,
    uint256 _n
  ) internal pure returns (uint256) {
    uint256 _resultOutput;
    unchecked {
      _resultOutput = 1;
      for (uint256 i = 0; i < _n; ++i) {
        _resultOutput = F.mul(_resultOutput, 1 ^ _a[_ao + i] ^ _b[_bo + i]);
      }
    }
    return _resultOutput;
  }

  /**
    The inner product of `a[ao..ao + n]` and `b[bo..bo + n]` over E.

    @param _a The first vector.
    @param _ao The index of its first entry.
    @param _b The second vector.
    @param _bo The index of its first entry.
    @param _n The number of entries.

    @return _ The sum of the `n` products.
  */
  function dot (
    uint256[] memory _a,
    uint256 _ao,
    uint256[] memory _b,
    uint256 _bo,
    uint256 _n
  ) internal pure returns (uint256) {
    uint256 _resultOutput;
    unchecked {
      for (uint256 i = 0; i < _n; ++i) {
        _resultOutput ^= F.mul(_a[_ao + i], _b[_bo + i]);
      }
    }
    return _resultOutput;
  }

  /**
    The polynomial with coefficients `c[from..from + n]`, constant first, at
    `x`, by Horner.

    @param _c The coefficients.
    @param _from The index of the constant coefficient.
    @param _n The number of coefficients.
    @param _x The point, an element of E.

    @return _ The polynomial's value at `x`.
  */
  function polyEval (
    uint256[] memory _c,
    uint256 _from,
    uint256 _n,
    uint256 _x
  ) internal pure returns (uint256) {
    uint256 _accOutput;
    unchecked {
      for (uint256 i = _n; i > 0; --i) {
        _accOutput = F.mul(_accOutput, _x) ^ _c[_from + i - 1];
      }
    }
    return _accOutput;
  }

  /**
    `pad_rows(point[0..len])`, the multilinear extension of `[z >= rows]`, `rows
    <= 2^len`.

    @param _point The point.
    @param _len The number of coordinates, `len`.
    @param _rows The number of real rows, `rows`.

    @return _ The extension's value at `point[0..len]`; zero when `rows ==
      2^len`.
  */
  function paddingWeight (
    uint256[] memory _point,
    uint256 _len,
    uint256 _rows
  ) internal pure returns (uint256) {
    uint256 _padOutput;
    unchecked {
      _padOutput = 1;
      for (uint256 k = 0; k < _len; ++k) {
        uint256 r = _point[k];

        // A zero bit of `rows`: r + (1 + r) pad. A one bit: r pad.
        _padOutput = (_rows >> k) & 1 == 0 ? r ^ F.mul(1 ^ r, _padOutput) :
        F.mul(
          r, _padOutput
        );
      }
      if ((_rows >> _len) & 1 == 1) {
        _padOutput = 0;
      }
    }
    return _padOutput;
  }

  /**
    The multilinear extension of `[1, g, g^2, ...]` at `point[0..len]`.

    @param _point The point.
    @param _len The number of coordinates, `len`.

    @return _ The extension's value at `point[0..len]`.
  */
  function indexMle (
    uint256[] memory _point,
    uint256 _len
  ) internal pure returns (uint256) {
    uint256 _resultOutput;
    unchecked {
      _resultOutput = 1;
      uint256 _power = 2;
      for (uint256 k = 0; k < _len; ++k) {
        _resultOutput = F.mul(_resultOutput, 1 ^ F.mulK(_point[k], 1 ^ _power));
        _power = F.ksq(_power);
      }
    }
    return _resultOutput;
  }

  /**
    The eq weight of the coordinates of `point[0..len]` above a block's window:
    the block holds `2^variables` entries from `index` on, so the bits of `index
    >> variables` fix the coordinates from `variables` up.

    @param _point The point.
    @param _len The number of coordinates in all, `len`.
    @param _variables The block's number of variables: the coordinates below it
      are left out.
    @param _index The index of the block's first entry, `index`.

    @return _ The product of the eq factors of coordinates `variables..len`.
  */
  function eqAbove (
    uint256[] memory _point,
    uint256 _len,
    uint256 _variables,
    uint256 _index
  ) internal pure returns (uint256) {
    uint256 _resultOutput;
    unchecked {
      _resultOutput = 1;
      uint256 _selector = _index >> _variables;
      for (uint256 k = _variables; k < _len; ++k) {

        // eq(bit, x) is x at a one bit and 1 + x at a zero bit.
        _resultOutput = F.mul(_resultOutput, _point[k] ^ (1 ^ (_selector & 1)));
        _selector >>= 1;
      }
    }
    return _resultOutput;
  }

  /**
    `ceil(log2(value))`, as `log2_ceil` in the Rust verifier.

    @param _value The value.

    @return _ The fewest bits `b` with `2^b >= value`; zero for `value <= 1`.
  */
  function log2Ceil (
    uint256 _value
  ) internal pure returns (uint256) {
    uint256 _logOutput;
    unchecked {
      if (_value <= 1) {
        return 0;
      }
      _value -= 1;
      while (_value != 0) {
        _value >>= 1;
        ++_logOutput;
      }
    }
    return _logOutput;
  }
}

