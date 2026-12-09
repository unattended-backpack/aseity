// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title F
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  leanVM's fields: `K = GF(2)[x]/(x^64 + x^4 + x^3 + x + 1)` and `E = K[y]/(y^2
  + x y + 1)`. An element of E is one word, `c0` in bits 0..64 and `c1` in bits
  64..128. Addition is `XOR`. Ported from
  `vendor/leanVM/crates/verifier/src/field.rs`. Every function masks its
  operands to their field, so a word with bits above it never reaches a product.

  @custom:date December 9th, 2026.
*/
library F {

  /// The low 64 bits: an element of K, or the `c0` limb of an element of E.
  uint256 internal constant M64 = 0xFFFFFFFFFFFFFFFF;

  /// The low 128 bits: an element of E.
  uint256 internal constant M128 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;

  /**
    The low 64 bits of each half of a word: two limbs, or two reduced products.
  */
  uint256 private constant LIMBS =
    0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF;

  /// Every fifth bit, from bit 0.
  uint256 private constant M0 =
    0x8421084210842108421084210842108421084210842108421084210842108421;

  /**
    The 64x64 carry-less product by integer multiplication. Both operands are
    split into the five classes of their bit positions mod 5. A class holds at
    most 13 bits of a 64-bit operand, so in a product of two classes a
    coefficient sums at most 13 ones: four bits, short of the next coefficient
    of its class five bits up. Masking each sum of products to its class leaves
    the parities. Operands must be below 2^64.

    @param _a A 64-bit operand.
    @param _b The other 64-bit operand.

    @return _ The unreduced carry-less product, below `2^127`.
  */
  function clmul (
    uint256 _a,
    uint256 _b
  ) private pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      let _m1 := shl(1, M0)
      let _m2 := shl(2, M0)
      let _m3 := shl(3, M0)
      let _m4 := shl(4, M0)
      let _x0 := and(_a, M0)
      let _x1 := and(_a, _m1)
      let _x2 := and(_a, _m2)
      let _x3 := and(_a, _m3)
      let _x4 := and(_a, _m4)
      let _y0 := and(_b, M0)
      let _y1 := and(_b, _m1)
      let _y2 := and(_b, _m2)
      let _y3 := and(_b, _m3)
      let _y4 := and(_b, _m4)
      _rOutput := and(
        xor(
          xor(
            xor(xor(mul(_x0, _y0), mul(_x1, _y4)), mul(_x2, _y3)), mul(
              _x3, _y2
            )
          ), mul(_x4, _y1)
        ), M0
      )
      _rOutput := or(
        _rOutput,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y1), mul(_x1, _y0)), mul(_x2, _y4)),
              mul(_x3, _y3)
            ), mul(_x4, _y2)
          ), _m1
        )
      )
      _rOutput := or(
        _rOutput,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y2), mul(_x1, _y1)), mul(_x2, _y0)),
              mul(_x3, _y4)
            ), mul(_x4, _y3)
          ), _m2
        )
      )
      _rOutput := or(
        _rOutput,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y3), mul(_x1, _y2)), mul(_x2, _y1)),
              mul(_x3, _y0)
            ), mul(_x4, _y4)
          ), _m3
        )
      )
      _rOutput := or(
        _rOutput,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y4), mul(_x1, _y3)), mul(_x2, _y2)),
              mul(_x3, _y1)
            ), mul(_x4, _y0)
          ), _m4
        )
      )
    }
    return _rOutput;
  }

  /**
    A carry-less product below `2^128`, modulo `x^64 + x^4 + x^3 + x + 1`.

    @param _p The carry-less product.

    @return _ The element of K it reduces to.
  */
  function reduce (
    uint256 _p
  ) private pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      let _hi := shr(64, _p)

      /*
        The bits of `hi * 0x1B` shifted past x^63 wrap around once more, and
        that second fold is final.
      */
      let v := xor(_hi, xor(xor(shr(63, _hi), shr(61, _hi)), shr(60, _hi)))
      _rOutput := and(
        xor(xor(xor(xor(_p, v), shl(1, v)), shl(3, v)), shl(4, v)), M64
      )
    }
    return _rOutput;
  }

  /**
    K times K.

    @param _a An element of K.
    @param _b An element of K.

    @return _ `a b` in K.
  */
  function kmul (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    return reduce(clmul(_a & M64, _b & M64));
  }

  /**
    E times E. Both limbs of `a` ride in one word, `a0` at bit 0 and `a1` at bit
    128, so one integer multiplication by a class of a limb of `b` is two
    carry-less partial products at once, as in `clmul`: a class holds at most 13
    bits of either limb, a limb's products stay below `2^128`, and the two
    halves never meet. That gives `[a0 b0 | a1 b0]` and `[a0 b1 | a1 b1]`. Then
    `y^2 = x y + 1` folds `a1 b1 y^2` back, and both halves reduce at once.

    @param _a An element of E.
    @param _b An element of E.

    @return _ `a b` in E.
  */
  function mul (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      let _m0 := M0
      let _m1 := shl(1, _m0)
      let _m2 := shl(2, _m0)
      let _m3 := shl(3, _m0)
      let _m4 := shl(4, _m0)

      // a0 at bit 0, a1 at bit 128.
      _a := or(
        and(_a, 0xFFFFFFFFFFFFFFFF),
        shl(128, and(shr(64, _a), 0xFFFFFFFFFFFFFFFF))
      )
      let _x0 := and(_a, _m0)
      let _x1 := and(_a, _m1)
      let _x2 := and(_a, _m2)
      let _x3 := and(_a, _m3)
      let _x4 := and(_a, _m4)
      let p
      let q

      {
        let k := and(_b, 0xFFFFFFFFFFFFFFFF)
        let _y0 := and(k, _m0)
        let _y1 := and(k, _m1)
        let _y2 := and(k, _m2)
        let _y3 := and(k, _m3)
        let _y4 := and(k, _m4)
        p := and(
          xor(
            xor(
              xor(xor(mul(_x0, _y0), mul(_x1, _y4)), mul(_x2, _y3)),
              mul(_x3, _y2)
            ), mul(_x4, _y1)
          ), _m0
        )
        p := or(
          p,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y1), mul(_x1, _y0)), mul(_x2, _y4)),
                mul(_x3, _y3)
              ), mul(_x4, _y2)
            ), _m1
          )
        )
        p := or(
          p,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y2), mul(_x1, _y1)), mul(_x2, _y0)),
                mul(_x3, _y4)
              ), mul(_x4, _y3)
            ), _m2
          )
        )
        p := or(
          p,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y3), mul(_x1, _y2)), mul(_x2, _y1)),
                mul(_x3, _y0)
              ), mul(_x4, _y4)
            ), _m3
          )
        )
        p := or(
          p,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y4), mul(_x1, _y3)), mul(_x2, _y2)),
                mul(_x3, _y1)
              ), mul(_x4, _y0)
            ), _m4
          )
        )
      }

      {
        let k := and(shr(64, _b), 0xFFFFFFFFFFFFFFFF)
        let _y0 := and(k, _m0)
        let _y1 := and(k, _m1)
        let _y2 := and(k, _m2)
        let _y3 := and(k, _m3)
        let _y4 := and(k, _m4)
        q := and(
          xor(
            xor(
              xor(xor(mul(_x0, _y0), mul(_x1, _y4)), mul(_x2, _y3)),
              mul(_x3, _y2)
            ), mul(_x4, _y1)
          ), _m0
        )
        q := or(
          q,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y1), mul(_x1, _y0)), mul(_x2, _y4)),
                mul(_x3, _y3)
              ), mul(_x4, _y2)
            ), _m1
          )
        )
        q := or(
          q,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y2), mul(_x1, _y1)), mul(_x2, _y0)),
                mul(_x3, _y4)
              ), mul(_x4, _y3)
            ), _m2
          )
        )
        q := or(
          q,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y3), mul(_x1, _y2)), mul(_x2, _y1)),
                mul(_x3, _y0)
              ), mul(_x4, _y4)
            ), _m3
          )
        )
        q := or(
          q,
          and(
            xor(
              xor(
                xor(xor(mul(_x0, _y4), mul(_x1, _y3)), mul(_x2, _y2)),
                mul(_x3, _y1)
              ), mul(_x4, _y0)
            ), _m4
          )
        )
      }

      /*
        p = [a0 b0 | a1 b0], q = [a0 b1 | a1 b1]. With y^2 = x y + 1: c0 = a0 b0
        + a1 b1, c1 = a1 b0 + a0 b1 + x a1 b1, each below 2^128 before its
        reduction.
      */
      let h := shr(128, q)
      let w := xor(xor(p, h), shl(128, xor(q, shl(1, h))))

      // Both halves modulo x^64 + x^4 + x^3 + x + 1 at once.
      let _hi := and(shr(64, w), LIMBS)
      let _top :=
        and(
          xor(xor(shr(63, _hi), shr(61, _hi)), shr(60, _hi)),
          0x0000000000000000000000000000000F0000000000000000000000000000000F
        )
      let v := xor(_hi, _top)
      w := and(
        xor(xor(xor(xor(w, v), shl(1, v)), shl(3, v)), shl(4, v)), LIMBS
      )
      _rOutput := or(and(w, 0xFFFFFFFFFFFFFFFF), shr(64, w))
    }
    return _rOutput;
  }

  /**
    E times K: `[a0 k | a1 k]`, one packed product as in `mul`, and both halves
    reduced at once.

    @param _a An element of E.
    @param _k An element of K.

    @return _ `a k` in E.
  */
  function mulK (
    uint256 _a,
    uint256 _k
  ) internal pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      let _m0 := M0
      let _m1 := shl(1, _m0)
      let _m2 := shl(2, _m0)
      let _m3 := shl(3, _m0)
      let _m4 := shl(4, _m0)
      _a := or(
        and(_a, 0xFFFFFFFFFFFFFFFF),
        shl(128, and(shr(64, _a), 0xFFFFFFFFFFFFFFFF))
      )
      let _x0 := and(_a, _m0)
      let _x1 := and(_a, _m1)
      let _x2 := and(_a, _m2)
      let _x3 := and(_a, _m3)
      let _x4 := and(_a, _m4)
      _k := and(_k, 0xFFFFFFFFFFFFFFFF)
      let _y0 := and(_k, _m0)
      let _y1 := and(_k, _m1)
      let _y2 := and(_k, _m2)
      let _y3 := and(_k, _m3)
      let _y4 := and(_k, _m4)
      let w :=
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y0), mul(_x1, _y4)), mul(_x2, _y3)),
              mul(_x3, _y2)
            ), mul(_x4, _y1)
          ), _m0
        )
      w := or(
        w,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y1), mul(_x1, _y0)), mul(_x2, _y4)),
              mul(_x3, _y3)
            ), mul(_x4, _y2)
          ), _m1
        )
      )
      w := or(
        w,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y2), mul(_x1, _y1)), mul(_x2, _y0)),
              mul(_x3, _y4)
            ), mul(_x4, _y3)
          ), _m2
        )
      )
      w := or(
        w,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y3), mul(_x1, _y2)), mul(_x2, _y1)),
              mul(_x3, _y0)
            ), mul(_x4, _y4)
          ), _m3
        )
      )
      w := or(
        w,
        and(
          xor(
            xor(
              xor(xor(mul(_x0, _y4), mul(_x1, _y3)), mul(_x2, _y2)),
              mul(_x3, _y1)
            ), mul(_x4, _y0)
          ), _m4
        )
      )
      let _hi := and(shr(64, w), LIMBS)
      let _top :=
        and(
          xor(xor(shr(63, _hi), shr(61, _hi)), shr(60, _hi)),
          0x0000000000000000000000000000000F0000000000000000000000000000000F
        )
      let v := xor(_hi, _top)
      w := and(
        xor(xor(xor(xor(w, v), shl(1, v)), shl(3, v)), shl(4, v)), LIMBS
      )
      _rOutput := or(and(w, 0xFFFFFFFFFFFFFFFF), shr(64, w))
    }
    return _rOutput;
  }

  /**
    E times `x`: each limb shifted up a bit, the bit that leaves folded back as
    `x^4 + x^3 + x + 1`.

    @param _a An element of E.

    @return _ `x a` in E.
  */
  function timesX (
    uint256 _a
  ) internal pure returns (uint256) {
    unchecked {
      uint256 _high = _a & 0x80000000000000008000000000000000;
      return ((_a << 1) & 0xFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFE) ^ (
        (_high >> 63) * 0x1B
      );
    }
  }

  /**
    Big-endian item `index` of a table of `width`-byte items.

    @param _table The table.
    @param _index The item's index. Unchecked against the table's length.
    @param _width The bytes an item takes, 1 to 32.

    @return _ The item, as an unsigned integer.
  */
  function item (
    bytes memory _table,
    uint256 _index,
    uint256 _width
  ) internal pure returns (uint256) {
    uint256 _valueOutput;
    assembly ("memory-safe") {
      _valueOutput := shr(
        sub(256, shl(3, _width)),
        mload(add(add(_table, 32), mul(_index, _width)))
      )
    }
    return _valueOutput;
  }

  /**
    The bits of a 128-bit word spread to the even positions of a 256-bit one:
    both limbs squared, unreduced.

    @param _v The word; bits above 128 are ignored.

    @return _ Bit `i` of `v` at bit `2i`.
  */
  function spread (
    uint256 _v
  ) private pure returns (uint256) {
    unchecked {
      _v &= M128;
      _v = (_v | (_v << 64)) &
      0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF;
      _v = (_v | (_v << 32)) &
      0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF;
      _v = (_v | (_v << 16)) &
      0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF;
      _v = (_v | (_v << 8)) &
      0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF;
      _v = (_v | (_v << 4)) &
      0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F;
      _v = (_v | (_v << 2)) &
      0x3333333333333333333333333333333333333333333333333333333333333333;
      _v = (_v | (_v << 1)) &
      0x5555555555555555555555555555555555555555555555555555555555555555;
      return _v;
    }
  }

  /**
    K squared: squaring is linear in characteristic two, so it only spreads the
    bits apart.

    @param _a An element of K.

    @return _ `a^2` in K.
  */
  function ksq (
    uint256 _a
  ) internal pure returns (uint256) {
    return reduce(spread(_a & M64));
  }

  /**
    E squared: `(c0 + c1 y)^2 = (c0^2 + c1^2) + (x c1^2) y`.

    @param _a An element of E.

    @return _ `a^2` in E.
  */
  function sq (
    uint256 _a
  ) internal pure returns (uint256) {
    uint256 s = spread(_a);
    (uint256 _p0, uint256 _p1) = (s & M128, s >> 128);
    return reduce(_p0 ^ _p1) | (reduce(_p1 << 1) << 64);
  }

  /**
    E to the power `n`, by squaring.

    @param _a The base, an element of E.
    @param _n The exponent.

    @return _ `a^n` in E; one for `n == 0`.
  */
  function pow (
    uint256 _a,
    uint256 _n
  ) internal pure returns (uint256) {
    uint256 _out = 1;
    while (_n != 0) {
      if (_n & 1 == 1) {
        _out = mul(_out, _a);
      }
      _a = sq(_a);
      _n >>= 1;
    }
    return _out;
  }

  /**
    `g^n`, `g = x` the generator of `K^*`.

    @param _n The exponent.

    @return _ `g^n` in K.
  */
  function gpow (
    uint256 _n
  ) internal pure returns (uint256) {
    uint256 _out = 1;
    uint256 a = 2;
    while (_n != 0) {
      if (_n & 1 == 1) {
        _out = kmul(_out, a);
      }
      a = ksq(a);
      _n >>= 1;
    }
    return _out;
  }

  /**
    The low sixteen bytes of `v` in reverse order: a scalar's transport bytes
    read as its word.

    @param _v The word; bits above 128 are ignored.

    @return _ Its sixteen low bytes, reversed.
  */
  function swap128 (
    uint256 _v
  ) internal pure returns (uint256) {
    unchecked {
      _v &= M128;
      _v = ((_v & 0x00FF00FF00FF00FF00FF00FF00FF00FF) << 8) | (
        (_v >> 8) & 0x00FF00FF00FF00FF00FF00FF00FF00FF
      );
      _v = ((_v & 0x0000FFFF0000FFFF0000FFFF0000FFFF) << 16) | (
        (_v >> 16) & 0x0000FFFF0000FFFF0000FFFF0000FFFF
      );
      _v = ((_v & 0x00000000FFFFFFFF00000000FFFFFFFF) << 32) | (
        (_v >> 32) & 0x00000000FFFFFFFF00000000FFFFFFFF
      );
      return ((_v << 64) | (_v >> 64)) & M128;
    }
  }

  /**
    A 64-bit word with its bytes reversed.

    @param _v The word; bits above 64 are ignored.

    @return _ Its eight low bytes, reversed.
  */
  function swap64 (
    uint256 _v
  ) internal pure returns (uint256) {
    unchecked {
      _v &= M64;
      _v = ((_v & 0x00FF00FF00FF00FF) << 8) | ((_v >> 8) & 0x00FF00FF00FF00FF);
      _v = ((_v & 0x0000FFFF0000FFFF) << 16) | (
        (_v >> 16) & 0x0000FFFF0000FFFF
      );
      return ((_v << 32) | (_v >> 32)) & M64;
    }
  }

  /**
    A digest as its two halves, each an element of E, low first: how a digest
    travels in a proof.

    @param _digest The digest.

    @return _ Its first sixteen bytes, as an element of E.
    @return _ Its last sixteen bytes, as an element of E.
  */
  function halves (
    bytes32 _digest
  ) internal pure returns (uint256, uint256) {
    uint256 _low = swap128(uint256(_digest) >> 128);
    uint256 _high = swap128(uint256(_digest));
    return (_low, _high);
  }

  /**
    A digest from its two halves, low first: the inverse of `halves`.

    @param _low The digest's first sixteen bytes, as an element of E.
    @param _high The digest's last sixteen bytes, as an element of E.

    @return _ The digest.
  */
  function fromHalves (
    uint256 _low,
    uint256 _high
  ) internal pure returns (bytes32) {
    return bytes32((swap128(_low) << 128) | swap128(_high));
  }
}

