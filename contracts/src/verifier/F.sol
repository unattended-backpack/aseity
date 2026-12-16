// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title F
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  leanVM's fields: `K = GF(2)[x]/(x^64 + x^4 + x^3 + x + 1)` and `E = K[y]/(y^3
  + y + 1)`. An element of E is one word, `c0` in bits 0..64, `c1` in bits
  64..128 and `c2` in bits 128..192. Addition is `XOR`. Ported from
  `vendor/leanVM/crates/verifier/src/field.rs`. Every function masks its
  operands to their field, so a word with bits above it never reaches a product.

  @custom:date December 16th, 2026.
*/
library F {

  /// The low 64 bits: an element of K, or the `c0` limb of an element of E.
  uint256 internal constant M64 = 0xFFFFFFFFFFFFFFFF;

  /// The low 128 bits: a digest's half, or two limbs.
  uint256 internal constant M128 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;

  /// The low 192 bits: an element of E.
  uint256 internal constant M192 =
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;

  /**
    The low 64 bits of each half of a word: two limbs, or two reduced products.
  */
  uint256 private constant LIMBS =
    0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF;

  /// The top bit of each limb of an element of E.
  uint256 private constant TOPS = 0x800000000000000080000000000000008000000000000000;

  /// Every limb of an element of E but its lowest bit.
  uint256 private constant SHIFTED =
    0xFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFE;

  /// Every fifth bit, from bit 0.
  uint256 private constant M0 =
    0x8421084210842108421084210842108421084210842108421084210842108421;

  /**
    The packed carry-less product by integer multiplication. Each operand holds
    two 64-bit limbs, one at bit 0 and one at bit 128: `x = x0 + x1 2^128`, `y
    = y0 + y1 2^128`. Both are split into the five classes of their bit
    positions mod 5. Modulo `2^256` the integer product of two classes leaves
    `x0 y0` in the low half and `x0 y1 + x1 y0` in the high half, so a
    coefficient there sums at most 26 ones (a class holds at most 13 bits of a
    limb): five bits, short of the next coefficient of its class five bits up.
    Masking each sum of products to its class leaves the parities.

    @param _x Two limbs, at bits 0 and 128.
    @param _y Two limbs, at bits 0 and 128.

    @return _ `clmul(x0, y0)` in bits 0..128, `clmul(x0, y1) + clmul(x1, y0)`
      in bits 128..256.
  */
  function cm (
    uint256 _x,
    uint256 _y
  ) private pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      let _m0 := M0
      let _m1 := shl(1, _m0)
      let _m2 := shl(2, _m0)
      let _m3 := shl(3, _m0)
      let _m4 := shl(4, _m0)
      let _x0 := and(_x, _m0)
      let _x1 := and(_x, _m1)
      let _x2 := and(_x, _m2)
      let _x3 := and(_x, _m3)
      let _x4 := and(_x, _m4)
      let _y0 := and(_y, _m0)
      let _y1 := and(_y, _m1)
      let _y2 := and(_y, _m2)
      let _y3 := and(_y, _m3)
      let _y4 := and(_y, _m4)
      _rOutput := or(
        or(
          and(
            xor(
              xor(xor(xor(mul(_x0, _y0), mul(_x1, _y4)), mul(_x2, _y3)), mul(
                _x3, _y2
              )), mul(_x4, _y1)
            ), _m0
          ),
          and(
            xor(
              xor(xor(xor(mul(_x0, _y1), mul(_x1, _y0)), mul(_x2, _y4)), mul(
                _x3, _y3
              )), mul(_x4, _y2)
            ), _m1
          )
        ),
        or(
          or(
            and(
              xor(
                xor(xor(xor(mul(_x0, _y2), mul(_x1, _y1)), mul(_x2, _y0)), mul(
                  _x3, _y4
                )), mul(_x4, _y3)
              ), _m2
            ),
            and(
              xor(
                xor(xor(xor(mul(_x0, _y3), mul(_x1, _y2)), mul(_x2, _y1)), mul(
                  _x3, _y0
                )), mul(_x4, _y4)
              ), _m3
            )
          ),
          and(
            xor(
              xor(xor(xor(mul(_x0, _y4), mul(_x1, _y3)), mul(_x2, _y2)), mul(
                _x3, _y1
              )), mul(_x4, _y0)
            ), _m4
          )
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
      let _hi := shr(64, and(_p, M128))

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
    Two carry-less products below `2^128`, one in each half of a word, reduced
    at once, as `reduce` reduces one.

    @param _w The two products, at bits 0 and 128.

    @return _ The two elements of K they reduce to, at bits 0 and 64.
  */
  function reduce2 (
    uint256 _w
  ) private pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      let _hi := and(shr(64, _w), LIMBS)
      let _top :=
        and(
          xor(xor(shr(63, _hi), shr(61, _hi)), shr(60, _hi)),
          0x0000000000000000000000000000000F0000000000000000000000000000000F
        )
      let v := xor(_hi, _top)
      _w := and(
        xor(xor(xor(xor(_w, v), shl(1, v)), shl(3, v)), shl(4, v)), LIMBS
      )
      _rOutput := or(and(_w, 0xFFFFFFFFFFFFFFFF), shr(64, _w))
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
    return reduce(cm(_a & M64, _b & M64));
  }

  /**
    E times E. The nine limb products ride three packed products (`cm`), each
    giving one product in its low half and the sum of two in its high half:
    `[a0|a1][b0|b1]` gives `a0 b0` and `a0 b1 + a1 b0`, `[a1|a2][b1|b2]` gives
    `a1 b1` and `a1 b2 + a2 b1`, `[a2|a0][b2|b0]` gives `a2 b2` and `a2 b0 + a0
    b2`. Those are the coefficients `e0` to `e4` of `y^0` to `y^4`, and `y^3 =
    y + 1` folds them back: `c0 = e0 + e3`, `c1 = e1 + e3 + e4`, `c2 = e2 +
    e4`. `c0` and `c1` reduce at once, in one word.

    @param _a An element of E.
    @param _b An element of E.

    @return _ `a b` in E.
  */
  function mul (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    uint256 _a0 = _a & M64;
    uint256 _a1 = (_a >> 64) & M64;
    uint256 _a2 = (_a >> 128) & M64;
    uint256 _b0 = _b & M64;
    uint256 _b1 = (_b >> 64) & M64;
    uint256 _b2 = (_b >> 128) & M64;
    uint256 p = cm(_a0 | (_a1 << 128), _b0 | (_b1 << 128));
    uint256 q = cm(_a1 | (_a2 << 128), _b1 | (_b2 << 128));
    uint256 r = cm(_a2 | (_a0 << 128), _b2 | (_b0 << 128));
    unchecked {
      uint256 _low = p ^ (q >> 128) ^ (q & ~M128) ^ (r << 128);
      uint256 _high = (r >> 128) ^ (q & M128) ^ (r & M128);
      return reduce2(_low) | (reduce(_high) << 128);
    }
  }

  /**
    E times K: `[a0 k | a1 k]` in one packed product, `a2 k` in another.

    @param _a An element of E.
    @param _k An element of K.

    @return _ `a k` in E.
  */
  function mulK (
    uint256 _a,
    uint256 _k
  ) internal pure returns (uint256) {
    _k &= M64;
    uint256 _low = cm((_a & M64) | (((_a >> 64) & M64) << 128), _k);
    uint256 _high = cm((_a >> 128) & M64, _k);
    unchecked {
      return reduce2(_low) | (reduce(_high) << 128);
    }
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
      uint256 _high = _a & TOPS;
      return ((_a << 1) & SHIFTED) ^ ((_high >> 63) * 0x1B);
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
    two limbs squared, unreduced.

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
    E squared: `(c0 + c1 y + c2 y^2)^2 = c0^2 + c2^2 y + (c1^2 + c2^2) y^2`, as
    `y^4 = y^2 + y`. `c0^2` and `c2^2` reduce at once, in one word.

    @param _a An element of E.

    @return _ `a^2` in E.
  */
  function sq (
    uint256 _a
  ) internal pure returns (uint256) {
    uint256 s = spread(_a);
    uint256 _s2 = spread((_a >> 128) & M64);
    unchecked {
      return reduce2((s & M128) | (_s2 << 128)) | (
        reduce((s >> 128) ^ _s2) << 128
      );
    }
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
    A word with its 32 bytes reversed.

    @param _v The word.

    @return _ Its bytes, reversed.
  */
  function swap256 (
    uint256 _v
  ) internal pure returns (uint256) {
    unchecked {
      _v = ((_v & 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF) << 8)
      | ((_v >> 8) & 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF);
      _v = ((_v & 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF) << 16)
      | ((_v >> 16) & 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF);
      _v = ((_v & 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF) << 32)
      | ((_v >> 32) & 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF);
      _v = ((_v & 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF) << 64)
      | ((_v >> 64) & 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF);
      return (_v << 128) | (_v >> 128);
    }
  }

  /**
    A scalar's 24 transport bytes, `c0`, `c1` then `c2`, each little-endian, as
    the element of E they carry.

    @param _raw The 24 bytes, in the top of the word as `calldataload` reads
      them; the low eight bytes are ignored.

    @return _ The element of E.
  */
  function scalarOf (
    uint256 _raw
  ) internal pure returns (uint256) {
    return swap256(_raw & ~M64);
  }

  /**
    The low sixteen bytes of `v` in reverse order: a digest's half read as the
    element of E it is, its top limb zero.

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
    A digest as its two halves, each an element of E whose top limb is zero, low
    first: how the transcript observes a digest.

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
