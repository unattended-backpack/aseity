// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title GF192
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  leanVM's fields on Fusaka, which has no carry-less multiply: `K =
  GF(2)[x]/(x^64 + x^4 + x^3 + x + 1)` and `E = K[y]/(y^3 + y + 1)`. An
  element of E is one word, `c0` in bits 0..64, `c1` in bits 64..128 and `c2`
  in bits 128..192. Addition is `XOR`. Transcribed from
  `vendor/leanVM/crates/verifier/src/field.rs`: the references `F` is tested
  against, written as plainly as the Rust.

  @custom:date December 16th, 2026.
*/
library GF192 {

  /**
    The low 64 bits of a word: one element of K, or the `c0` half of an element
    of E.
  */
  uint256 internal constant MASK64 = 0xFFFFFFFFFFFFFFFF;

  /// Every fifth bit, from bit 0.
  uint256 private constant M0 =
    0x8421084210842108421084210842108421084210842108421084210842108421;

  /**
    The 64x64 carry-less product, one bit of `b` a turn. The reference: slow,
    and plainly right.

    @param _a The first operand, below `2^64`.
    @param _b The second operand, below `2^64`.

    @return _ The carry-less product, below `2^127`.
  */
  function clmulLoop (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      for {} _b {} {
        if and(_b, 1) {
          _rOutput := xor(_rOutput, _a)
        }
        _a := shl(1, _a)
        _b := shr(1, _b)
      }
    }
    return _rOutput;
  }

  /**
    The 64x64 carry-less product by integer multiplication, `field.rs`'s
    `clmul_low` widened to a 256-bit word. Both operands are split into the five
    classes of their bit positions mod 5. A class holds at most 13 bits of a
    64-bit operand, so in a product of two classes a coefficient sums at most 13
    ones: four bits, short of the next coefficient of its class five bits up.
    Masking each sum of products to its class leaves the parities.

    @param _a The first operand, below `2^64`.
    @param _b The second operand, below `2^64`.

    @return _ The carry-less product, below `2^127`.
  */
  function clmulHoles (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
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

    @param _p The carry-less product to reduce.

    @return _ The reduced element of K, below `2^64`.
  */
  function reduce (
    uint256 _p
  ) internal pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      let _hi := shr(64, _p)

      /*
        The bits of `hi * 0x1B` shifted past x^63 wrap around once more, and
        that second fold is final.
      */
      let v := xor(_hi, xor(xor(shr(63, _hi), shr(61, _hi)), shr(60, _hi)))
      _rOutput := and(
        xor(xor(xor(xor(_p, v), shl(1, v)), shl(3, v)), shl(4, v)), MASK64
      )
    }
    return _rOutput;
  }

  /**
    The product in K by the reference `clmulLoop`.

    @param _a The first element of K.
    @param _b The second element of K.

    @return _ `a * b` in K.
  */
  function mulKLoop (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    return reduce(clmulLoop(_a, _b));
  }

  /**
    The product in K by `clmulHoles`.

    @param _a The first element of K.
    @param _b The second element of K.

    @return _ `a * b` in K.
  */
  function mulKHoles (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    return reduce(clmulHoles(_a, _b));
  }

  /**
    Karatsuba, as `field.rs` writes it: six base products into the
    coefficients of `y^0` to `y^4`, then `y^3 = y + 1` folds them back into
    three limbs.

    @param _a The first element of E.
    @param _b The second element of E.
    @param _holes Whether the base products are `clmulHoles`'s, else
      `clmulLoop`'s.

    @return _ `a * b` in E.
  */
  function mulE (
    uint256 _a,
    uint256 _b,
    bool _holes
  ) private pure returns (uint256) {
    function (uint256, uint256) pure returns (uint256) c = _holes ? clmulHoles
      : clmulLoop;
    (uint256 _a0, uint256 _a1, uint256 _a2) = (_a & MASK64, (_a >> 64) &
    MASK64, (_a >> 128) & MASK64);
    (uint256 _b0, uint256 _b1, uint256 _b2) = (_b & MASK64, (_b >> 64) &
    MASK64, (_b >> 128) & MASK64);
    (uint256 _p0, uint256 _p1, uint256 _p2) = (c(_a0, _b0), c(_a1, _b1), c(
      _a2, _b2
    ));
    uint256 _e1 = c(_a0 ^ _a1, _b0 ^ _b1) ^ _p0 ^ _p1;
    uint256 _e2 = c(_a0 ^ _a2, _b0 ^ _b2) ^ _p0 ^ _p2 ^ _p1;
    uint256 _e3 = c(_a1 ^ _a2, _b1 ^ _b2) ^ _p1 ^ _p2;
    return reduce(_p0 ^ _e3) | (reduce(_e1 ^ _e3 ^ _p2) << 64) | (
      reduce(_e2 ^ _p2) << 128
    );
  }

  /**
    The product in E by the reference `clmulLoop`.

    @param _a The first element of E.
    @param _b The second element of E.

    @return _ `a * b` in E.
  */
  function mulELoop (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    return mulE(_a, _b, false);
  }

  /**
    The product in E by `clmulHoles`, otherwise the same Karatsuba as
    `mulELoop`.

    @param _a The first element of E.
    @param _b The second element of E.

    @return _ `a * b` in E.
  */
  function mulEHoles (
    uint256 _a,
    uint256 _b
  ) internal pure returns (uint256) {
    return mulE(_a, _b, true);
  }
}
