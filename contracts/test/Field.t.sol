// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { GF192 } from "../src/GF192.sol";
import { F } from "../src/verifier/F.sol";
import { Test } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title FieldTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The verifier's field library against vectors from the vendored Rust
  (`crates/measure` and `crates/portgen`).

  @custom:date December 9th, 2026.
*/
contract FieldTest is
  Test {

  /// The phase-zero vectors from `crates/measure`: K and E products.
  string constant PHASE0 = "../artifacts/phase0/vectors.json";

  /**
    The phase-one field vectors from `crates/portgen`: E times K, squares,
    powers, inverses, generator powers and byte order.
  */
  string constant PHASE1 = "../artifacts/phase1/field.json";

  /// The low 192 bits: one element of E.
  uint256 private constant M192 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;

  /**
    Reads an array of words from a vector file.

    @param _file The vector file's path, relative to `contracts/`.
    @param _key The JSON key of the array.

    @return _ The array's words.
  */
  function vectors (
    string memory _file,
    string memory _key
  ) private view returns (uint256[] memory) {
    return vm.parseJsonUintArray(vm.readFile(_file), _key);
  }

  /**
    K times K, E times E (also with bits above the field set) and E times K
    against the vectors; E times 2 against `F.timesX`.
  */
  function test_products () public view {
    uint256[] memory a = vectors(PHASE0, ".kmul_a");
    uint256[] memory b = vectors(PHASE0, ".kmul_b");
    uint256[] memory c = vectors(PHASE0, ".kmul_c");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(F.kmul(a[i], b[i]), c[i], "K product");
    }
    a = vectors(PHASE0, ".emul_a");
    b = vectors(PHASE0, ".emul_b");
    c = vectors(PHASE0, ".emul_c");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(F.mul(a[i], b[i]), c[i], "E product");

      // Bits above the field are masked off, not multiplied.
      assertEq(
        F.mul(a[i] | (0xdead << 192), b[i] | (1 << 255)), c[i],
        "E product of unmasked words"
      );
    }
    a = vectors(PHASE1, ".k_mul_a");
    b = vectors(PHASE1, ".k_mul_b");
    c = vectors(PHASE1, ".k_mul");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(F.kmul(a[i], b[i]), c[i], "K product, phase one");
    }
    a = vectors(PHASE1, ".e_in");
    b = vectors(PHASE1, ".e_mul_b");
    c = vectors(PHASE1, ".e_mul");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(F.mul(a[i], b[i]), c[i], "E product, phase one");
    }
    b = vectors(PHASE1, ".times_k");
    c = vectors(PHASE1, ".e_times_k");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(F.mulK(a[i], b[i]), c[i], "E times K");
      assertEq(F.mulK(a[i], 2), F.timesX(a[i]), "E times x");
    }
  }

  /**
    K and E squares, E powers and inverses, and the generator's powers `g^(2^i -
    1)` against the vectors.
  */
  function test_squares_and_powers () public view {
    uint256[] memory a = vectors(PHASE1, ".k_in");
    uint256[] memory c = vectors(PHASE1, ".k_square");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(F.ksq(a[i]), c[i], "K square");
    }
    a = vectors(PHASE1, ".e_in");
    c = vectors(PHASE1, ".e_square");
    uint256[] memory n = vectors(PHASE1, ".pow_n");
    uint256[] memory p = vectors(PHASE1, ".e_pow");
    uint256[] memory _inverse = vectors(PHASE1, ".e_inv");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(F.sq(a[i]), c[i], "E square");
      assertEq(F.pow(a[i], n[i]), p[i], "E power");
      assertEq(F.mul(a[i], _inverse[i]), a[i] == 0 ? 0 : 1, "E inverse");
    }
    c = vectors(PHASE1, ".gpow_2i_minus_1");
    for (uint256 i = 0; i < c.length; ++i) {
      assertEq(F.gpow((1 << i) - 1), c[i], "power of the generator");
    }
  }

  /**
    A scalar's 24 transport bytes are its three limbs, each little-endian, and
    a digest's bytes are its two halves'.
  */
  function test_byte_order () public view {
    string memory _json = vm.readFile(PHASE1);
    bytes[] memory _encoded = vm.parseJsonBytesArray(_json, ".scalar_bytes");
    uint256[] memory _values = vm.parseJsonUintArray(_json, ".scalar_values");
    for (uint256 i = 0; i < _encoded.length; ++i) {
      assertEq(_encoded[i].length, 24);
      assertEq(F.scalarOf(uint256(bytes32(_encoded[i]))), _values[i], "scalar");
      assertEq(
        F.scalarOf(uint256(bytes32(_encoded[i])) | F.M64), _values[i],
        "scalar, the eight bytes after it ignored"
      );
    }
    bytes32 _digest = vm.parseJsonBytes32(_json, ".digest");
    (uint256 _low, uint256 _high) = F.halves(_digest);
    assertEq(_low, vm.parseJsonUint(_json, ".digest_low"));
    assertEq(_high, vm.parseJsonUint(_json, ".digest_high"));
    assertEq(F.fromHalves(_low, _high), _digest);
    assertEq(F.swap64(0x0102030405060708), 0x0807060504030201);
  }

  /**
    The packed product against two others that share none of its packing:
    Karatsuba over six limb products by integer multiplication, and the bit
    loop. Words with bits above the field are taken as their low 192.

    @param _a The first factor, any word.
    @param _b The second factor, any word.
  */
  function testFuzz_PackedProductMatchesKaratsubaAndTheBitLoop (
    uint256 _a,
    uint256 _b
  ) public pure {
    uint256 _got = F.mul(_a, _b);
    assertEq(_got, GF192.mulEHoles(_a & M192, _b & M192), "Karatsuba");
    assertEq(_got, GF192.mulELoop(_a & M192, _b & M192), "bit loop");
  }

  /**
    E times K is E times the element whose high limb is zero.

    @param _a The E factor, any word.
    @param _k The K factor, any word; only its low 64 bits count.
  */
  function testFuzz_PackedProductByKMatchesKaratsubaAndTheBitLoop (
    uint256 _a,
    uint256 _k
  ) public pure {
    uint256 _got = F.mulK(_a, _k);
    assertEq(_got, GF192.mulEHoles(_a & M192, _k & GF192.MASK64), "Karatsuba");
    assertEq(_got, GF192.mulELoop(_a & M192, _k & GF192.MASK64), "bit loop");
  }

  /// Limbs that fill a class, empty it, or sit at an edge of a limb.
  function test_PackedProductAtTheEdges () public pure {
    uint256[11] memory _edge =
      [uint256(0), 1, type(uint256).max, 0xFFFFFFFFFFFFFFFF,
      uint256(0xFFFFFFFFFFFFFFFF) << 64, uint256(0xFFFFFFFFFFFFFFFF) << 128,
      0x800000000000000080000000000000008000000000000000,
      0x842108421084210884210842108421088421084210842108,
      0x000000000000000100000000000000010000000000000001, M192,
      0x108421084210842142108421084210840842108421084210];
    for (uint256 i = 0; i < 11; ++i) {
      for (uint256 j = 0; j < 11; ++j) {
        assertEq(
          F.mul(_edge[i], _edge[j]),
          GF192.mulELoop(_edge[i] & M192, _edge[j] & M192), "E"
        );
        assertEq(
          F.mulK(_edge[i], _edge[j]),
          GF192.mulELoop(_edge[i] & M192, _edge[j] & GF192.MASK64), "K"
        );
      }
    }
  }

  /**
    What one call of each routine costs, between two readings of the gas: the
    prices `tools/settle_breakdown.py` multiplies the verifier's counts by.
  */
  function test_GasOfTheFieldRoutines () public {
    uint256 a =
      0x9e3779b97f4a7c15f39cc0605cedc8341082276bf3a27251f86c6a11d0c18e95 & M192;
    uint256 b =
      0xbf58476d1ce4e5b994d049bb133111eb2545f4914f6cdd1d85ebca6b9e3779b9 & M192;
    uint256[5] memory _spent;
    uint256 _sink;
    for (uint256 i = 0; i < 64; ++i) {
      uint256 _gas = gasleft();
      _sink ^= F.mul(a, b);
      _spent[0] += _gas - gasleft();
      _gas = gasleft();
      _sink ^= F.mulK(a, b);
      _spent[1] += _gas - gasleft();
      _gas = gasleft();
      _sink ^= F.kmul(a, b);
      _spent[2] += _gas - gasleft();
      _gas = gasleft();
      _sink ^= F.sq(a);
      _spent[3] += _gas - gasleft();
      _gas = gasleft();
      _sink ^= F.ksq(a);
      _spent[4] += _gas - gasleft();
      (a, b) = (b ^ _sink, a ^ (_sink >> 7));
    }
    assertTrue(_sink != 0);
    emit log_named_uint("E*E: mean gas", _spent[0] / 64);
    emit log_named_uint("E*K: mean gas", _spent[1] / 64);
    emit log_named_uint("K*K: mean gas", _spent[2] / 64);
    emit log_named_uint("E squared: mean gas", _spent[3] / 64);
    emit log_named_uint("K squared: mean gas", _spent[4] / 64);
  }
}

