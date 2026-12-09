// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { GF128 } from "../src/GF128.sol";
import { KeccakF } from "../src/KeccakF.sol";
import { stdJson } from "forge-std/StdJson.sol";
import { Test } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title PrimitivesTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The two primitives against the reference: `artifacts/phase0/vectors.json`,
  written by `crates/measure` from the vendored verifier's field and the
  vendored Keccak-f.

  @custom:date December 9th, 2026.
*/
contract PrimitivesTest is
  Test {
  using stdJson for string;

  /// The text of `artifacts/phase0/vectors.json`.
  string private json;

  /// Reads the vector file once for every test.
  function setUp () public {
    json = vm.readFile("../artifacts/phase0/vectors.json");
  }

  /**
    The two carry-less products agree, and both K products, by the bit loop and
    by integer multiplication, equal the verifier's.
  */
  function test_KProductsMatchTheVerifier () public view {
    uint256[] memory a = json.readUintArray(".kmul_a");
    uint256[] memory b = json.readUintArray(".kmul_b");
    uint256[] memory c = json.readUintArray(".kmul_c");
    assertGt(a.length, 300);
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(
        GF128.clmulLoop(a[i], b[i]), GF128.clmulHoles(a[i], b[i]),
        "the two carry-less products differ"
      );
      assertEq(GF128.mulKLoop(a[i], b[i]), c[i], "K product, bit loop");
      assertEq(
        GF128.mulKHoles(a[i], b[i]), c[i], "K product, integer multiplication"
      );
    }
  }

  /**
    Both E products equal the verifier's, the product commutes, and an element
    times itself is the verifier's square.
  */
  function test_EProductsMatchTheVerifier () public view {
    uint256[] memory a = json.readUintArray(".emul_a");
    uint256[] memory b = json.readUintArray(".emul_b");
    uint256[] memory c = json.readUintArray(".emul_c");
    uint256[] memory _squares = json.readUintArray(".esquare");
    assertGt(a.length, 300);
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(GF128.mulELoop(a[i], b[i]), c[i], "E product, bit loop");
      assertEq(
        GF128.mulEHoles(a[i], b[i]), c[i], "E product, integer multiplication"
      );
      assertEq(GF128.mulEHoles(b[i], a[i]), c[i], "E product commutes");
      assertEq(GF128.mulEHoles(a[i], a[i]), _squares[i], "E square");
    }
  }

  /**
    Each element times the verifier's inverse of it is one, and zero's "inverse"
    times zero is zero.
  */
  function test_EInversesMultiplyToOne () public view {
    uint256[] memory a = json.readUintArray(".emul_a");
    uint256[] memory _inverses = json.readUintArray(".einv");
    for (uint256 i = 0; i < a.length; ++i) {
      assertEq(
        GF128.mulEHoles(a[i], _inverses[i]), a[i] == 0 ? 0 : 1, "a * a^-1"
      );
    }
  }

  /**
    Unpacks a Keccak-f state from the vector file's bytes: 25 lanes of 8 bytes,
    each big-endian, as `crates/measure` writes them.

    @param _lanes The state's 200 bytes.

    @return _ The 25 lanes, one per word, in order.
  */
  function load (
    bytes memory _lanes
  ) private pure returns (uint256[25] memory) {
    uint256[25] memory _stateOutput;
    require(_lanes.length == 200, "a state is 25 lanes of 8 bytes");
    for (uint256 i = 0; i < 25; ++i) {
      uint256 _word;
      assembly ("memory-safe") {
        _word := shr(192, mload(add(add(_lanes, 32), shl(3, i))))
      }
      _stateOutput[i] = _word;
    }
    return _stateOutput;
  }

  /**
    Our Keccak-f permutation maps each reference input state to its reference
    output, lane for lane.
  */
  function test_KeccakFMatchesTheReference () public view {
    bytes[] memory _inputs = json.readBytesArray(".keccakf_in");
    bytes[] memory _outputs = json.readBytesArray(".keccakf_out");
    assertGt(_inputs.length, 30);
    for (uint256 i = 0; i < _inputs.length; ++i) {
      uint256[25] memory _state = load(_inputs[i]);
      uint256[25] memory _want = load(_outputs[i]);
      KeccakF.permute(_state);
      for (uint256 _lane = 0; _lane < 25; ++_lane) {
        assertEq(_state[_lane], _want[_lane], "Keccak-f lane");
      }
    }
  }

  /**
    Keccak-256 built on our permutation equals the opcode: at the block edges,
    and on fuzzed inputs below.
  */
  function test_Keccak256FromThePermutationMatchesTheOpcode () public pure {
    uint16[12] memory _lengths =
      [0, 1, 31, 32, 64, 135, 136, 137, 271, 272, 273, 1000];
    for (uint256 k = 0; k < _lengths.length; ++k) {
      bytes memory _data = new bytes(_lengths[k]);
      for (uint256 i = 0; i < _data.length; ++i) {
        _data[i] = bytes1(uint8(i * 131 + k * 17 + 1));
      }
      assertEq(KeccakF.hash(_data), keccak256(_data), "Keccak-256");
    }
  }

  /**
    Keccak-256 built on our permutation equals the opcode on fuzzed inputs of up
    to 600 bytes.

    @param _data The bytes to hash.
  */
  function testFuzz_Keccak256FromThePermutationMatchesTheOpcode (
    bytes memory _data
  ) public pure {
    vm.assume(_data.length <= 600);
    assertEq(KeccakF.hash(_data), keccak256(_data));
  }

  /**
    Gas of each primitive, call overhead kept out: operands are on the stack
    before the meter starts.
  */
  function test_GasOfThePrimitives () public {
    uint256[] memory a = json.readUintArray(".emul_a");
    uint256[] memory b = json.readUintArray(".emul_b");
    uint256 n = a.length;
    uint256 _sink;
    uint256[4] memory _total;
    uint256[4] memory _worst;
    for (uint256 i = 0; i < n; ++i) {
      (uint256 x, uint256 y) = (a[i], b[i]);
      uint256 _gas = gasleft();
      _sink ^= GF128.mulELoop(x, y);
      _gas -= gasleft();
      (_total[0], _worst[0]) = (_total[0] + _gas,
      _gas > _worst[0] ? _gas : _worst[0]);
      _gas = gasleft();
      _sink ^= GF128.mulEHoles(x, y);
      _gas -= gasleft();
      (_total[1], _worst[1]) = (_total[1] + _gas,
      _gas > _worst[1] ? _gas : _worst[1]);
      (x, y) = (x & GF128.MASK64, y & GF128.MASK64);
      _gas = gasleft();
      _sink ^= GF128.mulKLoop(x, y);
      _gas -= gasleft();
      (_total[2], _worst[2]) = (_total[2] + _gas,
      _gas > _worst[2] ? _gas : _worst[2]);
      _gas = gasleft();
      _sink ^= GF128.mulKHoles(x, y);
      _gas -= gasleft();
      (_total[3], _worst[3]) = (_total[3] + _gas,
      _gas > _worst[3] ? _gas : _worst[3]);
    }
    emit log_named_uint("E*E, bit loop: mean gas", _total[0] / n);
    emit log_named_uint("E*E, bit loop: worst gas", _worst[0]);
    emit log_named_uint("E*E, integer multiplication: mean gas", _total[1] / n);
    emit log_named_uint("E*E, integer multiplication: worst gas", _worst[1]);
    emit log_named_uint("K*K, bit loop: mean gas", _total[2] / n);
    emit log_named_uint("K*K, bit loop: worst gas", _worst[2]);
    emit log_named_uint("K*K, integer multiplication: mean gas", _total[3] / n);
    emit log_named_uint("K*K, integer multiplication: worst gas", _worst[3]);
    bytes[] memory _inputs = json.readBytesArray(".keccakf_in");
    uint256 _permutations;
    uint256 _worstPermutation;
    for (uint256 i = 0; i < _inputs.length; ++i) {
      uint256[25] memory _state = load(_inputs[i]);
      uint256 _gas = gasleft();
      KeccakF.permute(_state);
      _gas -= gasleft();
      _sink ^= _state[0];
      (_permutations, _worstPermutation) = (_permutations + _gas,
      _gas > _worstPermutation ? _gas : _worstPermutation);
    }
    emit log_named_uint("Keccak-f: mean gas", _permutations / _inputs.length);
    emit log_named_uint("Keccak-f: worst gas", _worstPermutation);
    assertTrue(_sink != 0);
  }
}

