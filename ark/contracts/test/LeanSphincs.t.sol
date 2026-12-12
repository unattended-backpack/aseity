// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { IPQVerifier } from "../src/interfaces/IPQVerifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title leanSPHINCS Verifier Test
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The vendored `ethereum/lean-sphincs` verifier, as this project builds it,
  against the Rust signer of leanVM, case by case, on vectors `pqsa vectors`
  writes: upstream's known answer, upstream's rejected cases (forgeries of
  WOTS+C's target sum among them), and fresh signatures. Then that the build
  is upstream's code, the inputs the account never sends, single-bit
  mutations of a valid signature, and the gas of a verification.

  @custom:date December 10th, 2026.
*/
contract LeanSphincsTest is
  Test {

  /**
    One vector; fields in alphabetical order, as forge decodes JSON.

    @param expected The result the reference gives.
    @param message The 36-byte message.
    @param name The case's name.
    @param publicKey The 36-byte public key.
    @param signature The signature.
  */
  struct Case {
    bool expected;
    bytes message;
    string name;
    bytes publicKey;
    bytes signature;
  }

  /**
    One case as the verifier takes it.

    @param seed The public key's first word.
    @param root The public key's second word.
    @param message The message's first word.
    @param tail The message's second word.
  */
  struct Words {
    bytes32 seed;
    bytes32 root;
    bytes32 message;
    bytes32 tail;
  }

  /// The verifier's artifact, `ethereum/lean-sphincs`'s contract.
  string internal constant VERIFIER_ARTIFACT =
    "src/vendor/lean-sphincs/LeanSphincs.sol:LeanSphincs";

  /**
    The hash of the verifier's runtime code without its trailing metadata, as
    upstream's own `forge build` makes it at commit `28e21de`. The metadata
    hashes the source's path, which differs here; every instruction must not.
  */
  bytes32 internal constant UPSTREAM_CODE_HASH =
    0xb346119d9f63c0329ee49fe002624a0daca7f42a0124973ad890a01d35c26058;

  /// The bytes of a signature.
  uint256 internal constant SIGNATURE_LENGTH = 5646;

  /// The verifier under test.
  IPQVerifier internal verifier;

  /// The vectors.
  Case[] internal cases;

  /// Deploy the verifier and load the vectors.
  function setUp () public {
    verifier = IPQVerifier(deployCode(VERIFIER_ARTIFACT));
    string memory _json = vm.readFile("test/vectors/verify.json");
    Case[] memory _loaded =
      abi.decode(vm.parseJson(_json, ".cases"), (Case[]));
    for (uint256 i = 0; i < _loaded.length; i++) {
      cases.push(_loaded[i]);
    }
  }

  /**
    Split 36 bytes into two words: the first 32, then the last four at the start
    of a word.

    @param _bytes The 36 bytes.
    @param _from Where the second word starts: 32 for a message, 18 for a key.

    @return _ The first word.
    @return _ The second word.
  */
  function _words (
    bytes memory _bytes,
    uint256 _from
  ) internal pure returns (bytes32, bytes32) {
    bytes32 _firstOutput;
    bytes32 _secondOutput;
    require(_bytes.length == 36, "not 36 bytes");
    assembly {
      _firstOutput := mload(add(_bytes, 0x20))
      _secondOutput := mload(add(add(_bytes, 0x20), _from))
    }
    uint256 _keep = 36 - _from;
    _secondOutput &= bytes32(~(type(uint256).max >> (8 * _keep)));
    return (_firstOutput, _secondOutput);
  }

  /**
    A case as the verifier takes it.

    @param _case The case.

    @return _ Its words.
  */
  function _toWords (
    Case memory _case
  ) internal pure returns (Words memory) {
    (bytes32 _seed, bytes32 _root) = _words(_case.publicKey, 18);
    _seed &= bytes32(~uint256(type(uint112).max));
    (bytes32 _message, bytes32 _tail) = _words(_case.message, 32);
    return Words(_seed, _root, _message, _tail);
  }

  /**
    The verifier's answer, or false if it reverts.

    @param _words The case's words.
    @param _signature The signature.

    @return _ Whether it accepts.
  */
  function _accepts (
    Words memory _words,
    bytes memory _signature
  ) internal view returns (bool) {
    try verifier.verify(
      _words.seed, _words.root, _words.message, _words.tail, _signature
    ) returns (bool _valid) {
      return _valid;
    } catch {
      return false;
    }
  }

  /**
    The verifier's answer, called without catching: the test fails if it
    reverts.

    @param _words The case's words.
    @param _signature The signature.

    @return _ Whether it accepts.
  */
  function _answers (
    Words memory _words,
    bytes memory _signature
  ) internal view returns (bool) {
    return verifier.verify(
      _words.seed, _words.root, _words.message, _words.tail, _signature
    );
  }

  /**
    The vector of a name.

    @param _name The name.

    @return _ The vector.
  */
  function _case (
    string memory _name
  ) internal view returns (Case memory) {
    for (uint256 i = 0; i < cases.length; i++) {
      if (keccak256(bytes(cases[i].name)) == keccak256(bytes(_name))) {
        return cases[i];
      }
    }
    revert(string.concat("no case ", _name));
  }

  /// Every vector gives the result the Rust reference gives.
  function test_vectors () public view {
    assertEq(cases.length, 34);
    for (uint256 i = 0; i < cases.length; i++) {
      assertEq(
        _accepts(_toWords(cases[i]), cases[i].signature), cases[i].expected,
        cases[i].name
      );
    }
  }

  /// The build is upstream's code, instruction for instruction.
  function test_upstreamCode () public view {
    bytes memory _code = address(verifier).code;
    uint256 _metadata =
      uint16(
        bytes2(
          abi.encodePacked(_code[_code.length - 2], _code[_code.length - 1])
        )
      ) + 2;
    bytes memory _body = new bytes(_code.length - _metadata);
    for (uint256 i = 0; i < _body.length; i++) {
      _body[i] = _code[i];
    }
    assertEq(keccak256(_body), UPSTREAM_CODE_HASH);
  }

  /// Each of the target-sum forgeries is among the vectors, and fails.
  function test_targetSumForgeries () public view {
    string[3] memory _layers = ["0", "1", "2"];
    for (uint256 l = 0; l < 3; l++) {
      for (uint256 s = 0; s < 2; s++) {
        Case memory _forgery =
          _case(
            string.concat(
              "upstream/reject/digit_sum_", s == 0 ? "339_" : "341_", _layers[l]
            )
          );
        assertFalse(_accepts(_toWords(_forgery), _forgery.signature));
      }
    }
  }

  /**
    A signature of the wrong length is refused, whether short, long, or empty,
    by a `false`, never a revert.
  */
  function test_length () public view {
    Case memory _valid = _case("fresh/0");
    Words memory _words = _toWords(_valid);
    assertTrue(_answers(_words, _valid.signature));
    bytes memory _long = bytes.concat(_valid.signature, hex"00");
    assertFalse(_answers(_words, _long));
    bytes memory _short = new bytes(SIGNATURE_LENGTH - 1);
    for (uint256 i = 0; i < _short.length; i++) {
      _short[i] = _valid.signature[i];
    }
    assertFalse(_answers(_words, _short));
    assertFalse(_answers(_words, ""));
  }

  /**
    A word whose unused bytes are not zero is refused: the key's two words past
    their 18 bytes, and the message's second word past its four. Refused by a
    `false`, never a revert.
  */
  function test_padding () public view {
    Case memory _valid = _case("fresh/1");
    Words memory _words = _toWords(_valid);
    assertTrue(_answers(_words, _valid.signature));
    Words memory _bad = _toWords(_valid);
    _bad.seed |= bytes32(uint256(1));
    assertFalse(_answers(_bad, _valid.signature));
    _bad = _toWords(_valid);
    _bad.root |= bytes32(uint256(1));
    assertFalse(_answers(_bad, _valid.signature));
    _bad = _toWords(_valid);
    _bad.tail |= bytes32(uint256(1));
    assertFalse(_answers(_bad, _valid.signature));
  }

  /**
    Every single-bit change to a valid signature fails.

    @param _bit The bit to flip.
  */
  function testFuzz_bitFlip (
    uint256 _bit
  ) public view {
    Case memory _valid = _case("fresh/2");
    _bit = bound(_bit, 0, SIGNATURE_LENGTH * 8 - 1);
    bytes memory _signature = _valid.signature;
    _signature[_bit / 8] ^= bytes1(uint8(2 ** (_bit % 8)));
    assertFalse(_accepts(_toWords(_valid), _signature));
  }

  /// A signature under one key or of one message serves no other.
  function test_wrongKeyOrMessage () public view {
    Case memory _a = _case("fresh/3");
    Case memory _b = _case("fresh/4");
    Words memory _crossed = _toWords(_a);
    Words memory _other = _toWords(_b);
    _crossed.seed = _other.seed;
    _crossed.root = _other.root;
    assertFalse(_accepts(_crossed, _a.signature));
    _crossed = _toWords(_a);
    _crossed.message = _other.message;
    assertFalse(_accepts(_crossed, _a.signature));
  }

  /// The gas of one verification, as an external call.
  function test_gas () public view {
    Case memory _valid = _case("upstream/known_answer");
    Words memory _w = _toWords(_valid);
    uint256 _before = gasleft();
    bool _ok =
      verifier.verify(_w.seed, _w.root, _w.message, _w.tail, _valid.signature);
    uint256 _used = _before - gasleft();
    assertTrue(_ok);
    console.log("leanSPHINCS verify gas (external call):", _used);
    assertLt(_used, 100_000);
  }
}

