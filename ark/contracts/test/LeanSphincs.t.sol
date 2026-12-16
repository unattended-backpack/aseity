// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { IPQVerifier } from "../src/interfaces/IPQVerifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title leanSPHINCS Verifier Test
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The leanSPHINCS verifier at 160 bits, as `script/lean-sphincs/gen.py`
  writes it, against the Rust reference of leanVM (`lean_sphincs::verify`),
  case by case, on vectors `pqsa vectors` writes, each with the reference's
  verdict: upstream's known answer and rejected cases (forgeries of WOTS+C's
  target sum among them), the reference implementation's known answers, fresh
  signatures of the account's messages and of arbitrary ones, crossed key
  halves, and single-bit mutations of the key, the message and every region of
  the signature. Then the inputs the reference cannot express (a signature of
  the wrong length, nonzero bytes past a value), fuzzed bit flips, and the gas
  of a verification.

  @custom:date December 16th, 2026.
*/
contract LeanSphincsTest is
  Test {

  /**
    One vector; fields in alphabetical order, as forge decodes JSON.

    @param expected The result the reference gives.
    @param message The 40-byte message.
    @param name The case's name.
    @param publicKey The 40-byte public key.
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
    One case with one bit flipped; fields in alphabetical order.

    @param base The name of the case changed.
    @param expected The result the reference gives.
    @param field The field changed: 0 the public key, 1 the message, 2 the
      signature.
    @param mask The bit flipped.
    @param name The mutation's name.
    @param offset The byte of the field changed.
  */
  struct Mutation {
    string base;
    bool expected;
    uint256 field;
    uint256 mask;
    string name;
    uint256 offset;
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

  /// The verifier's artifact.
  string internal constant VERIFIER_ARTIFACT =
    "src/vendor/lean-sphincs/LeanSphincs.sol:LeanSphincs";

  /// The vectors.
  string internal constant VECTORS = "test/vectors/verify.json";

  /// The bytes of a signature.
  uint256 internal constant SIGNATURE_LENGTH = 6772;

  /// The bytes of a hash value, and of each half of a public key.
  uint256 internal constant N = 20;

  /// The bytes of a message.
  uint256 internal constant MESSAGE_LENGTH = 40;

  /// The verifier under test.
  IPQVerifier internal verifier;

  /// Deploy the verifier.
  function setUp () public {
    verifier = IPQVerifier(deployCode(VERIFIER_ARTIFACT));
  }

  /**
    The vectors' cases.

    @return _ The cases.
  */
  function _loadCases () internal view returns (Case[] memory) {
    return abi.decode(vm.parseJson(vm.readFile(VECTORS), ".cases"), (Case[]));
  }

  /**
    The vectors' mutations.

    @return _ The mutations.
  */
  function _loadMutations () internal view returns (Mutation[] memory) {
    return abi.decode(
      vm.parseJson(vm.readFile(VECTORS), ".mutations"), (Mutation[])
    );
  }

  /**
    The bytes `_from` to `_from + _length` of `_bytes`, at the start of a word.

    @param _bytes The bytes.
    @param _from The first byte.
    @param _length How many, at most 32.

    @return _output The word.
  */
  function _word (
    bytes memory _bytes,
    uint256 _from,
    uint256 _length
  ) internal pure returns (bytes32 _output) {
    require(_from + _length <= _bytes.length, "out of range");
    assembly {
      _output := mload(add(add(_bytes, 0x20), _from))
    }
    _output &= bytes32(~(type(uint256).max >> (8 * _length)));
  }

  /**
    A public key and a message as the verifier takes them.

    @param _publicKey The 40-byte public key.
    @param _message The 40-byte message.

    @return _ Their words.
  */
  function _toWords (
    bytes memory _publicKey,
    bytes memory _message
  ) internal pure returns (Words memory) {
    require(_publicKey.length == 2 * N, "not a public key");
    require(_message.length == MESSAGE_LENGTH, "not a message");
    return Words(
      _word(_publicKey, 0, N),
      _word(_publicKey, N, N),
      _word(_message, 0, 32),
      _word(_message, 32, MESSAGE_LENGTH - 32)
    );
  }

  /**
    A case as the verifier takes it.

    @param _case The case.

    @return _ Its words.
  */
  function _toWords (
    Case memory _case
  ) internal pure returns (Words memory) {
    return _toWords(_case.publicKey, _case.message);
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
    The case of a name.

    @param _cases The cases.
    @param _name The name.

    @return _ The case.
  */
  function _case (
    Case[] memory _cases,
    string memory _name
  ) internal pure returns (Case memory) {
    for (uint256 i = 0; i < _cases.length; i++) {
      if (keccak256(bytes(_cases[i].name)) == keccak256(bytes(_name))) {
        return _cases[i];
      }
    }
    revert(string.concat("no case ", _name));
  }

  /**
    The case of a name, from the vectors.

    @param _name The name.

    @return _ The case.
  */
  function _case (
    string memory _name
  ) internal view returns (Case memory) {
    return _case(_loadCases(), _name);
  }

  /**
    Every case gives the result the Rust reference gives, never a revert: 79
    cases, 29 of them valid signatures.
  */
  function test_vectors () public view {
    Case[] memory _all = _loadCases();
    assertEq(_all.length, 79);
    uint256 _accepted;
    for (uint256 i = 0; i < _all.length; i++) {
      bool _answer = _answers(_toWords(_all[i]), _all[i].signature);
      assertEq(_answer, _all[i].expected, _all[i].name);
      if (_answer) {
        _accepted++;
      }
    }
    assertEq(_accepted, 29);
  }

  /**
    Every mutation gives the result the Rust reference gives, never a revert:
    430 single-bit changes of each of two valid cases, over every byte of the
    public key and the message, every 20-byte value of the signature and every
    byte of each layer's counter.
  */
  function test_mutations () public view {
    Case[] memory _all = _loadCases();
    Mutation[] memory _changes = _loadMutations();
    assertEq(_changes.length, 860);
    for (uint256 i = 0; i < _changes.length; i++) {
      Mutation memory _change = _changes[i];
      Case memory _base = _case(_all, _change.base);
      assertTrue(_base.expected, _change.base);
      bytes memory _field = _change.field == 0
        ? _base.publicKey
        : _change.field == 1 ? _base.message : _base.signature;
      _field[_change.offset] ^= bytes1(uint8(_change.mask));
      assertEq(
        _answers(_toWords(_base), _base.signature), _change.expected,
        _change.name
      );
      _field[_change.offset] ^= bytes1(uint8(_change.mask));
    }
  }

  /**
    Each of the target-sum forgeries is among the vectors, and fails: upstream's
    (every chain opened at its digit, the digits summing to 374 or 376) and the
    reference implementation's.
  */
  function test_targetSumForgeries () public view {
    Case[] memory _all = _loadCases();
    string[3] memory _layers = ["0", "1", "2"];
    for (uint256 l = 0; l < 3; l++) {
      string[4] memory _names = [
        string.concat("upstream/reject/digit_sum_374_", _layers[l]),
        string.concat("upstream/reject/digit_sum_376_", _layers[l]),
        string.concat("reference/python_sum_below_layer", _layers[l]),
        string.concat("reference/python_sum_above_layer", _layers[l])
      ];
      for (uint256 s = 0; s < 4; s++) {
        Case memory _forgery = _case(_all, _names[s]);
        assertFalse(_forgery.expected);
        assertFalse(_answers(_toWords(_forgery), _forgery.signature));
      }
    }
  }

  /**
    A signature of the wrong length is refused, whether empty, a byte short, a
    byte long, or a word long, by a `false`, never a revert.
  */
  function test_length () public view {
    Case memory _valid = _case("fresh/0/0");
    Words memory _words = _toWords(_valid);
    assertTrue(_answers(_words, _valid.signature));
    assertFalse(_answers(_words, ""));
    bytes memory _short = new bytes(SIGNATURE_LENGTH - 1);
    for (uint256 i = 0; i < _short.length; i++) {
      _short[i] = _valid.signature[i];
    }
    assertFalse(_answers(_words, _short));
    assertFalse(_answers(_words, bytes.concat(_valid.signature, hex"00")));
    assertFalse(_answers(_words, bytes.concat(_valid.signature, bytes32(0))));
  }

  /**
    A word whose unused bytes are not zero is refused: each of the 12 bytes of
    the key's two words past their 20, and each of the 24 bytes of the
    message's second word past its eight, with its low bit and its high bit
    set. Refused by a `false`, never a revert.
  */
  function test_padding () public view {
    Case memory _valid = _case("fresh/1/1");
    Words memory _words = _toWords(_valid);
    assertTrue(_words.tail != bytes32(0));
    assertTrue(_answers(_words, _valid.signature));
    for (uint256 b = 0; b < 32; b++) {
      for (uint256 k = 0; k < 2; k++) {
        bytes32 _bit = bytes32(uint256(k == 0 ? 1 : 0x80) << (8 * (31 - b)));
        Words memory _bad = _toWords(_valid);
        if (b >= N) {
          _bad.seed |= _bit;
          assertFalse(_answers(_bad, _valid.signature));
          _bad = _toWords(_valid);
          _bad.root |= _bit;
          assertFalse(_answers(_bad, _valid.signature));
        }
        if (b >= MESSAGE_LENGTH - 32) {
          _bad = _toWords(_valid);
          _bad.tail |= _bit;
          assertFalse(_answers(_bad, _valid.signature));
        }
      }
    }
  }

  /**
    A valid signature of an arbitrary message, its last eight bytes nonzero, is
    accepted, as are the account's, whose last eight are zero.
  */
  function test_anyMessage () public view {
    Case[] memory _all = _loadCases();
    for (uint256 i = 0; i < 6; i++) {
      for (uint256 j = 0; j < 3; j++) {
        Case memory _valid = _case(
          _all,
          string.concat("fresh/", vm.toString(i), "/", vm.toString(j))
        );
        Words memory _words = _toWords(_valid);
        assertEq(_words.tail == bytes32(0), j == 0);
        assertTrue(_answers(_words, _valid.signature));
      }
    }
  }

  /**
    Every single-bit change to a valid signature fails.

    @param _bit The bit to flip.
  */
  function testFuzz_bitFlip (
    uint256 _bit
  ) public view {
    Case memory _valid = _case("fresh/2/0");
    _bit = bound(_bit, 0, SIGNATURE_LENGTH * 8 - 1);
    bytes memory _signature = _valid.signature;
    _signature[_bit / 8] ^= bytes1(uint8(2 ** (_bit % 8)));
    assertFalse(_answers(_toWords(_valid), _signature));
  }

  /**
    Every single-bit change to a signed message or to the public key fails.

    @param _bit The bit to flip, of the message then of the key.
  */
  function testFuzz_messageOrKeyFlip (
    uint256 _bit
  ) public view {
    Case memory _valid = _case("fresh/3/2");
    _bit = bound(_bit, 0, (MESSAGE_LENGTH + 2 * N) * 8 - 1);
    if (_bit < MESSAGE_LENGTH * 8) {
      _valid.message[_bit / 8] ^= bytes1(uint8(2 ** (_bit % 8)));
    } else {
      _bit -= MESSAGE_LENGTH * 8;
      _valid.publicKey[_bit / 8] ^= bytes1(uint8(2 ** (_bit % 8)));
    }
    assertFalse(_answers(_toWords(_valid), _valid.signature));
  }

  /**
    A signature under one key or of one message serves no other.
  */
  function test_wrongKeyOrMessage () public view {
    Case[] memory _all = _loadCases();
    Case memory _a = _case(_all, "fresh/3/0");
    Case memory _b = _case(_all, "fresh/4/0");
    Words memory _crossed = _toWords(_a);
    Words memory _other = _toWords(_b);
    _crossed.seed = _other.seed;
    assertFalse(_answers(_crossed, _a.signature));
    _crossed = _toWords(_a);
    _crossed.root = _other.root;
    assertFalse(_answers(_crossed, _a.signature));
    _crossed = _toWords(_a);
    _crossed.message = _other.message;
    assertFalse(_answers(_crossed, _a.signature));
  }

  /**
    The gas of one verification, as an external call from a frame of its own:
    the caller's memory small, as an account's is.

    @param _w The case's words.
    @param _signature The signature.

    @return _used The gas the call takes.
    @return _ok Whether it accepts.
  */
  function measure (
    Words calldata _w,
    bytes calldata _signature
  ) external view returns (uint256 _used, bool _ok) {
    uint256 _before = gasleft();
    _ok = verifier.verify(_w.seed, _w.root, _w.message, _w.tail, _signature);
    _used = _before - gasleft();
  }

  /**
    The gas of one verification: of an account's message, then of the known
    answer.
  */
  function test_gas () public view {
    string[2] memory _names = ["fresh/0/0", "upstream/known_answer"];
    for (uint256 i = 0; i < 2; i++) {
      Case memory _valid = _case(_names[i]);
      (uint256 _used, bool _ok) =
        this.measure(_toWords(_valid), _valid.signature);
      assertTrue(_ok);
      console.log(_names[i], "verify gas (external call):", _used);
      assertLt(_used, 120_000);
    }
  }
}
