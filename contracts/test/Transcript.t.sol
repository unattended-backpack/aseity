// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { GrindingNonce } from "../src/verifier/Errors.sol";
import { F } from "../src/verifier/F.sol";
import { T } from "../src/verifier/T.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title TranscriptTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The transcript's chain, a step at a time, against `keccak256` of the bytes
  `transcript.rs` states, written out here byte by byte: the seed, a step with
  nothing waiting, one with four scalars (two blocks), one with one, a digest
  and a grind. Then the opening of a real proof against the Rust verifier's
  trace of its sponge (`crates/portgen`).

  @custom:date December 16th, 2026.
*/
contract TranscriptTest is
  Test {

  /// The transcript's IV: a pattern, every byte `11`.
  bytes32 constant IV =
    0x1111111111111111111111111111111111111111111111111111111111111111;

  /// The public input the seed absorbs: every byte `22`.
  bytes32 constant PUBLIC_INPUT =
    0x2222222222222222222222222222222222222222222222222222222222222222;

  /// The state `T.init` gives from `IV` and `PUBLIC_INPUT`.
  bytes32 constant SEED =
    0x2ce4977979a775f1c3f522216822600b1c8f1b521dccadcd23b698a9123447cf;

  /// The state after the seed and one step with nothing waiting.
  bytes32 constant EMPTY_STEP =
    0x11373ecee0bae392c9a12b49d7bb20017cdce6ba2c54315f16f1296f0d07f4aa;

  /// A sent scalar's tag, as the little-endian lane a step hashes.
  bytes8 constant OBSERVED = 0x0100000000000000;

  /// A grind nonce's tag, as the little-endian lane a step hashes.
  bytes8 constant NONCE = 0x0400000000000000;

  /// The fixture of a real proof, and the proof.
  string constant FIXTURE = "../artifacts/phase1/preimage.rate4.json";

  /// The proof `FIXTURE` is of.
  string constant PROOF = "../artifacts/phase0/preimage.rate4.proof";

  /**
    Ninety-six transport bytes, `00` through `5f`: four scalars.

    @return _ The bytes.
  */
  function front () private pure returns (bytes memory) {
    bytes memory _bytesOutput = new bytes(96);
    for (uint256 i = 0; i < 96; ++i) {
      _bytesOutput[i] = bytes1(uint8(i));
    }
    return _bytesOutput;
  }

  /**
    The challenge a state gives, read the plain way: its four little-endian
    lanes, `(lane0 + lane3, lane1 + lane3, lane2)`.

    @param _state The state.

    @return _ The challenge, an element of E.
  */
  function challengeOf (
    bytes32 _state
  ) private pure returns (uint256) {
    uint256[4] memory _lane;
    for (uint256 i = 0; i < 4; ++i) {
      _lane[i] = F.swap64(uint256(_state) >> (192 - 64 * i));
    }
    return (_lane[0] ^ _lane[3]) | ((_lane[1] ^ _lane[3]) << 64) | (
      _lane[2] << 128
    );
  }

  /**
    The seed and a step with nothing waiting are the hashes of `iv || public
    input || ff 00 00 00` and `state || 00 00 00 00`, and the challenge is the
    map of the state's lanes.
  */
  function test_SeedAndEmptyStep () public view {
    T.Tr memory t;
    T.init(t, IV, PUBLIC_INPUT);
    assertEq(bytes32(t.st), SEED, "seed");
    assertEq(
      SEED, keccak256(abi.encodePacked(IV, PUBLIC_INPUT, hex"ff000000")),
      "the seed's bytes"
    );
    uint256 _gas = gasleft();
    uint256 _challenge = T.sample(t);
    _gas -= gasleft();
    assertEq(bytes32(t.st), EMPTY_STEP, "a step with nothing waiting");
    assertEq(
      EMPTY_STEP, keccak256(abi.encodePacked(SEED, hex"00000000")),
      "the empty step's bytes"
    );
    assertEq(_challenge, challengeOf(EMPTY_STEP), "challenge");
    assertEq(t.perms, 2);
    console.log("a challenge with nothing waiting: %d gas", _gas);
  }

  /**
    Seeds the transcript and takes a challenge; then reads four scalars from
    `_front` and takes a challenge; then reloads `_front` from its start and
    reads one scalar and takes a challenge. External so that `_front` is
    calldata, as a stage reads it.

    @param _front The transport bytes the scalars are read from.

    @return _ The state after the four scalars and their challenge.
    @return _ The state after the one scalar and its challenge.
    @return _ The two challenges.
    @return _ The permutations counted after each.
    @return _ The gas the four scalars and their challenge cost, then the one.
  */
  function run (
    bytes calldata _front
  ) external view returns (
    bytes32,
    bytes32,
    uint256[2] memory,
    uint256[2] memory,
    uint256[2] memory
  ) {
    uint256[2] memory _challenges;
    uint256[2] memory _perms;
    uint256[2] memory _gasOutput;
    T.Tr memory t;
    T.init(t, IV, PUBLIC_INPUT);
    T.sample(t);
    T.load(t, T.store(t), _front, _front[0:0]);
    uint256 _gas = gasleft();
    uint256[] memory _scalars = T.scalars(t, 4);
    _challenges[0] = T.sample(t);
    _gasOutput[0] = _gas - gasleft();
    _perms[0] = t.perms;
    bytes32 _full = bytes32(t.st);

    // A scalar is its three little-endian limbs.
    require(
      _scalars[0] == 0x17161514131211100f0e0d0c0b0a09080706050403020100,
      "scalar"
    );

    // The slice again from its start: one scalar, then a challenge.
    T.load(t, T.store(t), _front, _front[0:0]);
    _gas = gasleft();
    T.scalar(t);
    _challenges[1] = T.sample(t);
    _gasOutput[1] = _gas - gasleft();
    _perms[1] = t.perms;
    return (_full, bytes32(t.st), _challenges, _perms, _gasOutput);
  }

  /**
    Four scalars and a challenge (172 bytes, the count as an 8-byte word after
    the third scalar, two permutations), then one scalar and a challenge (68
    bytes), read from calldata as a stage reads them.
  */
  function test_StepsWithScalars () public view {
    bytes memory _front = front();
    (
      bytes32 _full,
      bytes32 _one,
      uint256[2] memory _challenges,
      uint256[2] memory _perms,
      uint256[2] memory _gas
    ) = this.run(_front);
    bytes memory _four = abi.encodePacked(
      EMPTY_STEP, slice(_front, 0, 24), OBSERVED, slice(_front, 24, 24),
      OBSERVED, slice(_front, 48, 24), OBSERVED, bytes8(0x0400000000000000),
      slice(_front, 72, 24), OBSERVED, hex"04000000"
    );
    assertEq(_four.length, 172);
    assertEq(_full, keccak256(_four), "four scalars");
    assertEq(_challenges[0], challengeOf(_full), "their challenge");
    assertEq(_perms[0], 4, "a step of four scalars is two permutations");
    bytes memory _single = abi.encodePacked(
      _full, slice(_front, 0, 24), OBSERVED, hex"01000000"
    );
    assertEq(_single.length, 68);
    assertEq(_one, keccak256(_single), "one scalar");
    assertEq(_challenges[1], challengeOf(_one), "its challenge");
    assertEq(_perms[1], 5);
    console.log(
      "four scalars read and absorbed, and their challenge: %d gas", _gas[0]
    );
    console.log("one scalar read and absorbed, and its challenge: %d gas", _gas[1]
    );
  }

  /**
    `length` bytes of `data` from `from`.

    @param _data The bytes.
    @param _from The first byte.
    @param _length How many.

    @return _ The slice.
  */
  function slice (
    bytes memory _data,
    uint256 _from,
    uint256 _length
  ) private pure returns (bytes memory) {
    bytes memory _outOutput = new bytes(_length);
    for (uint256 i = 0; i < _length; ++i) {
      _outOutput[i] = _data[_from + i];
    }
    return _outOutput;
  }

  /**
    Reads a digest, then grinds `bits` with the nonce that follows it, and
    takes the challenge the grind drew. External so that `_front` is calldata.

    @param _front A digest, then a nonce.
    @param _bits The grind's bits.

    @return _ The digest read.
    @return _ The state after the grind.
    @return _ The challenge `sample` returns after it.
  */
  function grind (
    bytes calldata _front,
    uint256 _bits
  ) external pure returns (bytes32, bytes32, uint256) {
    T.Tr memory t;
    T.init(t, IV, PUBLIC_INPUT);
    T.load(t, T.store(t), _front, _front[0:0]);
    bytes32 _digest = T.digest(t);
    T.grind(t, _bits);
    bytes32 _state = bytes32(t.st);
    uint256 _challenge = T.sample(t);
    require(bytes32(t.st) == _state, "the ground challenge takes no step");
    require(T.consumed(t), "the slice is read");
    return (_digest, _state, _challenge);
  }

  /**
    A digest is absorbed as its two halves, each a scalar whose top limb is
    zero; a nonce with its own tag; and the grind's proof of work is the fourth
    lane of the step's digest. A nonce whose proof of work falls short is
    refused.
  */
  function test_DigestAndGrind () public {
    bytes32 _digest = keccak256("a digest");
    bytes memory _nonce = new bytes(24);
    uint256 _bits = 6;
    for (uint256 k = 0; k < 256; ++k) {
      _nonce[0] = bytes1(uint8(k));
      bytes32 _expected = keccak256(
        abi.encodePacked(
          SEED, bytes16(_digest), bytes8(0), OBSERVED, bytes16(_digest << 128),
          bytes8(0), OBSERVED, _nonce, NONCE, hex"03000000"
        )
      );
      uint256 _work = F.swap64(uint256(_expected));
      bytes memory _front = abi.encodePacked(_digest, _nonce);
      if (_work & ((1 << _bits) - 1) != 0) {
        vm.expectRevert(GrindingNonce.selector);
        this.grind(_front, _bits);
        continue;
      }
      (bytes32 _read, bytes32 _state, uint256 _challenge) = this.grind(
        _front, _bits
      );
      assertEq(_read, _digest, "the digest");
      assertEq(_state, _expected, "the grind's step");
      assertEq(_challenge, challengeOf(_expected), "the ground challenge");
      return;
    }
    revert("no nonce of 256 passes a 6-bit grind");
  }

  /**
    Walks the opening of `_proof` as the verifier does: the announced sizes,
    eight scalars; the commitment's root, a digest; its OOD point, `stackLog`
    challenges; and its value, a scalar. After each it holds the state to the
    Rust verifier's trace at as many permutations.

    @param _proof The proof.
    @param _iv The program's IV.
    @param _publicInput The public input.
    @param _stackLog The committed stack's log size.
    @param _lanes The state after each of the Rust verifier's permutations.

    @return _ How many states it held to the trace.
  */
  function opening (
    bytes calldata _proof,
    bytes32 _iv,
    bytes32 _publicInput,
    uint256 _stackLog,
    bytes32[] calldata _lanes
  ) external pure returns (uint256) {
    uint256 _checkedOutput;
    T.Tr memory t;
    T.init(t, _iv, _publicInput);
    T.load(t, T.store(t), _proof, _proof[0:0]);
    require(bytes32(t.st) == _lanes[t.perms - 1], "the seed");
    ++_checkedOutput;
    for (uint256 i = 0; i < 8; ++i) {
      T.scalar(t);
      require(bytes32(t.st) == _lanes[t.perms - 1], "an announced size");
      ++_checkedOutput;
    }
    T.digest(t);
    require(bytes32(t.st) == _lanes[t.perms - 1], "the root");
    ++_checkedOutput;
    for (uint256 i = 0; i < _stackLog; ++i) {
      T.sample(t);
      require(bytes32(t.st) == _lanes[t.perms - 1], "the OOD point");
      ++_checkedOutput;
    }
    T.scalar(t);
    T.sample(t);
    require(bytes32(t.st) == _lanes[t.perms - 1], "the OOD value");
    return _checkedOutput + 1;
  }

  /// A real proof's opening against the Rust verifier's sponge trace.
  function test_OpeningOfARealProofFollowsTheTrace () public view {
    string memory _json = vm.readFile(FIXTURE);
    uint256 _checked = this.opening(
      vm.readFileBinary(PROOF), vm.parseJsonBytes32(_json, ".iv"),
      vm.parseJsonBytes32(_json, ".public_input"),
      vm.parseJsonUint(_json, ".stack_log"),
      vm.parseJsonBytes32Array(_json, ".perm_lanes")
    );
    console.log("%d states held to the Rust verifier's trace", _checked);
  }
}
