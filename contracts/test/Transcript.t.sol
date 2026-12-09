// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { F } from "../src/verifier/F.sol";
import { T } from "../src/verifier/T.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title TranscriptTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The transcript's chain, a step at a time, against digests `cast keccak` gave
  of the bytes its documentation states: the seed, a step with nothing waiting,
  one with four scalars and one with one.

  @custom:date December 9th, 2026.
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

  /// The state after four scalars read from `FRONT` and a challenge.
  bytes32 constant FULL_STEP =
    0x6179d556a5baa34eacd6950278b3d2ed12215b540835f87dc45eb68301314aa9;

  /// The state after one scalar read from `FRONT` and a challenge.
  bytes32 constant ONE_STEP =
    0xc021198ae6381152d80ed9a6988f20644d78c0f24e5bc7e169080947f004d787;

  /// Sixty-four transport bytes, `00` through `3f`: four scalars.
  bytes constant FRONT =
    hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

  /**
    The seed, then a challenge with nothing waiting: the state's first sixteen
    bytes, as a scalar travels.
  */
  function test_SeedAndEmptyStep () public view {
    T.Tr memory t;
    T.init(t, IV, PUBLIC_INPUT);
    assertEq(bytes32(t.st), SEED, "seed");
    uint256 _gas = gasleft();
    uint256 _challenge = T.sample(t);
    _gas -= gasleft();
    assertEq(bytes32(t.st), EMPTY_STEP, "a step with nothing waiting");
    assertEq(_challenge, F.swap128(uint256(EMPTY_STEP) >> 128), "challenge");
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
    @return _ The gas the four scalars and their challenge cost.
    @return _ The gas the one scalar and its challenge cost.
  */
  function run (
    bytes calldata _front
  ) external view returns (bytes32, bytes32, uint256, uint256) {
    T.Tr memory t;
    T.init(t, IV, PUBLIC_INPUT);
    T.sample(t);
    uint256[] memory _words = T.store(t);
    T.load(t, _words, _front, _front[0:0]);
    uint256 _gas = gasleft();
    uint256[] memory _scalars = T.scalars(t, 4);
    T.sample(t);
    uint256 _gasFull = _gas - gasleft();
    bytes32 _full = bytes32(t.st);

    // A scalar is its sixteen transport bytes, reversed.
    require(_scalars[0] == 0x0f0e0d0c0b0a09080706050403020100, "scalar");

    // The slice again from its start: one scalar, then a challenge.
    T.load(t, T.store(t), _front, _front[0:0]);
    _gas = gasleft();
    T.scalar(t);
    T.sample(t);
    uint256 _gasOne = _gas - gasleft();
    bytes32 _one = bytes32(t.st);
    return (_full, _one, _gasFull, _gasOne);
  }

  /**
    Four scalars and a challenge, then one scalar and a challenge, read from
    calldata as a stage reads them.
  */
  function test_StepsWithScalars () public view {
    (bytes32 _full, bytes32 _one, uint256 _gasFull, uint256 _gasOne) = this.run(
      FRONT
    );
    assertEq(_full, FULL_STEP, "four scalars");
    assertEq(_one, ONE_STEP, "one scalar");
    console.log(
      "four scalars read and absorbed, and their challenge: %d gas", _gasFull
    );
    console.log(
      "one scalar read and absorbed, and its challenge: %d gas", _gasOne
    );
  }
}

