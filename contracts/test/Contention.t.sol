// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub, Fact, Step as Move, NothingSettled } from "../src/hub/Hub.sol";
import { Codec } from "../src/machine/Codec.sol";
import { Opening } from "../src/hub/Outbox.sol";
import { Opened } from "./Opened.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test } from "forge-std/Test.sol";

/// Finds every verification finished: the hub's own rules, with no proof.
contract Believer {
  function verifiedCommitted (
    bytes32,
    bytes32,
    bytes32,
    bytes32
  ) external pure returns (bool) {
    return true;
  }
}

/**
  Contention between landings, with every root believed: a run checkpointed into
  two steps survives a rival landing its prefix.
*/
contract ContentionTest is Test {

  Hub hub;
  bytes32 constant KIND = keccak256("kind");
  bytes32 constant GENESIS = keccak256("genesis");
  uint256 plain;

  function setUp () public {
    hub = new Hub(
      Verifier(address(new Believer())),
      Program({ iv: 0, logBytecode: 0, root: 0, logInvRate: 0 })
    );
    plain = hub.create(KIND, GENESIS, "plain");
  }

  function config (uint256 _machine) internal view returns (bytes32 _c) {
    (, _c, , , ) = hub.machines(_machine);
  }

  function inboxOf (uint256 _machine) internal view returns (bytes32 _i) {
    (, , _i, , ) = hub.machines(_machine);
  }

  /// The name of each configuration a step here reaches, by its hash (`Opened`).
  mapping (bytes32 => bytes32) internal labels;

  /// The configuration a name stands for: the genesis as it is, any other the
  /// hash of an envelope that owes nothing (`Opened`).
  function named (
    bytes32 _label
  ) internal returns (bytes32 _configuration) {
    if (_label == GENESIS) {
      return GENESIS;
    }
    _configuration = Opened.configuration(_label);
    labels[_configuration] = _label;
  }

  function step (
    uint256 _machine,
    bytes32 _before,
    bytes32 _after,
    bytes32 _consumed,
    uint256 _queue
  ) internal returns (Move memory) {
    return Move({
      machine: _machine, before: named(_before), afterwards: named(_after),
      consumed: _consumed, queue: _queue
    });
  }

  function steps1 (Move memory _s) internal pure returns (Move[] memory _m) {
    _m = new Move[](1);
    _m[0] = _s;
  }

  /// A shape for `steps` steps then `facts` facts: one list, or the one word.
  function shape (
    uint256 _steps,
    uint256 _facts
  ) internal pure returns (bytes memory _s) {
    uint256 n = _steps + _facts;
    _s = new bytes(n == 1 ? 1 : n + 1);
    for (uint256 k = 0; k < _facts; ++k) {
      _s[_steps + k] = bytes1(uint8(1));
    }
    if (n > 1) {
      _s[n] = bytes1(uint8(2 + n - 1));
    }
  }

  function settle (
    Move[] memory _steps,
    Fact[] memory _facts
  ) internal {
    Opening[] memory _openings = new Opening[](_steps.length);
    for (uint256 k = 0; k < _steps.length; ++k) {
      _openings[k] = Opened.opening(labels[_steps[k].afterwards]);
    }
    hub.settleTree(
      _steps, _facts, shape(_steps.length, _facts.length), new uint256[](0), 0,
      _openings
    );
  }

  function test_a_checkpoint_survives_a_rival_landing_the_prefix () public {
    hub.post(plain, address(this), 0, "one1");
    hub.post(plain, address(this), 0, "two2");
    (bytes32 _c0, ) = hub.queue(plain, 0);
    (bytes32 _c1, ) = hub.queue(plain, 1);
    bytes32 _i1 = Codec.hash(0, _c0);
    bytes32 _i2 = Codec.hash(_i1, _c1);
    // The rival lands the first message alone.
    settle(
      steps1(step(plain, GENESIS, "x1", _i1, 1)), new Fact[](0)
    );
    // One chained step over both: lost whole.
    vm.expectRevert(NothingSettled.selector);
    settle(
      steps1(step(plain, GENESIS, "x2", _i2, 2)), new Fact[](0)
    );
    // The same run as two steps: the second still applies.
    Move[] memory _two = new Move[](2);
    _two[0] = step(plain, GENESIS, "x1", _i1, 1);
    _two[1] = step(plain, "x1", "x2", _i2, 2);
    settle(_two, new Fact[](0));
    assertEq(config(plain), Opened.configuration("x2"));
    assertEq(inboxOf(plain), _i2);
  }
}
