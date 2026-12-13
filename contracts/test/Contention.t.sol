// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import {
  Hub, Entry, Fact, Route, Step as Move, NotAccepted, LateFact,
  NothingSettled, UnknownFacts
} from "../src/hub/Hub.sol";
import { Codec } from "../src/machine/Codec.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test, console } from "forge-std/Test.sol";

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
  What `docs/contention.md` builds into the hub, with every root believed: facts
  routed to the queues of machines that take them, the queue's own runs
  settling with no staging, the order rule between routed facts and batched
  messages, staged fact entries and what they need, and checkpointed steps.
*/
contract ContentionTest is Test {

  Hub hub;
  bytes32 constant KIND = keccak256("kind");
  bytes32 constant GENESIS = keccak256("genesis");
  bytes32 constant PROGRAM = keccak256("the shielded fact program");
  bytes32 constant OTHER = keccak256("another fact program");
  uint256 plain;
  uint256 takes;

  function setUp () public {
    hub = new Hub(
      Verifier(address(new Believer())),
      Program({ iv: 0, logBytecode: 0, root: 0, logInvRate: 0 })
    );
    plain = hub.create(KIND, GENESIS, "plain", bytes32(0));
    takes = hub.create(KIND, GENESIS, "takes facts", PROGRAM);
  }

  function config (uint256 _machine) internal view returns (bytes32 _c) {
    (, _c, , , ) = hub.machines(_machine);
  }

  function taken (uint256 _machine) internal view returns (uint256 _t) {
    (, , , , _t) = hub.machines(_machine);
  }

  function inboxOf (uint256 _machine) internal view returns (bytes32 _i) {
    (, , _i, , ) = hub.machines(_machine);
  }

  function facts1 (
    bytes32 _program,
    bytes32 _fact
  ) internal pure returns (Fact[] memory _f) {
    _f = new Fact[](1);
    _f[0] = Fact({ program: _program, fact: _fact });
  }

  function route1 (
    uint256 _machine,
    uint256 _fact,
    bytes memory _first
  ) internal pure returns (Route[] memory _r) {
    _r = new Route[](1);
    _r[0] = Route({ machine: _machine, fact: _fact, first: _first });
  }

  function step (
    uint256 _machine,
    bytes32 _before,
    bytes32 _after,
    bytes32 _consumed,
    uint256 _queue,
    bool _batched
  ) internal pure returns (Move memory) {
    return Move({
      machine: _machine, before: _before, afterwards: _after,
      consumed: _consumed, queue: _queue, batched: _batched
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
    Fact[] memory _facts,
    Route[] memory _routes,
    bytes32[][] memory _needs
  ) internal {
    hub.settleTree(
      _steps, _facts, shape(_steps.length, _facts.length), new uint256[](0),
      0, _routes, _needs
    );
  }

  function word (bytes32 _fact) internal view returns (bytes32) {
    return hub.factWord(PROGRAM, _fact);
  }

  function entry (
    bytes memory _first,
    bytes32 _fact
  ) internal view returns (bytes32) {
    return hub.factEntry(_first, word(_fact));
  }

  /// No fact is routed to a machine that takes none, or of another program.
  function test_routes_only_to_a_machine_that_takes_the_program () public {
    vm.expectRevert(NotAccepted.selector);
    settle(
      new Move[](0), facts1(PROGRAM, "f"), route1(plain, 0, "pay"),
      new bytes32[][](0)
    );
    vm.expectRevert(NotAccepted.selector);
    settle(
      new Move[](0), facts1(OTHER, "f"), route1(takes, 0, "pay"),
      new bytes32[][](0)
    );
    assertEq(hub.accepts(plain), bytes32(0));
    assertEq(hub.accepts(takes), PROGRAM);

    uint256 _gas = gasleft();
    settle(
      new Move[](0), facts1(PROGRAM, "f"), route1(takes, 0, "pay"),
      new bytes32[][](0)
    );
    console.log("a root of one fact, routed: %d gas", _gas - gasleft());
    (bytes32 _c, uint64 _time) = hub.queue(takes, 0);
    assertEq(_c, entry("pay", "f"));
    assertEq(_time, 0, "a routed fact is due at once");
    assertEq(hub.routed(takes), 1);
  }

  /**
    A root that routes facts and folds them settles in one call: the fold's run
    is the queue's own, walked by the hub, and the facts are queued first.
  */
  function test_a_fold_settles_in_the_root_that_routes_its_facts () public {
    Fact[] memory _f = new Fact[](2);
    _f[0] = Fact({ program: PROGRAM, fact: "f1" });
    _f[1] = Fact({ program: PROGRAM, fact: "f2" });
    Route[] memory _r = new Route[](2);
    _r[0] = Route({ machine: takes, fact: 0, first: "pay one" });
    _r[1] = Route({ machine: takes, fact: 1, first: "pay two" });
    bytes32 _acc = Codec.hash(
      Codec.hash(0, entry("pay one", "f1")), entry("pay two", "f2")
    );
    uint256 _gas = gasleft();
    settle(
      steps1(step(takes, GENESIS, "folded", _acc, 2, false)), _f, _r,
      new bytes32[][](0)
    );
    console.log("two facts routed and folded: %d gas", _gas - gasleft());
    assertEq(config(takes), "folded");
    assertEq(taken(takes), 2);
  }

  /**
    Two roots race from one configuration. The first lands. The second's fold
    is skipped, but its fact still lands, behind the first's, and the next fold
    over both is fixed by the chain alone.
  */
  function test_a_lost_race_still_lands_its_facts_in_order () public {
    bytes32 _a = entry("alice pays", "fa");
    bytes32 _b = entry("bob pays", "fb");
    settle(
      steps1(step(takes, GENESIS, "after a", Codec.hash(0, _a), 1, false)),
      facts1(PROGRAM, "fa"), route1(takes, 0, "alice pays"),
      new bytes32[][](0)
    );
    // Proven from the genesis too, at the position its fact expected.
    settle(
      steps1(step(takes, GENESIS, "after b", Codec.hash(0, _b), 1, false)),
      facts1(PROGRAM, "fb"), route1(takes, 0, "bob pays"),
      new bytes32[][](0)
    );
    assertEq(config(takes), "after a");
    (bytes32 _second, ) = hub.queue(takes, 1);
    assertEq(_second, _b, "the loser's fact waits behind the winner's");
    assertEq(hub.routed(takes), 2);
    // Anyone folds what waits, with no fact and no staging.
    settle(
      steps1(
        step(takes, "after a", "after both", Codec.hash(Codec.hash(0, _a), _b), 2, false)
      ),
      new Fact[](0), new Route[](0), new bytes32[][](0)
    );
    assertEq(config(takes), "after both");
  }

  /**
    Nothing a stager chooses comes between routed facts: a run takes one only
    before anything not queued, and a batched step waits until it has taken
    them all.
  */
  function test_routed_facts_come_before_batched_messages () public {
    settle(
      new Move[](0), facts1(PROGRAM, "f"), route1(takes, 0, "pay"),
      new bytes32[][](0)
    );
    Entry[] memory _late = new Entry[](2);
    _late[0] = Entry({ kind: 1, first: "whole", second: "x" });
    _late[1] = Entry({ kind: 0, first: "", second: "" });
    vm.expectRevert(LateFact.selector);
    hub.stage(takes, 0, 0, 0, 0, false, _late);

    // A batched run that leaves the fact behind does not apply.
    Entry[] memory _ahead = new Entry[](1);
    _ahead[0] = Entry({ kind: 1, first: "whole", second: "x" });
    (bytes32 _reached, uint256 _q, ) =
      hub.stage(takes, 0, 0, 0, 0, false, _ahead);
    Move memory _skip = step(takes, GENESIS, "x", _reached, _q, true);
    assertEq(hub.hindrance(_skip, new bytes32[](0)), 4);

    // One that takes the fact first does.
    Entry[] memory _good = new Entry[](2);
    _good[0] = Entry({ kind: 0, first: "", second: "" });
    _good[1] = Entry({ kind: 1, first: "whole", second: "x" });
    (_reached, _q, ) = hub.stage(takes, 0, 0, 0, 0, false, _good);
    assertEq(_q, 1);
    settle(
      steps1(step(takes, GENESIS, "y", _reached, _q, true)), new Fact[](0),
      new Route[](0), new bytes32[][](0)
    );
    assertEq(config(takes), "y");
  }

  function needs1 (bytes32 _w) internal pure returns (bytes32[][] memory _n) {
    _n = new bytes32[][](1);
    _n[0] = new bytes32[](1);
    _n[0][0] = _w;
  }

  /**
    A staged fact entry: the run needs its fact, stated in the call that
    settles it or recorded before.
  */
  function test_a_staged_fact_needs_its_fact () public {
    Entry[] memory _e = new Entry[](1);
    _e[0] = Entry({ kind: 4, first: "pay", second: abi.encodePacked(word("f")) });
    (bytes32 _reached, uint256 _q, bool _batched) =
      hub.stage(plain, 0, 0, 0, 0, false, _e);
    assertTrue(_batched);
    assertEq(_reached, Codec.hash(0, entry("pay", "f")));
    bytes32 _key = hub.runKey(plain, 0, 0, _reached, _q, true);
    assertEq(hub.needs(_key), Codec.hash(0, word("f")));
    Move memory _s = step(plain, GENESIS, "paid", _reached, _q, true);

    // Not stated: skipped, and with nothing else, nothing settles.
    bytes32[][] memory _needF = needs1(word("f"));
    vm.expectRevert(NothingSettled.selector);
    settle(steps1(_s), new Fact[](0), new Route[](0), _needF);
    // Stated, but the needs given are another's.
    settle(steps1(_s), facts1(PROGRAM, "f"), new Route[](0), needs1(word("g")));
    assertEq(config(plain), GENESIS);
    // Stated in the call, and named.
    settle(steps1(_s), facts1(PROGRAM, "f"), new Route[](0), needs1(word("f")));
    assertEq(config(plain), "paid");
  }

  /// A fact stated and recorded earlier satisfies a run in a later call.
  function test_a_recorded_fact_satisfies_a_later_run () public {
    settle(new Move[](0), facts1(PROGRAM, "f"), new Route[](0), new bytes32[][](0));
    hub.record(PROGRAM, "f", word("f"), 0, new bytes32[](0));
    Entry[] memory _e = new Entry[](1);
    _e[0] = Entry({ kind: 4, first: "pay", second: abi.encodePacked(word("f")) });
    (bytes32 _reached, uint256 _q, ) = hub.stage(plain, 0, 0, 0, 0, false, _e);
    Move memory _s = step(plain, GENESIS, "paid", _reached, _q, true);
    assertEq(hub.hindrance(_s, new bytes32[](1)), 5);
    bytes32[] memory _w = new bytes32[](1);
    _w[0] = word("f");
    assertEq(hub.hindrance(_s, _w), 0);
    settle(steps1(_s), new Fact[](0), new Route[](0), needs1(word("f")));
    assertEq(config(plain), "paid");
  }

  /// A fact stated and not routed is routed later by anyone, once it is known.
  function test_a_fact_stated_earlier_is_routed_later () public {
    settle(new Move[](0), facts1(PROGRAM, "f"), new Route[](0), new bytes32[][](0));
    bytes32 _root = word("f");
    vm.expectRevert(UnknownFacts.selector);
    hub.route(takes, PROGRAM, "g", "pay", _root, 0, new bytes32[](0));
    hub.route(takes, PROGRAM, "f", "pay", _root, 0, new bytes32[](0));
    (bytes32 _c, ) = hub.queue(takes, 0);
    assertEq(_c, entry("pay", "f"));
    vm.expectRevert(UnknownFacts.selector);
    hub.route(takes, PROGRAM, "f", "pay", 0, 0, new bytes32[](0));
    hub.record(PROGRAM, "f", _root, 0, new bytes32[](0));
    hub.route(takes, PROGRAM, "f", "pay again", 0, 0, new bytes32[](0));
    assertEq(hub.routed(takes), 2);
  }

  /**
    Checkpointed steps: a root that states a machine's run as two steps keeps
    the second when a rival lands the first; one chained step loses all.
  */
  function test_a_checkpoint_survives_a_rival_landing_the_prefix () public {
    hub.post(plain, address(this), 0, "one", "1");
    hub.post(plain, address(this), 0, "two", "2");
    (bytes32 _c0, ) = hub.queue(plain, 0);
    (bytes32 _c1, ) = hub.queue(plain, 1);
    bytes32 _i1 = Codec.hash(0, _c0);
    bytes32 _i2 = Codec.hash(_i1, _c1);
    // The rival lands the first message alone.
    settle(
      steps1(step(plain, GENESIS, "x1", _i1, 1, false)), new Fact[](0),
      new Route[](0), new bytes32[][](0)
    );
    // One chained step over both: lost whole.
    vm.expectRevert(NothingSettled.selector);
    settle(
      steps1(step(plain, GENESIS, "x2", _i2, 2, false)), new Fact[](0),
      new Route[](0), new bytes32[][](0)
    );
    // The same run as two steps: the second still applies.
    Move[] memory _two = new Move[](2);
    _two[0] = step(plain, GENESIS, "x1", _i1, 1, false);
    _two[1] = step(plain, "x1", "x2", _i2, 2, false);
    settle(_two, new Fact[](0), new Route[](0), new bytes32[][](0));
    assertEq(config(plain), "x2");
    assertEq(inboxOf(plain), _i2);
  }
}
