// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub, Fact, Step as Move, BadOpening } from "../src/hub/Hub.sol";
import { Codec } from "../src/machine/Codec.sol";
import { Envelope, Exit, Opening, Outbox } from "../src/hub/Outbox.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Believer } from "./Contention.t.sol";
import { Test } from "forge-std/Test.sol";

/// `Outbox.root`, for a test to call with calldata.
contract Rooter {
  function root (
    bytes32[] calldata _edge,
    uint256 _from,
    Exit[] calldata _exits
  ) external pure returns (bool, bytes32) {
    return Outbox.root(_edge, _from, _exits);
  }

  function flat (bytes calldata _data) external pure returns (bytes32) {
    return Codec.flat(_data);
  }
}

/**
  A settlement publishes every exit it takes in: the configuration a step
  reaches, opened, and the exits its outbox gained, checked against what the
  step proved (`Hub._open`). Every root is believed here: the hub's own rules,
  with no proof.
*/
contract OutboxTest is Test {

  Hub hub;
  Rooter rooter;
  bytes32 constant KIND = keccak256("kind");
  bytes32 constant GENESIS = keccak256("genesis");
  uint256 machine;

  /// The machine's exits so far, whole, in the outbox's order.
  Exit[] made;

  function setUp () public {
    hub = new Hub(
      Verifier(address(new Believer())),
      Program({ iv: 0, logBytecode: 0, root: 0, logInvRate: 0 })
    );
    rooter = new Rooter();
    machine = hub.create(KIND, GENESIS, "outbox");
  }

  /// An exit of the `k`th kind: a payment, or a call with data.
  function exitOf (uint256 _k) internal pure returns (Exit memory) {
    return _k % 2 == 0
      ? Exit({ to: bytes32(uint256(0xa11ce + _k)), value: 100 + _k, data: "", origin: 0, owner: bytes32(uint256(0xa11ce + _k)) })
      : Exit({ to: bytes32(uint256(0xc0de + _k)), value: _k, data: abi.encodePacked("call", _k), origin: bytes32(_k), owner: bytes32(uint256(0xb0b)) });
  }

  function leafOf (Exit memory _x) internal view returns (bytes32) {
    return Outbox.leaf(_x.to, _x.value, rooter.flat(_x.data), _x.origin, _x.owner);
  }

  /// The outbox's levels over `leaves`, as a reference: level `k` holds the nodes at height `k`.
  function levels (bytes32[] memory _leaves) internal pure returns (bytes32[][] memory _l) {
    _l = new bytes32[][](Outbox.DEPTH + 1);
    _l[0] = _leaves;
    bytes32 _zero = 0;
    for (uint256 k = 0; k < Outbox.DEPTH; ++k) {
      uint256 n = (_l[k].length + 1) / 2;
      _l[k + 1] = new bytes32[](n == 0 ? 0 : n);
      for (uint256 i = 0; i < n; ++i) {
        bytes32 _right = 2 * i + 1 < _l[k].length ? _l[k][2 * i + 1] : _zero;
        _l[k + 1][i] = Codec.hash(_l[k][2 * i], _right);
      }
      _zero = Codec.hash(_zero, _zero);
    }
  }

  /// The root of an outbox of `leaves`, as a reference.
  function rootOf (bytes32[] memory _leaves) internal pure returns (bytes32) {
    if (_leaves.length == 0) {
      return Outbox.empty();
    }
    return levels(_leaves)[Outbox.DEPTH][0];
  }

  /// The nodes left of leaf `from`'s path, at each height where bit `k` of `from` is set, the lowest first.
  function edgeOf (bytes32[] memory _leaves, uint256 _from) internal pure returns (bytes32[] memory _edge) {
    bytes32[][] memory _l = levels(_leaves);
    uint256 _count = 0;
    for (uint256 k = 0; k < Outbox.DEPTH; ++k) {
      if ((_from >> k) & 1 == 1) {
        ++_count;
      }
    }
    _edge = new bytes32[](_count);
    uint256 _at = 0;
    for (uint256 k = 0; k < Outbox.DEPTH; ++k) {
      if ((_from >> k) & 1 == 1) {
        _edge[_at++] = _l[k][(_from >> k) - 1];
      }
    }
  }

  /// Every leaf the machine's exits make, the first `n`.
  function leaves (uint256 _n) internal view returns (bytes32[] memory _leaves) {
    _leaves = new bytes32[](_n);
    for (uint256 i = 0; i < _n; ++i) {
      _leaves[i] = leafOf(made[i]);
    }
  }

  /// The envelope of a configuration named `label` whose outbox holds the machine's first `n` exits.
  function envelopeOf (bytes32 _label, uint256 _n) internal view returns (Envelope memory) {
    return Envelope({
      app: _label, inbox: 0, held: 0, outbox: rootOf(leaves(_n)), exits: _n, escrow: 0, posted: 0
    });
  }

  /// The honest opening of a step from `from` exits to `n`, reaching the configuration named `label`.
  function openingOf (bytes32 _label, uint256 _from, uint256 _n) internal view returns (Opening memory _o) {
    _o.envelope = envelopeOf(_label, _n);
    _o.edge = edgeOf(leaves(_n), _from);
    _o.exits = new Exit[](_n - _from);
    for (uint256 i = _from; i < _n; ++i) {
      _o.exits[i - _from] = made[i];
    }
  }

  /// Post a message and return the step that takes the machine from `before` past it to `afterwards`.
  function stepTo (bytes32 _before, bytes32 _afterwards) internal returns (Move memory) {
    (, , bytes32 _inbox, uint256 _messages, ) = hub.machines(machine);
    hub.post(machine, address(this), 0, abi.encodePacked("message", _messages));
    (bytes32 _c, ) = hub.queue(machine, _messages);
    return Move({
      machine: machine, before: _before, afterwards: _afterwards,
      consumed: Codec.hash(_inbox, _c), queue: _messages + 1
    });
  }

  function settle (Move[] memory _steps, Opening[] memory _openings) internal {
    bytes memory _shape = new bytes(_steps.length == 1 ? 1 : _steps.length + 1);
    if (_steps.length > 1) {
      _shape[_steps.length] = bytes1(uint8(2 + _steps.length - 1));
    }
    hub.settleTree(_steps, new Fact[](0), _shape, new uint256[](0), 0, _openings);
  }

  function one (Move memory _s, Opening memory _o) internal {
    Move[] memory _steps = new Move[](1);
    _steps[0] = _s;
    Opening[] memory _openings = new Opening[](1);
    _openings[0] = _o;
    settle(_steps, _openings);
  }

  function make (uint256 _n) internal {
    for (uint256 i = 0; i < _n; ++i) {
      made.push(exitOf(made.length));
    }
  }

  /// The first settlement: two exits, a payment and a call, from genesis.
  function first () internal returns (bytes32 _afterwards) {
    make(2);
    _afterwards = Outbox.configuration(envelopeOf("one", 2));
    one(stepTo(GENESIS, _afterwards), openingOf("one", 0, 2));
  }

  function test_a_settlement_publishes_every_exit_it_takes_in () public {
    make(2);
    bytes32 _one = Outbox.configuration(envelopeOf("one", 2));
    Move memory _s = stepTo(GENESIS, _one);
    Envelope memory _e = envelopeOf("one", 2);
    vm.expectEmit(address(hub));
    emit Hub.Opened(machine, _one, _e.app, _e.inbox, _e.held, _e.outbox, 2, _e.escrow, _e.posted);
    vm.expectEmit(address(hub));
    emit Hub.Owed(machine, 0, made[0].to, made[0].value, made[0].origin, made[0].owner, made[0].data);
    vm.expectEmit(address(hub));
    emit Hub.Owed(machine, 1, made[1].to, made[1].value, made[1].origin, made[1].owner, made[1].data);
    one(_s, openingOf("one", 0, 2));
    assertEq(hub.exitCount(machine), 2);

    // The next takes three more in, past an edge of one node.
    make(3);
    bytes32 _two = Outbox.configuration(envelopeOf("two", 5));
    Move memory _s2 = stepTo(_one, _two);
    Opening memory _o2 = openingOf("two", 2, 5);
    vm.expectEmit(address(hub));
    emit Hub.Owed(machine, 4, made[4].to, made[4].value, made[4].origin, made[4].owner, made[4].data);
    one(_s2, _o2);
    assertEq(hub.exitCount(machine), 5);

    // And one that takes none in publishes its configuration and nothing else.
    bytes32 _three = Outbox.configuration(envelopeOf("three", 5));
    one(stepTo(_two, _three), openingOf("three", 5, 5));
    assertEq(hub.exitCount(machine), 5);
    (, bytes32 _now, , , ) = hub.machines(machine);
    assertEq(_now, _three);
  }

  function test_an_opening_that_is_not_the_configuration_is_refused () public {
    make(1);
    bytes32 _one = Outbox.configuration(envelopeOf("one", 1));
    Move memory _s = stepTo(GENESIS, _one);
    Opening memory _o = openingOf("one", 0, 1);
    _o.envelope.held = 1;
    vm.expectRevert(BadOpening.selector);
    one(_s, _o);
  }

  function test_a_settlement_that_leaves_an_exit_out_is_refused () public {
    make(2);
    bytes32 _one = Outbox.configuration(envelopeOf("one", 2));
    Move memory _s = stepTo(GENESIS, _one);
    Opening memory _o = openingOf("one", 0, 2);
    Exit[] memory _fewer = new Exit[](1);
    _fewer[0] = _o.exits[1];
    _o.exits = _fewer;
    vm.expectRevert(BadOpening.selector);
    one(_s, _o);
  }

  /**
    A settler that starts the exits later than the hub holds, and folds the
    ones it would hide into the edge, makes the root right and the count wrong:
    the hub counts from where it holds the machine, never from the settler.
  */
  function test_exits_folded_into_the_edge_are_refused () public {
    bytes32 _one = first();
    make(3);
    bytes32 _two = Outbox.configuration(envelopeOf("two", 5));
    Move memory _s = stepTo(_one, _two);
    // From exit 4: the two before it are in the edge, and only the last is shown.
    Opening memory _o = openingOf("two", 4, 5);
    (bool _ok, bytes32 _root) = rooter.root(_o.edge, 4, _o.exits);
    assertTrue(_ok);
    assertEq(_root, _o.envelope.outbox, "the root alone is right");
    vm.expectRevert(BadOpening.selector);
    one(_s, _o);
    // So are three exits that are not the step's, though their count is right.
    Opening memory _forged = openingOf("two", 2, 5);
    _forged.exits[0].value += 1;
    vm.expectRevert(BadOpening.selector);
    one(_s, _forged);
    one(_s, openingOf("two", 2, 5));
    assertEq(hub.exitCount(machine), 5);
  }

  function test_a_skipped_step_publishes_nothing_and_its_opening_is_not_read () public {
    bytes32 _one = first();
    make(1);
    bytes32 _two = Outbox.configuration(envelopeOf("two", 3));
    Move[] memory _steps = new Move[](2);
    // A step from a configuration the machine is not at, its opening garbage.
    _steps[0] = Move({ machine: machine, before: keccak256("elsewhere"), afterwards: keccak256("x"), consumed: 0, queue: 0 });
    _steps[1] = stepTo(_one, _two);
    Opening[] memory _openings = new Opening[](2);
    _openings[0].envelope.exits = 99;
    _openings[1] = openingOf("two", 2, 3);
    vm.expectEmit(address(hub));
    emit Hub.Skipped(machine, keccak256("elsewhere"), 1);
    settle(_steps, _openings);
    assertEq(hub.exitCount(machine), 3);
  }

  function test_openings_are_one_for_each_step () public {
    make(1);
    bytes32 _one = Outbox.configuration(envelopeOf("one", 1));
    Move[] memory _steps = new Move[](1);
    _steps[0] = stepTo(GENESIS, _one);
    vm.expectRevert(BadOpening.selector);
    settle(_steps, new Opening[](0));
    Opening[] memory _two = new Opening[](2);
    _two[0] = openingOf("one", 0, 1);
    _two[1] = openingOf("one", 0, 1);
    vm.expectRevert(BadOpening.selector);
    settle(_steps, _two);
  }

  /// An edge of a node too many or too few is refused, whatever the root.
  function test_an_edge_is_one_node_for_each_set_bit () public {
    make(7);
    bytes32[] memory _leaves = leaves(7);
    Exit[] memory _last = new Exit[](2);
    (_last[0], _last[1]) = (made[5], made[6]);
    bytes32[] memory _edge = edgeOf(_leaves, 5);
    assertEq(_edge.length, 2);
    (bool _ok, bytes32 _root) = rooter.root(_edge, 5, _last);
    assertTrue(_ok);
    assertEq(_root, rootOf(_leaves));
    bytes32[] memory _longer = new bytes32[](3);
    (_longer[0], _longer[1], _longer[2]) = (_edge[0], _edge[1], 0);
    (_ok, ) = rooter.root(_longer, 5, _last);
    assertFalse(_ok);
    bytes32[] memory _shorter = new bytes32[](1);
    _shorter[0] = _edge[0];
    (_ok, ) = rooter.root(_shorter, 5, _last);
    assertFalse(_ok);
  }

  /// The root from an edge and the last exits is the root of the whole outbox, for every split of a few.
  function test_the_root_from_an_edge_is_the_outbox_root () public {
    make(9);
    for (uint256 n = 0; n <= 9; ++n) {
      bytes32[] memory _leaves = leaves(n);
      for (uint256 from = 0; from <= n; ++from) {
        Exit[] memory _tail = new Exit[](n - from);
        for (uint256 i = from; i < n; ++i) {
          _tail[i - from] = made[i];
        }
        (bool _ok, bytes32 _root) = rooter.root(edgeOf(_leaves, from), from, _tail);
        assertTrue(_ok);
        assertEq(_root, rootOf(_leaves));
      }
    }
  }
}
