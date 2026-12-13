// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Planner } from "../script/Planner.sol";
import {
  Hub, Step as Move, Fact, Level, NothingSettled, StepCount, BadShape,
  UnknownFacts, NotLanded, NotVerified, Route } from "../src/hub/Hub.sol";
import { Shapes } from "./Shapes.sol";
import { FactVault, NotStated, Spent } from "../src/hub/FactVault.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title ParityTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Settlements wider than one bundle, and facts (`cargo run --release -p
  hubsettle -- parity`): twenty Brainfuck machines, each sent one message, and
  a hash-locked vault that is no machine. One root settles all twenty machines
  and states two facts, made from two bundles that two provers made apart and
  a third settled as they were; it settles by one call, and again, on a fresh
  chain, landed and applied in parts. One settles seventeen machines in the
  canonical tree. One states a fact and moves no machine. The vault pays on
  each fact once, and on nothing else.

  @custom:date December 11th, 2026.
*/
contract ParityTest is
  Test,
  Planner {

  /**
    A root as its prover hands it over.

    @param proof The proof's bytes.
    @param steps The machines' steps, in order.
    @param facts The facts, in order.
    @param shape The tree's shape.
    @param publicInput The root's public input.
    @param claim The claim the root defers.
  */
  struct Root {
    bytes proof;
    Move[] steps;
    Fact[] facts;
    bytes shape;
    bytes32 publicInput;
    uint256[] claim;
  }

  /// Where `hubsettle parity` writes the roots.
  string constant DIR = "../artifacts/parity/";

  /// The most gas a transaction's units may use.
  uint256 constant BUDGET = 12_000_000;

  /// The text of `parity.json`.
  string session;

  /// The hub under test.
  Hub hub;

  /// The vault, which is no machine of the hub.
  FactVault vault;

  /// The program every root is of.
  Program program;

  /// Whom the vault's payouts go to, and how much each is.
  address payable to;
  uint256 amount;

  /// A test sends its transactions as itself: nothing to do before each.
  function beforeTransaction () internal override { }

  /**
    Reads the session, deploys the verifier, puts the hub and the vault where
    the roots were made for, funds the vault, and creates the twenty machines.
  */
  function setUp () public {
    session = vm.readFile(string.concat(DIR, "parity.json"));
    string memory _wide = vm.readFile(string.concat(DIR, "wide.json"));
    program = Program({
      iv: vm.parseJsonBytes32(_wide, ".iv"),
      logBytecode: vm.parseJsonUint(_wide, ".log_bytecode"),
      root: vm.parseJsonBytes32(_wide, ".root"),
      logInvRate: vm.parseJsonUint(_wide, ".program_log_inv_rate")
    });
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );
    vm.chainId(vm.parseJsonUint(session, ".chain_id"));
    address _where = address(bytes20(vm.parseJsonBytes(session, ".contract")));
    deployCodeTo("Hub.sol:Hub", abi.encode(verifier, program), _where);
    hub = Hub(_where);
    address _vault = address(bytes20(vm.parseJsonBytes(session, ".vault")));
    deployCodeTo(
      "FactVault.sol:FactVault",
      abi.encode(
        hub, vm.parseJsonBytes32(session, ".lock_program"),
        vm.parseJsonBytes32(session, ".lock")
      ),
      _vault
    );
    vault = FactVault(payable(_vault));
    vm.deal(_vault, 10 ether);
    to = payable(address(bytes20(vm.parseJsonBytes(session, ".to"))));
    amount = vm.parseJsonUint(session, ".amount");

    bytes32[] memory _domains = vm.parseJsonBytes32Array(session, ".domains");
    bytes32 _kind = vm.parseJsonBytes32(session, ".kind");
    bytes32 _genesis = vm.parseJsonBytes32(session, ".genesis");
    for (uint256 k = 0; k < _domains.length; ++k) {
      assertEq(hub.create(_kind, _genesis, "machine", bytes32(0)), k);
      assertEq(hub.domain(k), _domains[k]);
    }
    bytes[] memory _former = vm.parseJsonBytesArray(session, ".post_first");
    bytes[] memory _latter = vm.parseJsonBytesArray(session, ".post_second");
    for (uint256 k = 0; k < _former.length; ++k) {
      hub.post(k, address(0), 0, _former[k], _latter[k]);
    }
  }

  /**
    Reads the root `_name`.

    @param _name The root's name.

    @return _ The root.
  */
  function root (
    string memory _name
  ) private view returns (Root memory) {
    Root memory _rOutput;
    string memory _json = vm.readFile(string.concat(DIR, _name, ".json"));
    string memory _land = vm.readFile(string.concat(DIR, _name, ".land.json"));
    _rOutput.proof = vm.readFileBinary(string.concat(DIR, _name, ".proof"));
    uint256[] memory _machines = vm.parseJsonUintArray(_land, ".machines");
    bytes32[] memory _before = vm.parseJsonBytes32Array(_land, ".before");
    bytes32[] memory _afterwards = vm.parseJsonBytes32Array(_land, ".after");
    bytes32[] memory _inbox = vm.parseJsonBytes32Array(_land, ".inbox");
    uint256[] memory _queue = vm.parseJsonUintArray(_land, ".queue");
    bool[] memory _batched = vm.parseJsonBoolArray(_land, ".batched");
    _rOutput.steps = new Move[](_machines.length);
    for (uint256 k = 0; k < _machines.length; ++k) {
      _rOutput.steps[k] = Move({
        machine: _machines[k],
        before: _before[k],
        afterwards: _afterwards[k],
        consumed: _inbox[k],
        queue: _queue[k],
        batched: _batched[k]
      });
    }
    bytes32[] memory _programs =
      vm.parseJsonBytes32Array(_land, ".fact_programs");
    bytes32[] memory _facts = vm.parseJsonBytes32Array(_land, ".facts");
    _rOutput.facts = new Fact[](_facts.length);
    for (uint256 k = 0; k < _facts.length; ++k) {
      _rOutput.facts[k] = Fact({ program: _programs[k], fact: _facts[k] });
    }
    _rOutput.shape = vm.parseJsonBytes(_land, ".shape");
    _rOutput.publicInput = vm.parseJsonBytes32(_land, ".public_input");
    _rOutput.claim = vm.parseJsonUintArray(_land, ".claim");
    assertEq(vm.parseJsonBytes32(_json, ".iv"), program.iv);
    assertEq(vm.parseJsonBytes32(_json, ".public_input"), _rOutput.publicInput);
    assertEq(
      hub.publicInputTree(
        _rOutput.steps, _rOutput.facts, _rOutput.shape, _rOutput.claim
      ),
      _rOutput.publicInput,
      "the hub builds the root's public input from its tree"
    );
    return _rOutput;
  }

  /**
    Stages the runs of the root `_name`, as `<_name>.land.json` lists their
    calls; a call whose run is recorded already is not sent again.

    @param _name The root's name.
  */
  function stage (
    string memory _name
  ) private {
    string memory _land = vm.readFile(string.concat(DIR, _name, ".land.json"));
    bytes[] memory _data = vm.parseJsonBytesArray(_land, ".stage_data");
    bytes32[] memory _keys = vm.parseJsonBytes32Array(_land, ".stage_keys");
    uint256 _gas;
    for (uint256 k = 0; k < _data.length; ++k) {
      if (hub.staged(_keys[k])) {
        continue;
      }
      uint256 _left = gasleft();
      (bool _ok, ) = address(hub).call(_data[k]);
      _gas += _left - gasleft();
      assertTrue(_ok, "a run stages");
    }
    console.log("  staging: %d calls, %d gas", _data.length, _gas);
  }

  /**
    Verify a root through the coordinator. Returns the link its session is
    known by.

    @param _r The root.

    @return _ The link.
  */
  function verify (
    Root memory _r
  ) private returns (bytes32) {
    bytes memory _initial =
      verifier.initialStateCommitted(program, _r.publicInput, _r.claim);
    (Step[] memory _plan, uint256 _largest, uint256 _gasUsed) = this.plan(
      _r.proof, "", _initial, BUDGET
    );
    bytes32[] memory _link = this.links(_r.proof, _plan);
    bytes32 _id =
      verifier.openCommitted(program, _r.publicInput, _r.claim, _link[0]);
    this.send(_r.proof, _id, _initial, _plan, _link);
    console.log(
      "  %d transactions, %d gas of units, largest unit %d", _plan.length,
      _gasUsed, _largest
    );
    return _link[0];
  }

  /**
    The hash of a machine's settled configuration.

    @param _machine The machine's index.

    @return _ The configuration's hash.
  */
  function configuration (
    uint256 _machine
  ) private view returns (bytes32) {
    bytes32 _valueOutput;
    (, _valueOutput, , , ) = hub.machines(_machine);
    return _valueOutput;
  }

  /**
    Settle `_r` by `settleTree`, logging the call's gas.

    @param _r The root.
    @param _link Its verification's link.
  */
  function settleTree (
    Root memory _r,
    bytes32 _link
  ) private {
    uint256 _left = gasleft();
    hub.settleTree(_r.steps, _r.facts, _r.shape, _r.claim, _link, new Route[](0), new bytes32[][](0));
    console.log(
      "  settleTree: %d steps, %d facts, %d gas", _r.steps.length,
      _r.facts.length, _left - gasleft()
    );
  }

  /**
    The canonical tree is one list of the steps up to `FANOUT`, and nests above
    it; `hubsettle` builds the same.
  */
  function test_canonical_shape () public view {
    assertEq(Shapes.canonical(1), hex"0002");
    assertEq(Shapes.canonical(3), hex"00000004");
    assertEq(
      Shapes.canonical(16), hex"0000000000000000000000000000000011"
    );
    assertEq(
      Shapes.canonical(17),
      hex"00000000000000000000000000000000110002" hex"03"
    );
    bytes memory _wide = Shapes.canonical(257);
    uint256 _steps;
    for (uint256 k = 0; k < _wide.length; ++k) {
      _steps += _wide[k] == 0x00 ? 1 : 0;
    }
    assertEq(_steps, 257);

    // Up to sixteen steps, the root is a list of one list of their words.
    Root memory _r = root("canonical");
    Move[] memory _three = new Move[](3);
    bytes32[] memory _words = new bytes32[](3);
    for (uint256 k = 0; k < 3; ++k) {
      _three[k] = _r.steps[k];
      _words[k] = hub.stepWord(_r.steps[k]);
    }
    bytes32[] memory _one = new bytes32[](1);
    _one[0] = hub.list(_words);
    assertEq(hub.tree(_three, new Fact[](0), Shapes.canonical(3)), _one[0]);
  }

  /**
    Twenty machines and two facts under one root, from two bundles made apart:
    every machine moves, both facts are stated, and the vault, no machine, pays
    on each once and on nothing else.
  */
  function test_twenty_machines_and_two_facts_settle_under_one_root () public {
    Root memory _r = root("wide");
    assertEq(_r.steps.length, 20);
    assertEq(_r.facts.length, 2);
    console.log("wide");
    stage("wide");
    bytes32 _link = verify(_r);
    settleTree(_r, _link);
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    for (uint256 k = 0; k < 20; ++k) {
      assertEq(configuration(k), _configurations[k], "every machine moves");
    }

    // The two facts, as one set of two.
    bytes32[] memory _words = new bytes32[](2);
    _words[0] = hub.factWord(_r.facts[0].program, _r.facts[0].fact);
    _words[1] = hub.factWord(_r.facts[1].program, _r.facts[1].fact);
    bytes32 _set = hub.factRoot(_words);
    assertEq(hub.factSets(_set), 2);
    bytes32[] memory _path = new bytes32[](1);
    _path[0] = _words[1];
    assertTrue(hub.isFact(_r.facts[0].program, _r.facts[0].fact, _set, 0, _path));
    assertFalse(hub.isFact(_r.facts[0].program, _r.facts[0].fact, _set, 1, _path));
    assertFalse(hub.isFact(_r.facts[0].program, _r.facts[0].fact, _set, 2, _path));
    assertFalse(
      hub.isFact(_r.facts[0].program, _r.facts[0].fact, _set, 0, new bytes32[](0))
    );
    assertFalse(hub.isFact(_r.facts[0].program, _r.facts[0].fact, bytes32(uint256(1)), 0, _path));

    // The vault pays payout 0 (a plain proof) and payout 1 (a zero-knowledge one).
    assertEq(vault.factOf(to, amount, 0), _r.facts[0].fact);
    assertEq(vault.factOf(to, amount, 1), _r.facts[1].fact);
    vault.pay(to, amount, 0, _set, 0, _path);
    assertEq(to.balance, amount);
    vm.expectRevert(Spent.selector);
    vault.pay(to, amount, 0, _set, 0, _path);
    _path[0] = _words[0];
    vault.pay(to, amount, 1, _set, 1, _path);
    assertEq(to.balance, 2 * amount);

    // Nothing else: another amount, another recipient, a payout never proven.
    vm.expectRevert(NotStated.selector);
    vault.pay(to, amount + 1, 1, _set, 1, _path);
    vm.expectRevert(NotStated.selector);
    vault.pay(payable(address(0xbad)), amount, 1, _set, 1, _path);
    vm.expectRevert(NotStated.selector);
    vault.pay(to, amount, 2, _set, 1, _path);

    // Settled again, every step is skipped and the facts still stand: no revert.
    hub.settleTree(_r.steps, _r.facts, _r.shape, _r.claim, _link, new Route[](0), new bytes32[][](0));
    assertEq(hub.factSets(_set), 2);
  }

  /// Seventeen machines, one more than a bundle, in the canonical tree.
  function test_seventeen_machines_settle_through_the_canonical_tree () public {
    Root memory _r = root("canonical");
    assertEq(_r.steps.length, 17);
    assertEq(_r.shape, Shapes.canonical(17));
    console.log("canonical");
    stage("canonical");
    bytes32 _link = verify(_r);
    settleTree(_r, _link);
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    for (uint256 k = 0; k < 17; ++k) {
      assertEq(configuration(k), _configurations[k]);
    }
    for (uint256 k = 17; k < 20; ++k) {
      assertEq(configuration(k), vm.parseJsonBytes32(session, ".genesis"));
    }
  }

  /**
    A fact and no machine: the settlement moves nothing and keeps the fact,
    which anyone records for good, and the vault pays on it without a path.
  */
  function test_a_fact_settles_alone () public {
    Root memory _r = root("facts");
    assertEq(_r.steps.length, 0);
    assertEq(_r.facts.length, 1);
    console.log("facts");
    bytes32 _link = verify(_r);
    settleTree(_r, _link);
    bytes32 _set = hub.factWord(_r.facts[0].program, _r.facts[0].fact);
    assertEq(hub.factSets(_set), 1, "a set of one is its own root");
    assertFalse(hub.holds(_r.facts[0].program, _r.facts[0].fact));
    vm.expectRevert(UnknownFacts.selector);
    hub.record(_r.facts[0].program, bytes32(0), _set, 0, new bytes32[](0));
    hub.record(_r.facts[0].program, _r.facts[0].fact, _set, 0, new bytes32[](0));
    assertTrue(hub.holds(_r.facts[0].program, _r.facts[0].fact));
    vault.pay(to, amount, 2, bytes32(0), 0, new bytes32[](0));
    assertEq(to.balance, amount);
    vm.expectRevert(Spent.selector);
    vault.pay(to, amount, 2, bytes32(0), 0, new bytes32[](0));
  }

  /// Shapes that are no tree over the steps and facts given.
  function test_bad_shapes () public {
    Root memory _r = root("wide");
    Fact[] memory _none = new Fact[](0);
    vm.expectRevert(StepCount.selector);
    hub.tree(new Move[](0), _none, hex"");
    // A step too many, a fact too many, a list of seventeen, a list of more than stand.
    vm.expectRevert(BadShape.selector);
    hub.tree(_r.steps, _r.facts, bytes.concat(_r.shape, hex"00"));
    vm.expectRevert(BadShape.selector);
    hub.tree(_r.steps, _r.facts, bytes.concat(_r.shape, hex"01"));
    Move[] memory _one = new Move[](1);
    _one[0] = _r.steps[0];
    vm.expectRevert(BadShape.selector);
    hub.tree(_one, _none, hex"0012");
    vm.expectRevert(BadShape.selector);
    hub.tree(_one, _none, hex"0003");
    // Two trees left standing; a step left over.
    Move[] memory _two = new Move[](2);
    _two[0] = _r.steps[0];
    _two[1] = _r.steps[1];
    vm.expectRevert(BadShape.selector);
    hub.tree(_two, _none, hex"0000");
    vm.expectRevert(BadShape.selector);
    hub.tree(_two, _none, hex"0002");
    // A shape the proof was not made for is no verification.
    bytes32 _link = verify(_r);
    bytes memory _flat = Shapes.canonical(20);
    vm.expectRevert();
    hub.settleTree(_r.steps, new Fact[](0), _flat, _r.claim, _link, new Route[](0), new bytes32[][](0));
    assertEq(configuration(0), vm.parseJsonBytes32(session, ".genesis"));
  }

  /**
    The steps `from` to `to` of `_steps`.

    @param _steps The steps.
    @param _from The first.
    @param _to One past the last.

    @return _out The run.
  */
  function slice (
    Move[] memory _steps,
    uint256 _from,
    uint256 _to
  ) private pure returns (Move[] memory _out) {
    _out = new Move[](_to - _from);
    for (uint256 k = _from; k < _to; ++k) {
      _out[k - _from] = _steps[k];
    }
  }

  /**
    The bytes `from` to `to` of `_bytes`.

    @param _bytes The bytes.
    @param _from The first.
    @param _to One past the last.

    @return _out The run.
  */
  function cut (
    bytes memory _bytes,
    uint256 _from,
    uint256 _to
  ) private pure returns (bytes memory _out) {
    _out = new bytes(_to - _from);
    for (uint256 k = _from; k < _to; ++k) {
      _out[k - _from] = _bytes[k];
    }
  }

  /**
    One fact of `_facts`, as a list of one.

    @param _facts The facts.
    @param _k Which.

    @return _out The list.
  */
  function one (
    Fact[] memory _facts,
    uint256 _k
  ) private pure returns (Fact[] memory _out) {
    _out = new Fact[](1);
    _out[0] = _facts[_k];
  }

  /**
    One level: `_words` with the part at `_place`.

    @param _words The list's words.
    @param _place The part's place.

    @return _out The levels, of one.
  */
  function level (
    bytes32[] memory _words,
    uint256 _place
  ) private pure returns (Level[] memory _out) {
    _out = new Level[](1);
    _out[0] = Level({ words: _words, place: _place });
  }

  /**
    The wide root, landed and applied in its two halves, each one bundle of ten
    machines and a fact: nothing applies before the tree lands, or by levels
    that lead elsewhere; each half moves its own machines and states its own
    fact as a set of one; a half applied again skips every step and states its
    fact again; the vault pays on a fact of either.
  */
  function test_a_tree_lands_and_applies_in_parts () public {
    Root memory _r = root("wide");
    stage("wide");
    bytes32 _link = verify(_r);
    bytes32 _top = hub.tree(_r.steps, _r.facts, _r.shape);

    // Each half: ten steps, a fact, a list of eleven (`0x0c`); the top is a list of two.
    assertEq(_r.shape.length, 25);
    assertEq(uint8(_r.shape[24]), 3);
    bytes memory _shapeA = cut(_r.shape, 0, 12);
    bytes memory _shapeB = cut(_r.shape, 12, 24);
    Move[] memory _a = slice(_r.steps, 0, 10);
    Move[] memory _b = slice(_r.steps, 10, 20);
    bytes32[] memory _halves = new bytes32[](2);
    _halves[0] = hub.tree(_a, one(_r.facts, 0), _shapeA);
    _halves[1] = hub.tree(_b, one(_r.facts, 1), _shapeB);
    assertEq(hub.list(_halves), _top);
    bytes32[] memory _aboveA = new bytes32[](2);
    _aboveA[1] = _halves[1];
    bytes32[] memory _aboveB = new bytes32[](2);
    _aboveB[0] = _halves[0];

    // Before the tree lands, nothing applies; a verification of it is needed to land.
    vm.expectRevert(NotLanded.selector);
    hub.applyPart(_top, _a, one(_r.facts, 0), _shapeA, level(_aboveA, 0), new Route[](0), new bytes32[][](0));
    vm.expectRevert(NotVerified.selector);
    hub.land(bytes32(uint256(_top) ^ 1), _r.claim, _link);
    uint256 _left = gasleft();
    hub.land(_top, _r.claim, _link);
    console.log("  land: %d gas", _left - gasleft());
    assertTrue(hub.landed(_top));

    // Levels that put the half elsewhere, or a list too long, lead to no landed tree.
    vm.expectRevert(NotLanded.selector);
    hub.applyPart(_top, _a, one(_r.facts, 0), _shapeA, level(_aboveB, 1), new Route[](0), new bytes32[][](0));
    vm.expectRevert(BadShape.selector);
    hub.applyPart(_top, _a, one(_r.facts, 0), _shapeA, level(_aboveA, 2), new Route[](0), new bytes32[][](0));
    vm.expectRevert(BadShape.selector);
    hub.applyPart(_top, _a, one(_r.facts, 0), _shapeA, level(new bytes32[](17), 0), new Route[](0), new bytes32[][](0));

    _left = gasleft();
    hub.applyPart(_top, _b, one(_r.facts, 1), _shapeB, level(_aboveB, 1), new Route[](0), new bytes32[][](0));
    console.log("  applyPart: 10 steps, 1 fact, %d gas", _left - gasleft());
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    bytes32 _genesis = vm.parseJsonBytes32(session, ".genesis");
    for (uint256 k = 0; k < 20; ++k) {
      assertEq(configuration(k), k < 10 ? _genesis : _configurations[k], "the second half moves first");
    }
    hub.applyPart(_top, _a, one(_r.facts, 0), _shapeA, level(_aboveA, 0), new Route[](0), new bytes32[][](0));
    for (uint256 k = 0; k < 20; ++k) {
      assertEq(configuration(k), _configurations[k], "every machine moves");
    }

    // Each half's fact is a set of one, its own root.
    bytes32 _wordA = hub.factWord(_r.facts[0].program, _r.facts[0].fact);
    assertEq(hub.factSets(_wordA), 1);
    assertTrue(hub.isFact(_r.facts[0].program, _r.facts[0].fact, _wordA, 0, new bytes32[](0)));
    vault.pay(to, amount, 0, _wordA, 0, new bytes32[](0));
    assertEq(to.balance, amount);

    // Again: every step is skipped, the fact stated again.
    hub.applyPart(_top, _a, one(_r.facts, 0), _shapeA, level(_aboveA, 0), new Route[](0), new bytes32[][](0));
    assertEq(configuration(0), _configurations[0]);
  }

  /**
    A part of several neighbouring subtrees: the seventeen machines' two lists
    side by side as one part at place 0 of the top. Steps alone applied again
    settle nothing.
  */
  function test_a_part_of_neighbouring_subtrees () public {
    Root memory _r = root("canonical");
    stage("canonical");
    bytes32 _link = verify(_r);
    bytes32 _top = hub.tree(_r.steps, _r.facts, _r.shape);
    hub.land(_top, _r.claim, _link);

    // The shape without the top's list leaves the two lists side by side.
    bytes memory _forest = cut(_r.shape, 0, _r.shape.length - 1);
    vm.expectRevert(BadShape.selector);
    hub.tree(_r.steps, _r.facts, _forest);
    vm.expectRevert(BadShape.selector);
    hub.applyPart(_top, _r.steps, _r.facts, _forest, new Level[](0), new Route[](0), new bytes32[][](0));
    vm.expectRevert(BadShape.selector);
    hub.applyPart(_top, _r.steps, _r.facts, _forest, level(new bytes32[](2), 1), new Route[](0), new bytes32[][](0));
    hub.applyPart(_top, _r.steps, _r.facts, _forest, level(new bytes32[](2), 0), new Route[](0), new bytes32[][](0));
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    for (uint256 k = 0; k < 17; ++k) {
      assertEq(configuration(k), _configurations[k]);
    }
    vm.expectRevert(NothingSettled.selector);
    hub.applyPart(_top, _r.steps, _r.facts, _forest, level(new bytes32[](2), 0), new Route[](0), new bytes32[][](0));

    // The whole tree as one part, with no level, is the tree.
    vm.expectRevert(NothingSettled.selector);
    hub.applyPart(_top, _r.steps, _r.facts, _r.shape, new Level[](0), new Route[](0), new bytes32[][](0));
  }
}
