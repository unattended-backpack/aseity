// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Fact, Hub, Level, Route, Step as Move } from "../src/hub/Hub.sol";
import { Program } from "../src/verifier/Verifier.sol";
import { FakeVerifier } from "../test/fakes/FakeVerifier.sol";
import { Planner } from "./Planner.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubLander
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Landing a root of the hub on a chain: its verification sent in transactions
  under the gas cap, then the settlement of every machine and fact it names: one
  call for a tree that fits one transaction, and otherwise the tree landed and
  then applied in parts, one transaction each. Shared
  by the script that plays a whole session and the one an operator runs a root
  at a time.

  @custom:date December 9th, 2026.
*/
abstract contract HubLander is
  Script,
  Planner {

  /// The hub the root settles on.
  Hub internal hub;

  /// The program commitment the hub pins.
  Program internal program;

  /// The gas a transaction's units may use, by the planner's measure.
  uint256 internal budget;

  /// Broadcasts the next call.
  function beforeTransaction () internal override {
    vm.broadcast();
  }

  /**
    The steps `<root>.land.json` lists: each machine's index, where it moves to,
    and what it has consumed.

    @param _json The contents of `<root>.land.json`.

    @return _ The steps, in the order listed.
  */
  function moves (
    string memory _json
  ) internal pure returns (Move[] memory) {
    uint256[] memory _machines = vm.parseJsonUintArray(_json, ".machines");
    bytes32[] memory _before = vm.parseJsonBytes32Array(_json, ".before");
    bytes32[] memory _afterwards = vm.parseJsonBytes32Array(_json, ".after");
    bytes32[] memory _inbox = vm.parseJsonBytes32Array(_json, ".inbox");
    uint256[] memory _queue = vm.parseJsonUintArray(_json, ".queue");
    bool[] memory _batched = vm.parseJsonBoolArray(_json, ".batched");
    Move[] memory _steps = new Move[](_machines.length);
    for (uint256 k = 0; k < _machines.length; ++k) {
      _steps[k] = Move({
        machine: _machines[k],
        before: _before[k],
        afterwards: _afterwards[k],
        consumed: _inbox[k],
        queue: _queue[k],
        batched: _batched[k]
      });
    }
    return _steps;
  }

  /**
    The facts a root states, from its `land.json`: none for a root of machines
    alone, or one written before facts.

    @param _json The root's `land.json`.

    @return _facts The facts, in the order the root lists them.
  */
  function factsOf (
    string memory _json
  ) internal view returns (Fact[] memory _facts) {
    if (!vm.keyExistsJson(_json, ".facts")) {
      return _facts;
    }
    bytes32[] memory _programs =
      vm.parseJsonBytes32Array(_json, ".fact_programs");
    bytes32[] memory _made = vm.parseJsonBytes32Array(_json, ".facts");
    _facts = new Fact[](_made.length);
    for (uint256 k = 0; k < _made.length; ++k) {
      _facts[k] = Fact({ program: _programs[k], fact: _made[k] });
    }
  }

  /**
    The facts a root routes to machines' queues, from its `land.json`: none for
    a root written before routes. Each names its fact by its place among the
    root's facts.

    @param _json The root's `land.json`.

    @return _routes The routes, in order.
  */
  function routesOf (
    string memory _json
  ) internal view returns (Route[] memory _routes) {
    if (!vm.keyExistsJson(_json, ".route_count")) {
      return _routes;
    }
    _routes = new Route[](vm.parseJsonUint(_json, ".route_count"));
    for (uint256 k = 0; k < _routes.length; ++k) {
      string memory _at = string.concat(".routes[", vm.toString(k), "]");
      _routes[k] = Route({
        machine: vm.parseJsonUint(_json, string.concat(_at, ".machine")),
        fact: vm.parseJsonUint(_json, string.concat(_at, ".fact")),
        first: vm.parseJsonBytes(_json, string.concat(_at, ".first"))
      });
    }
  }

  /**
    The facts each step's run needs, from its `land.json`: no lists at all for a
    root none of whose runs needs any.

    @param _json The root's `land.json`.
    @param _steps How many steps the root has.

    @return _needs A list for each step, or none.
  */
  function needsOf (
    string memory _json,
    uint256 _steps
  ) internal view returns (bytes32[][] memory _needs) {
    if (!vm.keyExistsJson(_json, ".needs")) {
      return _needs;
    }
    _needs = new bytes32[][](_steps);
    for (uint256 k = 0; k < _steps; ++k) {
      _needs[k] = vm.parseJsonBytes32Array(
        _json, string.concat(".needs[", vm.toString(k), "]")
      );
    }
  }

  /**
    Whether the hub states `facts`: a settlement of them is held under their
    root. No facts are stated already.

    @param _facts The facts of a root.

    @return _ Whether the hub states them.
  */
  function stated (
    Fact[] memory _facts
  ) internal view returns (bool) {
    if (_facts.length == 0) {
      return true;
    }
    bytes32[] memory _words = new bytes32[](_facts.length);
    for (uint256 k = 0; k < _facts.length; ++k) {
      _words[k] = hub.factWord(_facts[k].program, _facts[k].fact);
    }
    return hub.factSets(hub.factRoot(_words)) != 0;
  }

  /**
    Whether every machine `steps` names stands where its last step leaves it.

    @param _steps The steps of a root.

    @return _ Whether the hub has settled them.
  */
  function settled (
    Move[] memory _steps
  ) internal view returns (bool) {
    for (uint256 i = 0; i < _steps.length; ++i) {
      bool _last = true;
      for (uint256 j = i + 1; j < _steps.length; ++j) {
        if (_steps[j].machine == _steps[i].machine) {
          _last = false;
        }
      }
      (, bytes32 _configuration, , , ) = hub.machines(_steps[i].machine);
      if (_last && _configuration != _steps[i].afterwards) {
        return false;
      }
    }
    return true;
  }

  /**
    A part of a root, as `<root>.land.json` lists it: its steps and facts, its
    shape, and the lists that lead from it up to the tree's top.

    @param steps The part's steps.
    @param facts The part's facts.
    @param shape The part's shape.
    @param levels The lists above it, the lowest first.
    @param routes The routes of the part's facts, by their place in the part.
    @param needs The facts each of the part's steps needs, or no lists.
  */
  struct Part {
    Move[] steps;
    Fact[] facts;
    bytes shape;
    Level[] levels;
    Route[] routes;
    bytes32[][] needs;
  }

  /**
    The shape of a root's tree, from its `land.json`. A root written without
    one (`hubsettle`'s session roots) is one list of its steps, which holds at
    most `FANOUT`.

    @param _json The root's `land.json`.
    @param _steps How many steps the root has.

    @return _shape The shape.
  */
  function shapeOf (
    string memory _json,
    uint256 _steps
  ) internal view returns (bytes memory _shape) {
    if (vm.keyExistsJson(_json, ".shape")) {
      return vm.parseJsonBytes(_json, ".shape");
    }
    require(_steps >= 1 && _steps <= hub.FANOUT(), "a root with no shape lists one to sixteen steps");
    _shape = new bytes(_steps + 1);
    _shape[_steps] = bytes1(uint8(hub.SHAPE_LIST() + _steps - 1));
  }

  /**
    Part `k` of a root.

    @param _json The root's `land.json`.
    @param _steps The root's steps.
    @param _facts The root's facts.
    @param _k Which part.

    @return _part The part.
  */
  function partOf (
    string memory _json,
    Move[] memory _steps,
    Fact[] memory _facts,
    Route[] memory _routes,
    bytes32[][] memory _needs,
    uint256 _k
  ) internal pure returns (Part memory _part) {
    string memory _at = string.concat(".parts[", vm.toString(_k), "]");
    uint256[] memory _s = vm.parseJsonUintArray(_json, string.concat(_at, ".steps"));
    uint256[] memory _f = vm.parseJsonUintArray(_json, string.concat(_at, ".facts"));
    _part.steps = new Move[](_s[1] - _s[0]);
    for (uint256 i = 0; i < _part.steps.length; ++i) {
      _part.steps[i] = _steps[_s[0] + i];
    }
    _part.facts = new Fact[](_f[1] - _f[0]);
    for (uint256 i = 0; i < _part.facts.length; ++i) {
      _part.facts[i] = _facts[_f[0] + i];
    }
    uint256 _mine = 0;
    for (uint256 r = 0; r < _routes.length; ++r) {
      if (_routes[r].fact >= _f[0] && _routes[r].fact < _f[1]) {
        ++_mine;
      }
    }
    _part.routes = new Route[](_mine);
    _mine = 0;
    for (uint256 r = 0; r < _routes.length; ++r) {
      if (_routes[r].fact >= _f[0] && _routes[r].fact < _f[1]) {
        _part.routes[_mine++] = Route({
          machine: _routes[r].machine,
          fact: _routes[r].fact - _f[0],
          first: _routes[r].first
        });
      }
    }
    if (_needs.length != 0) {
      _part.needs = new bytes32[][](_part.steps.length);
      for (uint256 i = 0; i < _part.steps.length; ++i) {
        _part.needs[i] = _needs[_s[0] + i];
      }
    }
    _part.shape = vm.parseJsonBytes(_json, string.concat(_at, ".shape"));
    uint256 _levels =
      vm.parseJsonUint(_json, string.concat(_at, ".level_count"));
    _part.levels = new Level[](_levels);
    for (uint256 l = 0; l < _levels; ++l) {
      string memory _level =
        string.concat(_at, ".levels[", vm.toString(l), "]");
      _part.levels[l] = Level({
        words: vm.parseJsonBytes32Array(_json, string.concat(_level, ".words")),
        place: vm.parseJsonUint(_json, string.concat(_level, ".place"))
      });
    }
  }

  /**
    The parts a root's `land.json` lists.

    @param _json The root's `land.json`.
    @param _steps The root's steps.
    @param _facts The root's facts.

    @return _parts The parts, in order.
  */
  function partsOf (
    string memory _json,
    Move[] memory _steps,
    Fact[] memory _facts
  ) internal view returns (Part[] memory _parts) {
    Route[] memory _routes = routesOf(_json);
    bytes32[][] memory _needs = needsOf(_json, _steps.length);
    if (!vm.keyExistsJson(_json, ".part_count")) {
      // A root written without its parts is one part, the whole tree.
      _parts = new Part[](1);
      _parts[0] = Part({
        steps: _steps, facts: _facts, shape: shapeOf(_json, _steps.length),
        levels: new Level[](0), routes: _routes, needs: _needs
      });
      return _parts;
    }
    _parts = new Part[](vm.parseJsonUint(_json, ".part_count"));
    for (uint256 k = 0; k < _parts.length; ++k) {
      _parts[k] = partOf(_json, _steps, _facts, _routes, _needs, k);
    }
  }

  /**
    Whether the hub would take a part: one of its steps starts where its machine
    stands, or its facts are not stated yet.

    @param _part The part.

    @return _ Whether it applies.
  */
  function applies (
    Part memory _part
  ) internal view returns (bool) {
    if (!stated(_part.facts)) {
      return true;
    }
    for (uint256 i = 0; i < _part.steps.length; ++i) {
      (, bytes32 _configuration, , , ) = hub.machines(_part.steps[i].machine);
      if (_configuration == _part.steps[i].before) {
        return true;
      }
    }
    return false;
  }

  /**
    Whether the hub holds what a part proves: every machine stands where its
    last step leaves it, and its facts are stated.

    @param _part The part.

    @return _ Whether it is settled.
  */
  function done (
    Part memory _part
  ) internal view returns (bool) {
    return settled(_part.steps) && stated(_part.facts);
  }

  /**
    Settle a root whose verification finished under `link`: by one call if its
    tree is one part, and otherwise landed, unless it has, and each part the hub
    would still take applied.

    @param _json The root's `land.json`.
    @param _link The chunks the verification was sent in.

    @return _countOutput How many transactions that sends.
  */
  function finish (
    string memory _json,
    bytes32 _link
  ) internal returns (uint256 _countOutput) {
    Move[] memory _steps = moves(_json);
    Fact[] memory _facts = factsOf(_json);
    bytes memory _shape = shapeOf(_json, _steps.length);
    uint256[] memory _claim = vm.parseJsonUintArray(_json, ".claim");
    Part[] memory _parts = partsOf(_json, _steps, _facts);
    bytes32 _top = hub.tree(_steps, _facts, _shape);
    /*
      A tree of one part settles by one call. A wider one lands, unless it has,
      and then each part the hub would still take applies.
    */
    if (_parts.length == 1 && _parts[0].levels.length == 0) {
      vm.broadcast();
      hub.settleTree(
        _steps, _facts, _shape, _claim, _link, _parts[0].routes,
        _parts[0].needs
      );
      ++_countOutput;
    } else {
      if (!hub.landed(_top)) {
        vm.broadcast();
        hub.land(_top, _claim, _link);
        ++_countOutput;
      }
      for (uint256 k = 0; k < _parts.length; ++k) {
        if (!applies(_parts[k])) {
          continue;
        }
        vm.broadcast();
        hub.applyPart(
          _top, _parts[k].steps, _parts[k].facts, _parts[k].shape,
          _parts[k].levels, _parts[k].routes, _parts[k].needs
        );
        ++_countOutput;
      }
    }
    /*
      The hub applies the steps that still start where their machines stand
      and skips the rest: at least one moved its machine, or the facts are
      stated.
    */
    bool _moved = false;
    for (uint256 k = 0; k < _parts.length; ++k) {
      _moved = _moved || (_parts[k].facts.length != 0 && stated(_parts[k].facts));
    }
    for (uint256 i = 0; i < _steps.length; ++i) {
      (, bytes32 _configuration, , , ) = hub.machines(_steps[i].machine);
      _moved = _moved || _configuration == _steps[i].afterwards;
    }
    require(_moved, "no step settled");
  }

  /**
    Land the root at `<path>.proof`, described by `<path>.land.json`: its steps,
    its `claim` and its `public_input`. It picks up where the chain is. A
    session the coordinator already holds for this proof is continued from the
    transaction it waits for, one it has verified is settled, and a root the hub
    has settled is left alone: run again after a sender died, this sends what is
    left and nothing twice.

    @param _path The root's files, without their extensions.
  */
  function land (
    string memory _path
  ) internal {
    string memory _json = vm.readFile(string.concat(_path, ".land.json"));
    bytes memory _proof = vm.readFileBinary(string.concat(_path, ".proof"));
    Move[] memory _steps = moves(_json);
    Fact[] memory _facts = factsOf(_json);
    bytes memory _shape = shapeOf(_json, _steps.length);
    uint256[] memory _claim = vm.parseJsonUintArray(_json, ".claim");
    Part[] memory _parts = partsOf(_json, _steps, _facts);
    bytes32 _top = hub.tree(_steps, _facts, _shape);
    require(
      !vm.keyExistsJson(_json, ".top") ||
        vm.parseJsonBytes32(_json, ".top") == _top,
      "the tree has another top"
    );

    /*
      A root every part of which is settled is left alone, and one no part of
      which the hub would take stops here.
    */
    bool _done = true;
    bool _applies = false;
    for (uint256 k = 0; k < _parts.length; ++k) {
      _done = _done && done(_parts[k]);
      _applies = _applies || applies(_parts[k]);
    }
    if (_done) {
      console.log("%s: the root is settled there already", _path);
      return;
    }
    require(_applies, "every machine of the root has moved elsewhere");
    /*
      The runs its steps consume: each call that records one not recorded yet,
      before anything else, so a sender that stops here has spent little.
    */
    bytes[] memory _stageData = vm.parseJsonBytesArray(_json, ".stage_data");
    bytes32[] memory _stageKeys = vm.parseJsonBytes32Array(_json, ".stage_keys");
    for (uint256 k = 0; k < _stageData.length; ++k) {
      if (!hub.staged(_stageKeys[k])) {
        vm.broadcast();
        (bool _ok, ) = address(hub).call(_stageData[k]);
        require(_ok, "a run did not stage");
      }
    }
    if (_stageData.length != 0) {
      console.log("%s: %d staging calls", _path, _stageData.length);
    }
    bytes32 _publicInput = hub.publicInputTree(_steps, _facts, _shape, _claim);
    require(
      _publicInput == vm.parseJsonBytes32(_json, ".public_input"),
      "the hub states another public input"
    );

    /*
      Under `FAKE_PROOFS=1` the verifier takes the lander's word
      (`test/fakes/FakeVerifier.sol`): vouch, and settle under no chunks.
    */
    if (vm.envOr("FAKE_PROOFS", uint256(0)) == 1) {
      bytes32 _program = hub.programId();
      bytes32 _claimHash = keccak256(abi.encode(_claim));
      vm.broadcast();
      FakeVerifier(address(verifier)).vouch(_program, _publicInput, _claimHash, 0);
      console.log("%s: vouched for, no proof sent (FAKE_PROOFS=1)", _path);
      finish(_json, 0);
      return;
    }
    bytes memory _initial =
      verifier.initialStateCommitted(program, _publicInput, _claim);
    (Step[] memory _plan_, uint256 _largest, ) = this.plan(
      _proof, "", _initial, budget
    );
    bytes32[] memory _link = this.links(_proof, _plan_);
    bytes32 _id =
      verifier.committedSessionId(
        verifier.programId(program), _publicInput, verifier.claimId(_claim),
        _link[0]
      );
    console.log(
      "%s: proof %d bytes in %d transactions", _path, _proof.length,
      _plan_.length
    );
    console.log("  largest unit %d gas by the planner's measure", _largest);

    /*
      What the coordinator holds for the session: nothing, one once it has
      verified it, and otherwise the seal of the state and the chunk the next
      transaction must bring.
    */
    bytes32 _held = verifier.sessions(_id);
    uint256 _count = 0;
    if (_held == 0) {
      vm.broadcast();
      require(
        verifier.openCommitted(program, _publicInput, _claim, _link[0]) == _id,
        "another session"
      );
      _held = keccak256(abi.encode(keccak256(_initial), _link[0]));
      ++_count;
    } else {
      console.log("  the session is open: continuing it");
    }

    if (_held != bytes32(uint256(1))) {
      (uint256 _widest, uint256 _total, uint256 _sent) = this.resume(
        _proof, _id, _initial, _plan_, _link, _held
      );
      console.log(
        "  calldata: largest transaction %d bytes, %d in all", _widest, _total
      );
      _count += _sent;
    }
    _count += finish(_json, _link[0]);
    console.log("to send: %d transactions", _count);
  }
}

