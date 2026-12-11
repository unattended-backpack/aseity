// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Fact, Hub, Step as Move } from "../src/hub/Hub.sol";
import { Program } from "../src/verifier/Verifier.sol";
import { Planner } from "./Planner.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubLander
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Landing a root of the hub on a chain: its verification sent in transactions
  under the gas cap, then the one settlement of every machine it names. Shared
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
    // A root written with its tree's shape settles by it (`settleTree`).
    bool _tree = vm.keyExistsJson(_json, ".shape");
    bytes memory _shape = _tree ? vm.parseJsonBytes(_json, ".shape") : bytes("");
    uint256[] memory _claim = vm.parseJsonUintArray(_json, ".claim");
    if (settled(_steps) && stated(_facts)) {
      console.log("%s: the root is settled there already", _path);
      return;
    }

    /*
      A root none of whose steps starts where its machine stands, and whose
      facts are stated, stops here.
    */
    bool _applies = !stated(_facts);
    for (uint256 i = 0; i < _steps.length; ++i) {
      (, bytes32 _configuration, , , ) = hub.machines(_steps[i].machine);
      _applies = _applies || _configuration == _steps[i].before;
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
    bytes32 _publicInput = _tree
      ? hub.publicInputTree(_steps, _facts, _shape, _claim)
      : hub.publicInput(_steps, _claim);
    require(
      _publicInput == vm.parseJsonBytes32(_json, ".public_input"),
      "the hub states another public input"
    );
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
    uint256 _count = 1;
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
    console.log("to send: %d transactions", _count);
    vm.broadcast();
    if (_tree) {
      hub.settleTree(_steps, _facts, _shape, _claim, _link[0]);
    } else {
      hub.settle(_steps, _claim, _link[0]);
    }
    /*
      The hub applies the steps that still start where their machines stand
      and skips the rest: at least one moved its machine, or the facts are
      stated.
    */
    bool _moved = _facts.length != 0 && stated(_facts);
    for (uint256 i = 0; i < _steps.length; ++i) {
      (, bytes32 _configuration, , , ) = hub.machines(_steps[i].machine);
      _moved = _moved || _configuration == _steps[i].afterwards;
    }
    require(_moved, "no step settled");
  }
}

