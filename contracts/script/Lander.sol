// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Machine } from "../src/machine/Machine.sol";
import { Program } from "../src/verifier/Verifier.sol";
import { Planner } from "./Planner.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Lander
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Landing a root on a chain: its verification sent in transactions under the gas
  cap, then the settlement. Shared by the script that plays a whole session and
  the one an operator runs a root at a time.

  @custom:date December 9th, 2026.
*/
abstract contract Lander is
  Script,
  Planner {

  /// The machine the root settles on.
  Machine internal machine;

  /// The program commitment the machine pins.
  Program internal program;

  /// The gas a transaction's units may use, by the planner's measure.
  uint256 internal budget;

  /// Broadcasts the next call.
  function beforeTransaction () internal override {
    vm.broadcast();
  }

  /**
    Land the root at `<path>.proof`, described by `<path>.json`: its `after`,
    `inbox`, `claim` and `public_input`. It picks up where the chain is. A
    session the coordinator already holds for this proof is continued from the
    transaction it waits for, one it has verified is settled, and a root the
    machine has settled is left alone: run again after a sender died, this sends
    what is left and nothing twice.

    @param _path The root's files, without their extensions.
  */
  function land (
    string memory _path
  ) internal {
    string memory _json = vm.readFile(string.concat(_path, ".json"));
    bytes memory _proof = vm.readFileBinary(string.concat(_path, ".proof"));
    bytes32 _afterwards = vm.parseJsonBytes32(_json, ".after");
    bytes32 _consumed = vm.parseJsonBytes32(_json, ".inbox");
    uint256[] memory _claim = vm.parseJsonUintArray(_json, ".claim");
    if (machine.configuration() == _afterwards) {
      console.log("%s: the machine is settled there already", _path);
      return;
    }

    /*
      The machine states the step from the configuration it holds: a root that
      starts elsewhere stops here.
    */
    bytes32 _publicInput = machine.publicInput(_afterwards, _consumed, _claim);
    require(
      _publicInput == vm.parseJsonBytes32(_json, ".public_input"),
      "the machine states another public input"
    );
    bytes memory _initial =
      verifier.initialStateCommitted(program, _publicInput, _claim);
    (Step[] memory _steps, uint256 _largest, ) = this.plan(
      _proof, "", _initial, budget
    );
    bytes32[] memory _link = this.links(_proof, _steps);
    bytes32 _id =
      verifier.committedSessionId(
        verifier.programId(program), _publicInput, verifier.claimId(_claim),
        _link[0]
      );
    console.log(
      "%s: proof %d bytes in %d transactions", _path, _proof.length,
      _steps.length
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
        _proof, _id, _initial, _steps, _link, _held
      );
      console.log(
        "  calldata: largest transaction %d bytes, %d in all", _widest, _total
      );
      _count += _sent;
    }
    console.log("to send: %d transactions", _count);
    vm.broadcast();
    machine.settle(_afterwards, _consumed, _claim, _link[0]);
    require(machine.configuration() == _afterwards, "the step did not settle");
  }
}

