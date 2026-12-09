// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Machine } from "../src/machine/Machine.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Lander } from "./Lander.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Settle
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The machine on a chain: deploy the verifier and the machine, post the
  session's messages, the longest there is among them, and settle its three
  steps, each root verified in transactions under the gas cap.

  The roots (`cargo run --release -p settle`) were made for one chain and one
  address, the one the machine gets from a fresh deployer: this stops if the
  machine lands elsewhere. BUDGET is the gas a transaction's units may use by
  the planner's measure (default 12,000,000).

  @custom:date December 9th, 2026.
*/
contract Settle is
  Lander {

  /// Where `settle` writes the session and its roots, from `contracts/`.
  string constant DIR = "../artifacts/settle/";

  /**
    Lands the root of that name in `DIR`.

    @param _name The root's name: `first`, `second` or `third`.
  */
  function step (
    string memory _name
  ) private {
    land(string.concat(DIR, _name));
  }

  /**
    Deploys the verifier and the machine, checks them against the session, posts
    its messages, lands its three roots, and checks the machine settled where
    the reference did.
  */
  function run () external {
    budget = vm.envOr("BUDGET", uint256(12_000_000));
    string memory _session = vm.readFile(string.concat(DIR, "session.json"));
    string memory _first = vm.readFile(string.concat(DIR, "first.json"));
    program = Program({
      iv: vm.parseJsonBytes32(_first, ".iv"),
      logBytecode: vm.parseJsonUint(_first, ".log_bytecode"),
      root: vm.parseJsonBytes32(_first, ".root"),
      logInvRate: vm.parseJsonUint(_first, ".program_log_inv_rate")
    });
    require(
      block.chainid == vm.parseJsonUint(_session, ".chain_id"),
      "the roots were made for another chain"
    );
    vm.startBroadcast();
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );
    machine = new Machine(verifier, program);
    vm.stopBroadcast();
    require(
      address(machine) ==
      address(bytes20(vm.parseJsonBytes(_session, ".contract"))),
      "the roots were made for another address: deploy from a fresh account on a fresh chain"
    );
    require(
      machine.configuration() == vm.parseJsonBytes32(_session, ".genesis"),
      "another genesis"
    );
    bytes[] memory _programs = vm.parseJsonBytesArray(_session, ".programs");
    bytes[] memory _inputs = vm.parseJsonBytesArray(_session, ".inputs");
    bytes32[] memory _accumulators =
      vm.parseJsonBytes32Array(_session, ".accumulators");
    for (uint256 k = 0; k < _programs.length; ++k) {
      vm.broadcast();
      bytes32 _accumulator = machine.post(_programs[k], _inputs[k]);
      require(
        _accumulator == _accumulators[k],
        "the inbox chains otherwise than the reference"
      );
    }
    step("first");
    step("second");
    step("third");
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(_session, ".configurations");
    require(
      machine.configuration() == _configurations[2],
      "the machine settled elsewhere than the reference"
    );
    require(machine.inbox() == _accumulators[_accumulators.length - 1]);
    console.log("verifier", address(verifier));
    console.log("machine", address(machine));
    console.log("settled configuration");
    console.logBytes32(machine.configuration());
  }
}

