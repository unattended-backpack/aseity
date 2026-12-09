// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Machine } from "../src/machine/Machine.sol";
import { Program } from "../src/verifier/Verifier.sol";
import { Lander } from "./Lander.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Land
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Land one root on the machine at `MACHINE`: the proof at `ROOT.proof`,
  described by `ROOT.json`. What an operator runs when it is asked to settle.
  BUDGET is the gas a transaction's units may use by the planner's measure
  (default 12,000,000). Safe to run again after a sender died part way: see
  `Lander.land`.

  @custom:date December 9th, 2026.
*/
contract Land is
  Lander {

  /**
    Configures the lander from the environment and from the machine at `MACHINE`
    (its verifier and its pinned program commitment), then lands the root named
    by `ROOT`.
  */
  function run () external {
    budget = vm.envOr("BUDGET", uint256(12_000_000));
    machine = Machine(vm.envAddress("MACHINE"));
    verifier = machine.verifier();
    program = Program({
      iv: machine.iv(),
      logBytecode: machine.logBytecode(),
      root: machine.programRoot(),
      logInvRate: machine.programRate()
    });
    land(vm.envString("ROOT"));
  }
}

