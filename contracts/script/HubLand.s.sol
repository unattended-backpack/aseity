// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "../src/hub/Hub.sol";
import { Program } from "../src/verifier/Verifier.sol";
import { HubLander } from "./HubLander.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubLand
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Land one root on the hub at `HUB`: the proof at `ROOT.proof`, described by
  `ROOT.land.json`. What an operator runs when it is asked to settle. BUDGET is
  the gas a transaction's units may use by the planner's measure (default
  12,000,000). Safe to run again after a sender died part way: see
  `HubLander.land`.

  @custom:date December 9th, 2026.
*/
contract HubLand is
  HubLander {

  /**
    Configures the lander from the environment and from the hub at `HUB` (its
    verifier and its pinned program commitment), then lands the root named by
    `ROOT`.
  */
  function run () external {
    budget = vm.envOr("BUDGET", uint256(12_000_000));
    hub = Hub(vm.envAddress("HUB"));
    verifier = hub.verifier();
    program = Program({
      iv: hub.iv(),
      logBytecode: hub.logBytecode(),
      root: hub.programRoot(),
      logInvRate: hub.programRate()
    });
    land(vm.envString("ROOT"));
  }
}

