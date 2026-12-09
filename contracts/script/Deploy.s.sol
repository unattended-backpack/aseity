// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Machine } from "../src/machine/Machine.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Program, Verifier } from "../src/verifier/Verifier.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Deploy
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Deploy the verifier and a machine that pins the guest's program commitment,
  and nothing else. The commitment comes from the environment, as `settle
  program` prints it: `PROGRAM_IV`, `PROGRAM_ROOT`, `PROGRAM_LOG_BYTECODE` and
  `PROGRAM_LOG_INV_RATE`. The machine's address is the last line logged.

  @custom:date December 9th, 2026.
*/
contract Deploy is
  Script {

  /**
    Reads the program commitment from the environment, deploys the six stages,
    the verifier over them and a machine pinning the commitment, and logs the
    verifier's and the machine's addresses.
  */
  function run () external {
    Program memory _program = Program({
      iv: vm.envBytes32("PROGRAM_IV"),
      logBytecode: vm.envUint("PROGRAM_LOG_BYTECODE"),
      root: vm.envBytes32("PROGRAM_ROOT"),
      logInvRate: vm.envUint("PROGRAM_LOG_INV_RATE")
    });
    vm.startBroadcast();
    Verifier _verifier =
      new Verifier(
        new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
        new StageWhir(), new StageEnd()
      );
    Machine _machine = new Machine(_verifier, _program);
    vm.stopBroadcast();
    console.log("verifier", address(_verifier));
    console.log("machine", address(_machine));
  }
}

