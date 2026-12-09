// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { HubAddresses } from "./HubAddresses.sol";
import { console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubVerify
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  For `make verify-hub`: one line per contract in `HubAddresses`, in deployment
  order, `verify <source> <address> <arguments>`, where `source` is the path
  and name `forge verify-contract` takes and `arguments` the ABI-encoded
  constructor arguments, `0x` for none. Each contract's creation code is its
  own followed by these, so the arguments are what is left of the init code
  `HubAddresses` deploys once the contract's own code is cut away. Sends
  nothing and needs no chain.

  @custom:date December 9th, 2026.
*/
contract HubVerify is
  HubAddresses {

  /**
    A contract's own creation code is longer than the init code it is deployed
    with, so no constructor arguments can be cut from it.

    @param name The contract's name in `HubAddresses`.
  */
  error ShortInitCode (
    string name
  );

  /// Logs each contract's verify line.
  function run () external view {
    Deployment[8] memory _deployments = deployments(program());
    string[8] memory _sources =
      ["src/verifier/StageBus.sol:StageBus",
      "src/verifier/StageTables.sol:StageTables",
      "src/verifier/StageKeccak.sol:StageKeccak",
      "src/verifier/StageRing.sol:StageRing",
      "src/verifier/StageWhir.sol:StageWhir",
      "src/verifier/StageEnd.sol:StageEnd",
      "src/verifier/Verifier.sol:Verifier", "src/hub/Hub.sol:Hub"];
    for (uint256 i = 0; i < 8; ++i) {
      bytes memory _init = _deployments[i].initCode;
      uint256 _own = vm.getCode(_sources[i]).length;
      if (_own > _init.length) {
        revert ShortInitCode(_deployments[i].name);
      }
      bytes memory _arguments = new bytes(_init.length - _own);
      for (uint256 j = 0; j < _arguments.length; ++j) {
        _arguments[j] = _init[_own + j];
      }
      console.log(
        string.concat(
          "verify ", _sources[i], " ", vm.toString(_deployments[i].at), " ",
          vm.toString(_arguments)
        )
      );
    }
  }
}

