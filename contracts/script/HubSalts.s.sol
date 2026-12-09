// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { HubAddresses } from "./HubAddresses.sol";
import { console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubSalts
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  For `make salts`: one line per contract in `HubAddresses`, in deployment
  order, `salt <key> <current|stale> <hash>`, where `key` names its constants
  (`<key>_SALT`, `<key>`, `<key>_MINED`) and `hash` is the hash of its creation
  code now. Sends nothing and needs no chain.

  @custom:date December 9th, 2026.
*/
contract HubSalts is
  HubAddresses {

  /// Logs each contract's salt line.
  function run () external view {
    Deployment[8] memory _deployments = deployments(program());
    string[8] memory _keys =
      ["BUS", "TABLES", "KECCAK", "RING", "WHIR", "END", "VERIFIER", "HUB"];
    for (uint256 i = 0; i < 8; ++i) {
      bytes32 _hash = keccak256(_deployments[i].initCode);
      console.log(
        string.concat(
          "salt ", _keys[i],
          _hash == _deployments[i].mined ? " current " : " stale ",
          vm.toString(_hash)
        )
      );
    }
  }
}

