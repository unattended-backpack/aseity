// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "../src/hub/Hub.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubCreate
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Create one machine on a hub: the one way machines are made, on any hub,
  however it was deployed. `HUB` is the hub, `KIND` the machine's kind (the id
  of
  the program it runs), `GENESIS` the configuration it starts from (as
  `hubsettle kind` prints both), and
  `NAME` what it is called. The machine's index is the last line logged.

  @custom:date December 9th, 2026.
*/
contract HubCreate is
  Script {

  /**
    Reads `HUB`, `KIND`, `GENESIS` and `NAME` from the environment, creates the
    machine on the hub, and logs its index.
  */
  function run () external {
    Hub _hub = Hub(vm.envAddress("HUB"));
    bytes32 _kind = vm.envBytes32("KIND");
    bytes32 _genesis = vm.envBytes32("GENESIS");
    string memory _name = vm.envString("NAME");

    /*
      Signed with ADMIN_PRIVATE_KEY if the environment holds one (it never rides
      a command line), and otherwise with whatever forge was told to sign with:
      a keystore, a hardware wallet.
    */
    uint256 _key = vm.envOr("ADMIN_PRIVATE_KEY", uint256(0));
    if (_key != 0) {
      vm.startBroadcast(_key);
    } else {
      vm.startBroadcast();
    }
    uint256 _machine = _hub.create(_kind, _genesis, _name);
    vm.stopBroadcast();
    console.log("machine", _machine);
  }
}

