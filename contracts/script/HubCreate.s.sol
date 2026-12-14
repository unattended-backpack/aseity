// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "../src/hub/Hub.sol";
import { MachineVault } from "../src/hub/MachineVault.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubCreate
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Create one machine of the standard on a hub, through a new vault: the vault
  creates the machine in its constructor, and is the one contract that posts
  to it, holds its ether and pays its exits. `HUB` is the hub, `KIND` the
  machine's kind (the id of the program it runs), `APP` the kind's word in the
  machine's first configuration, `GENESIS` that configuration (as `hubsettle
  kind` prints all three, to be checked against the vault's), and `NAME` what
  it is called. `PROGRAMS`, if set, lists the program the machine fixes for
  each kind of posted message, kind 1 first, comma-separated. The machine's
  index and its vault are the last lines logged.

  @custom:date December 11th, 2026.
*/
contract HubCreate is
  Script {

  /**
    Reads `HUB`, `KIND`, `APP`, `GENESIS` and `NAME` from the environment,
    creates the machine through a new vault, and logs its index and vault.
  */
  function run () external {
    Hub _hub = Hub(vm.envAddress("HUB"));
    bytes32 _kind = vm.envBytes32("KIND");
    bytes32 _app = vm.envBytes32("APP");
    bytes32 _genesis = vm.envBytes32("GENESIS");
    string memory _name = vm.envString("NAME");
    // The fact program whose facts may be routed to the machine, if any.
    bytes32 _facts = vm.envOr("FACTS", bytes32(0));
    // The program the machine fixes for each kind of posted message, kind 1 first, if any.
    bytes32[] memory _programs = vm.envOr("PROGRAMS", ",", new bytes32[](0));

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
    MachineVault _vault = new MachineVault(_hub, _kind, _app, _name, _facts, _programs);
    vm.stopBroadcast();
    require(_vault.genesis(_app) == _genesis, "the vault starts the machine elsewhere than its kind's genesis");
    console.log("machine", _vault.machine());
    console.log("vault", address(_vault));
  }
}
