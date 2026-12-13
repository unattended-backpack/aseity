// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "../src/hub/Hub.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { HubLander } from "./HubLander.sol";
import { console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubSession
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The hub on a chain: deploy the verifier and the hub, create the session's
  machines, post their messages in the session's order, and settle its roots,
  each verified in transactions under the gas cap and each moving every machine
  it names in one call.

  The roots (`cargo run --release -p hubsettle`) were made for one chain and one
  address, the one the hub gets from a fresh deployer: this stops if the hub
  lands elsewhere. DIR is the session's directory (default `../artifacts/hub/`),
  ROOTS the roots to land in order (default `first,second,third,fourth`), and BUDGET
  the gas a transaction's units may use by the planner's measure (default
  12,000,000).

  @custom:date December 9th, 2026.
*/
contract HubSession is
  HubLander {

  /**
    Deploys the verifier and the hub, checks the hub's address against the
    session, creates its machines, posts its messages, lands each root in
    `ROOTS`, and checks every machine's configuration and inbox against the
    reference.
  */
  function run () external {
    budget = vm.envOr("BUDGET", uint256(12_000_000));
    string memory _dir = vm.envOr("DIR", string("../artifacts/hub/"));
    string[] memory _roots = vm.envOr("ROOTS", ",", new string[](0));
    if (_roots.length == 0) {
      _roots = new string[](4);
      (_roots[0], _roots[1], _roots[2], _roots[3]) =
        ("first", "second", "third", "fourth");
    }
    string memory _session = vm.readFile(string.concat(_dir, "session.json"));
    string memory _first =
      vm.readFile(string.concat(_dir, _roots[0], ".json"));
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
    hub = new Hub(verifier, program);
    vm.stopBroadcast();
    require(
      address(hub) ==
      address(bytes20(vm.parseJsonBytes(_session, ".contract"))),
      "the roots were made for another address: deploy from a fresh account on a fresh chain"
    );

    // The machines: a kind and a genesis each.
    bytes32[] memory _kinds = vm.parseJsonBytes32Array(_session, ".apps");
    bytes32[] memory _genesis = vm.parseJsonBytes32Array(_session, ".geneses");
    bytes32[] memory _domains = vm.parseJsonBytes32Array(_session, ".domains");
    for (uint256 k = 0; k < _kinds.length; ++k) {
      vm.broadcast();
      require(
        hub.create(_kinds[k], _genesis[k], "machine", bytes32(0)) == k,
        "a machine got another index"
      );
      require(
        hub.domain(k) == _domains[k],
        "a machine settles elsewhere than the reference"
      );
    }
    uint256[] memory _machines =
      vm.parseJsonUintArray(_session, ".post_machine");
    bytes[] memory _former = vm.parseJsonBytesArray(_session, ".post_first");
    bytes[] memory _latter = vm.parseJsonBytesArray(_session, ".post_second");
    bytes32[] memory _commitments =
      vm.parseJsonBytes32Array(_session, ".commitments");
    /*
      The session's messages came from accounts this script holds no key for:
      as the machines' creator, it states each origin and value itself, as a
      vault would, and sends no ether.
    */
    address[] memory _origins =
      vm.parseJsonAddressArray(_session, ".post_origin");
    bytes32[] memory _values = vm.parseJsonBytes32Array(_session, ".post_value");
    for (uint256 k = 0; k < _machines.length; ++k) {
      vm.broadcast();
      bytes32 _commitment = hub.post(
        _machines[k], _origins[k], uint256(_values[k]), _former[k], _latter[k]
      );
      require(
        _commitment == _commitments[k],
        "a message commits otherwise than the reference"
      );
    }
    for (uint256 k = 0; k < _roots.length; ++k) {
      land(string.concat(_dir, _roots[k]));
    }
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(_session, ".final_configurations");
    bytes32[] memory _inboxes = vm.parseJsonBytes32Array(_session, ".inboxes");
    for (uint256 k = 0; k < _configurations.length; ++k) {
      (, bytes32 _configuration, bytes32 _inbox, , ) = hub.machines(k);
      require(
        _configuration == _configurations[k],
        "a machine settled elsewhere than the reference"
      );
      require(
        _inbox == _inboxes[k], "an inbox ended elsewhere than the reference"
      );
    }
    console.log("verifier", address(verifier));
    console.log("hub", address(hub));
    console.log("machines settled", _configurations.length);
  }
}

