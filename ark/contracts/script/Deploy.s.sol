// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { ICreateX } from "../src/createx/ICreateX.sol";
import { PQAccountFactory } from "../src/PQAccountFactory.sol";
import { Addresses } from "./Addresses.sol";
import { console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Deploy
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Deploy the leanSPHINCS verifier and the account factory, each with CreateX at
  the address its salt in `Addresses` gives; the factory creates the account
  implementation as it is constructed. A contract already at its address is
  kept once its code is found to be the code it should hold, so a second run
  deploys only what the first did not. The verifier's and the factory's
  addresses are the last lines logged.

  @custom:date December 10th, 2026.
*/
contract Deploy is
  Addresses {

  /**
    A salt was mined for other creation code than the contract's now: `make
    salts` mines a new one.

    @param name The contract's name.
  */
  error StaleSalt (
    string name
  );

  /// There is no CreateX on this chain.
  error NoCreateX ();

  /// There is no EntryPoint v0.9 on this chain.
  error NoEntryPoint ();

  /**
    CreateX deployed a contract somewhere other than its salt's address.

    @param name The contract's name.
  */
  error UnexpectedAddress (
    string name
  );

  /**
    Checks every salt against its contract's creation code, then deploys each
    contract not yet at its address and checks each one that is, and logs the
    verifier's and the factory's addresses.
  */
  function run () external {
    Deployment[2] memory _deployments = deployments();
    for (uint256 i = 0; i < 2; ++i) {
      if (keccak256(_deployments[i].initCode) != _deployments[i].mined) {
        revert StaleSalt(_deployments[i].name);
      }
    }
    if (CREATEX.code.length == 0) {
      revert NoCreateX();
    }

    if (address(ENTRY_POINT).code.length == 0) {
      revert NoEntryPoint();
    }

    /*
      Signed with ADMIN_PRIVATE_KEY if the environment holds one (it never
      rides a command line), and otherwise with whatever forge was told to sign
      with: a keystore, a hardware wallet.
    */
    uint256 _key = vm.envOr("ADMIN_PRIVATE_KEY", uint256(0));
    for (uint256 i = 0; i < 2; ++i) {
      Deployment memory _deployment = _deployments[i];
      if (_deployment.target.code.length > 0) {
        check(_deployment);
        console.log(
          "  - %s already at %s", _deployment.name, _deployment.target
        );
        continue;
      }
      if (_key != 0) {
        vm.startBroadcast(_key);
      } else {
        vm.startBroadcast();
      }
      address _made =
        ICreateX(CREATEX).deployCreate3(_deployment.salt, _deployment.initCode);
      vm.stopBroadcast();
      if (_made != _deployment.target) {
        revert UnexpectedAddress(_deployment.name);
      }
      console.log("  - %s deployed at %s", _deployment.name, _made);
    }
    console.log("verifier", VERIFIER);
    console.log("factory", FACTORY);
  }
}

