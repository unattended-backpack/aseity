// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { ICreateX } from "../src/createx/ICreateX.sol";
import { Codec } from "../src/machine/Codec.sol";
import { HubAddresses } from "./HubAddresses.sol";
import { console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubDeploy
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Deploy the six stages, the verifier and an empty hub that pins the join's
  program commitment, each with CreateX at the address its salt in
  `HubAddresses` gives. Machines are created on the hub afterwards, one at a
  time, as on any hub (`make machine`). The commitment is as `hubsettle
  deployment` prints it: `PROGRAM_IV`, `PROGRAM_ROOT`, `PROGRAM_LOG_BYTECODE`
  and `PROGRAM_LOG_INV_RATE`. A contract already at its address is kept once its
  code is found to be the code it should hold, so a second run deploys only what
  the first did not. The hub's address is the last line logged.

  @custom:date December 9th, 2026.
*/
contract HubDeploy is
  HubAddresses {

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

  /**
    CreateX deployed a contract somewhere other than its salt's address.

    @param name The contract's name.
  */
  error UnexpectedAddress (
    string name
  );

  /**
    A contract at a salt's address holds other code than it should: someone else
    deployed there first.

    @param name The contract's name.
  */
  error Squatted (
    string name
  );

  /**
    Checks every salt against its contract's creation code, then deploys each
    contract not yet at its address and checks each one that is, and logs the
    verifier's and the hub's addresses.
  */
  function run () external {
    Deployment[8] memory _deployments = deployments(program());
    for (uint256 i = 0; i < 8; ++i) {
      if (keccak256(_deployments[i].initCode) != _deployments[i].mined) {
        revert StaleSalt(_deployments[i].name);
      }
    }
    if (CREATEX.code.length == 0) {
      revert NoCreateX();
    }

    /*
      Signed with ADMIN_PRIVATE_KEY if the environment holds one (it never rides a command line), and otherwise
      with whatever forge was told to sign with: a keystore, a hardware wallet.
    */
    uint256 _key = vm.envOr("ADMIN_PRIVATE_KEY", uint256(0));
    for (uint256 i = 0; i < 8; ++i) {
      Deployment memory _deployment = _deployments[i];
      if (_deployment.at.code.length > 0) {
        check(_deployment);
        console.log("  - %s already at %s", _deployment.name, _deployment.at);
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
      if (_made != _deployment.at) {
        revert UnexpectedAddress(_deployment.name);
      }
      console.log("  - %s deployed at %s", _deployment.name, _made);
    }
    console.log("verifier", VERIFIER);
    console.log("hub", HUB);
  }

  /**
    Reverts with `Squatted` unless the code at a deployment's address is the
    code its creation code makes there. The creation code is run here, off
    chain, and its result compared word for word. The hub alone holds its own
    address, in its immutable `base`, so that word is put in place before the
    comparison.

    @param _deployment The deployment found at its address.
  */
  function check (
    Deployment memory _deployment
  ) private {
    bytes memory _initCode = _deployment.initCode;
    address _local;
    assembly {
      _local := create(0, add(_initCode, 0x20), mload(_initCode))
    }
    bytes memory _expected = _local.code;
    if (_deployment.at == HUB) {
      replace(
        _expected, Codec.domain(block.chainid, _local),
        Codec.domain(block.chainid, HUB)
      );
    }

    if (keccak256(_expected) != keccak256(_deployment.at.code)) {
      revert Squatted(_deployment.name);
    }
  }

  /**
    Replaces every occurrence of one word with another in code, in place.

    @param _code The code.
    @param _from The word replaced.
    @param _to The word put in its place.
  */
  function replace (
    bytes memory _code,
    bytes32 _from,
    bytes32 _to
  ) private pure {
    for (uint256 i = 0; i + 32 <= _code.length; ++i) {
      bytes32 _word;
      assembly {
        _word := mload(add(add(_code, 0x20), i))
      }
      if (_word == _from) {
        assembly {
          mstore(add(add(_code, 0x20), i), _to)
        }
      }
    }
  }
}

