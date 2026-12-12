// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { Addresses } from "./Addresses.sol";
import { console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Verify
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  For `make verify`: one line per contract, `verify <source> <address>
  <arguments> <options>`, where `source` is the path and name `forge
  verify-contract` takes, `arguments` the ABI-encoded constructor arguments,
  `0x` for none, and `options` the compiler settings that differ from the
  project's, `-` for none: the verifier, built as upstream builds it, the
  factory, and the account implementation the factory created. Sends nothing
  and needs no chain.

  @custom:date December 10th, 2026.
*/
contract Verify is
  Addresses {

  /// Logs each contract's verify line.
  function run () external pure {
    _line(
      VERIFIER_ARTIFACT, VERIFIER, "",
      "--via-ir --num-of-optimizations 1000000 --evm-version cancun"
    );
    bytes memory _entryPoint = abi.encode(ENTRY_POINT);
    _line(
      "src/PQAccountFactory.sol:PQAccountFactory", FACTORY, _entryPoint, "-"
    );
    _line("src/PQAccount.sol:PQAccount", implementation(), _entryPoint, "-");
  }

  /**
    Log one contract's verify line.

    @param _source The path and name `forge verify-contract` takes.
    @param _at The contract's address.
    @param _arguments Its ABI-encoded constructor arguments.
    @param _options The compiler settings that differ from the project's, `-`
      for none.
  */
  function _line (
    string memory _source,
    address _at,
    bytes memory _arguments,
    string memory _options
  ) private pure {
    console.log(
      string.concat(
        "verify ", _source, " ", vm.toString(_at), " ", vm.toString(_arguments),
        " ", _options
      )
    );
  }
}

