// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { Script, console } from "forge-std/Script.sol";

/**
  @title TypedDataVectors
  @author Tim Clancy <tim-clancy.gwei>

  Hashes EIP-712 typed data with forge's own implementation, for Ark's vectors:
  `TYPED_COUNT` documents, the i-th in `TYPED_DATA_i`, each logged as its hash.
  `scripts/ark-vectors.sh` runs it on wallet/core/tests/typed-cases.json and
  writes wallet/core/tests/typed.json, which ark-core's hasher must match.

  @custom:date December 11th, 2026.
*/
contract TypedDataVectors is
  Script {

  /// Logs each document's hash, in order.
  function run () external view {
    uint256 _count = vm.envUint("TYPED_COUNT");
    for (uint256 i = 0; i < _count; ++i) {
      console.logBytes32(
        vm.eip712HashTypedData(
          vm.envString(string.concat("TYPED_DATA_", vm.toString(i)))
        )
      );
    }
  }
}
