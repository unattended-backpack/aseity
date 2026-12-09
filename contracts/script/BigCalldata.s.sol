// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Script } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title BigCalldata
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Phase 0 only: sends one transaction carrying `n` nonzero bytes of calldata to
  an address with no code, to find what a node's transaction pool takes in one
  piece.

  @custom:date December 9th, 2026.
*/
contract BigCalldata is
  Script {

  /**
    Broadcasts one call to `0xdEaD` whose calldata is `_n` bytes of `0xab`, and
    reverts if the call fails.

    @param _n The number of calldata bytes to send.
  */
  function run (
    uint256 _n
  ) external {
    bytes memory _data = new bytes(_n);
    for (uint256 i = 0; i < _n; ++i) {
      _data[i] = 0xab;
    }
    vm.broadcast();
    (bool _ok, ) = address(0xdEaD).call(_data);
    require(_ok);
  }
}

