// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Envelope, Exit, Opening } from "../src/hub/Outbox.sol";
import { Vm } from "forge-std/Vm.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Openings
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  What a settlement publishes of each step (`Opening`), as a root's
  `land.json` lists it (`replica::Opening::json`): read by the landing script
  and by the tests alike.

  @custom:date December 21st, 2026.
*/
library Openings {

  /// The cheat codes, which read the JSON.
  Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

  /**
    The openings `<root>.land.json` lists: the configuration each step reaches,
    opened, the outbox's nodes left of its first new exit, and those exits.

    @param _json The contents of `<root>.land.json`.
    @param _count How many steps it lists.

    @return _openings One for each step, in the order listed.
  */
  function read (
    string memory _json,
    uint256 _count
  ) internal pure returns (Opening[] memory _openings) {
    _openings = new Opening[](_count);
    for (uint256 k = 0; k < _count; ++k) {
      _openings[k] = one(_json, string.concat(".openings[", vm.toString(k), "]"));
    }
  }

  /**
    The opening at `at` in `json`.

    @param _json The JSON.
    @param _at Where the opening stands in it.

    @return _o The opening.
  */
  function one (
    string memory _json,
    string memory _at
  ) internal pure returns (Opening memory _o) {
    bytes32[] memory _e = vm.parseJsonBytes32Array(_json, string.concat(_at, ".envelope"));
    _o.envelope = Envelope({
      app: _e[0], inbox: _e[1], held: uint256(_e[2]), outbox: _e[3],
      exits: uint256(_e[4]), escrow: _e[5], posted: _e[6]
    });
    _o.edge = vm.parseJsonBytes32Array(_json, string.concat(_at, ".edge"));
    bytes32[] memory _to = vm.parseJsonBytes32Array(_json, string.concat(_at, ".to"));
    bytes32[] memory _value = vm.parseJsonBytes32Array(_json, string.concat(_at, ".value"));
    bytes[] memory _data = vm.parseJsonBytesArray(_json, string.concat(_at, ".data"));
    bytes32[] memory _origin = vm.parseJsonBytes32Array(_json, string.concat(_at, ".origin"));
    bytes32[] memory _owner = vm.parseJsonBytes32Array(_json, string.concat(_at, ".owner"));
    _o.exits = new Exit[](_to.length);
    for (uint256 j = 0; j < _to.length; ++j) {
      _o.exits[j] = Exit({
        to: _to[j], value: uint256(_value[j]), data: _data[j],
        origin: _origin[j], owner: _owner[j]
      });
    }
  }
}
