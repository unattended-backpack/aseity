// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "./Hub.sol";
import { Codec } from "../machine/Codec.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title MachineFact
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Reading a fact about a machine of the standard. A fact program states
  `H(configuration, statement)`: it opened a configuration of a kind's machine
  and proved the statement of it (`crates/aseity`, `fact`). The proof knows
  nothing of L1, so the reader checks here what it cannot: that the hub stated
  the fact, that the configuration is the machine's, and that the machine is of
  the kind the program reads. A program that reads one kind's state proves
  nothing of a machine of another, whose word it would misread.

  The machine is the reader's to fix, never its caller's: any contract creates a
  machine of any kind from any genesis, so a machine of the right kind may still
  hold whatever its creator wrote into it. A reader names the machines it
  trusts, by index, and passes only those.

  A configuration is the machine's in one of two senses, and the reader picks.
  `heldAt` asks that the hub pinned it: the statement held there, at some point
  of the machine's history, and a pin is forever. It suits what only grows, as
  an outbox does. `holdsNow` asks that it is the configuration the machine
  stands at: the statement holds now, until the machine's next settlement. It
  suits what may be undone, as a coin that may be spent.

  @custom:date December 11th, 2026.
*/
library MachineFact {

  /**
    The fact a program states of a configuration.

    @param _configuration The configuration's hash.
    @param _statement What the program proved of it.

    @return _ `H(configuration, statement)`.
  */
  function fact (
    bytes32 _configuration,
    bytes32 _statement
  ) internal pure returns (bytes32) {
    return Codec.hash(_configuration, _statement);
  }

  /**
    Whether the hub stated, by `_program`, that `_statement` held of
    `_configuration`, a configuration it pinned for `_machine`, a machine of
    kind `_kind`.

    @param _hub The hub.
    @param _machine The machine, one the reader trusts.
    @param _kind The kind the program reads.
    @param _program The fact program.
    @param _configuration The configuration.
    @param _statement What the program proved of it.
    @param _root The set the fact was stated in.
    @param _index The fact's place in the set.
    @param _path The fact's path in the set.

    @return _ Whether it held.
  */
  function heldAt (
    Hub _hub,
    uint256 _machine,
    bytes32 _kind,
    bytes32 _program,
    bytes32 _configuration,
    bytes32 _statement,
    bytes32 _root,
    uint256 _index,
    bytes32[] memory _path
  ) internal view returns (bool) {
    return kindOf(_hub, _machine) == _kind
      && _hub.pinned(_machine, _configuration)
      && _hub.isFact(
        _program, fact(_configuration, _statement), _root, _index, _path
      );
  }

  /**
    Whether the hub stated, by `_program`, that `_statement` holds of the
    configuration `_machine` stands at now, a machine of kind `_kind`.

    @param _hub The hub.
    @param _machine The machine, one the reader trusts.
    @param _kind The kind the program reads.
    @param _program The fact program.
    @param _configuration The configuration the fact was stated of.
    @param _statement What the program proved of it.
    @param _root The set the fact was stated in.
    @param _index The fact's place in the set.
    @param _path The fact's path in the set.

    @return _ Whether it holds.
  */
  function holdsNow (
    Hub _hub,
    uint256 _machine,
    bytes32 _kind,
    bytes32 _program,
    bytes32 _configuration,
    bytes32 _statement,
    bytes32 _root,
    uint256 _index,
    bytes32[] memory _path
  ) internal view returns (bool) {
    (bytes32 _k, bytes32 _now, , , ) = _hub.machines(_machine);
    return _k == _kind
      && _now == _configuration
      && _hub.isFact(
        _program, fact(_configuration, _statement), _root, _index, _path
      );
  }

  /**
    A machine's kind.

    @param _hub The hub.
    @param _machine The machine.

    @return _ Its kind.
  */
  function kindOf (
    Hub _hub,
    uint256 _machine
  ) private view returns (bytes32) {
    (bytes32 _kind, , , , ) = _hub.machines(_machine);
    return _kind;
  }
}
