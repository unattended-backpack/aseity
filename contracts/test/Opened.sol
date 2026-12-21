// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Envelope, Exit, Opening, Outbox } from "../src/hub/Outbox.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Opened
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Configurations for the tests that settle steps no machine ran: each the hash
  of an envelope that owes nothing, told apart by its app word, and the opening
  a settlement publishes of a step that reaches it.

  @custom:date December 21st, 2026.
*/
library Opened {

  /**
    The envelope of the configuration `label` names: its app word, and nothing
    consumed, held or owed.

    @param _label The configuration's name.

    @return _ The envelope.
  */
  function envelope (
    bytes32 _label
  ) internal pure returns (Envelope memory) {
    return Envelope({
      app: _label, inbox: 0, held: 0, outbox: Outbox.empty(), exits: 0,
      escrow: 0, posted: 0
    });
  }

  /**
    The configuration `label` names.

    @param _label The configuration's name.

    @return _ Its hash.
  */
  function configuration (
    bytes32 _label
  ) internal pure returns (bytes32) {
    return Outbox.configuration(envelope(_label));
  }

  /**
    The opening of a step that reaches the configuration `label` names from
    one that owed nothing either.

    @param _label The configuration's name.

    @return _o The opening.
  */
  function opening (
    bytes32 _label
  ) internal pure returns (Opening memory _o) {
    _o.envelope = envelope(_label);
    _o.edge = new bytes32[](0);
    _o.exits = new Exit[](0);
  }
}
