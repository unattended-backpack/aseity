// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "../../src/hub/Hub.sol";
import { Verifier, Program } from "../../src/verifier/Verifier.sol";

/**
  The hub with a stand-in for the L1 verdict record (`docs/posted-batches.md`,
  step 5): until step 7's sessions record a batch `REJECTED`, a test records it
  here. Never deployed.
*/
contract HubHarness is Hub {

  constructor (
    Verifier _verifier_,
    Program memory _program
  ) Hub(_verifier_, _program) {}

  /**
    Record `batch` as posted over `upload`, as `postMessages` records one: for
    the judge's tests over aggregates whose entries no real append would take.
  */
  function stubPost (
    bytes32 _upload,
    bytes32 _batch
  ) external {
    batchOf[_upload] = _batch;
  }

  /// Give `batch` the verdict `verdict` as a session would.
  function stubJudge (
    bytes32 _batch,
    uint8 _verdict
  ) external {
    _judge(_batch, _verdict);
  }
}
