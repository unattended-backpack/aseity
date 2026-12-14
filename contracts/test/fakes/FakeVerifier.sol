// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title FakeVerifier
  @author Tim Clancy <tim-clancy.gwei>

  A verifier that takes anyone's word: a root is verified once someone vouches
  for it. What a test chain deploys at the verifier's address under
  `FAKE_PROOFS=1`, beside operators whose provers make claims and no proofs
  (`crates/hub/src/fake.rs`), so that operator and replica tests run without
  proving. It answers the one question the hub asks of its verifier
  (`Verifier.verifiedCommitted`). It lives under `test/` and no deployment of
  anything at stake builds it.

  @custom:date December 14th, 2026.
*/
contract FakeVerifier {

  /// The sessions vouched for, by `keccak256(program, publicInput, claim, link)`.
  mapping ( bytes32 => bool ) public vouched;

  /**
    Vouch that the program `program` ran on `publicInput` deferring `claim`, as
    a verification sent in under `link` would have found.

    @param _program The program's name.
    @param _publicInput The public input.
    @param _claim The claim's name.
    @param _link The head of the chain that would pin the proof's chunks.
  */
  function vouch (
    bytes32 _program,
    bytes32 _publicInput,
    bytes32 _claim,
    bytes32 _link
  ) external {
    vouched[keccak256(abi.encode(_program, _publicInput, _claim, _link))] = true;
  }

  /**
    Whether someone has vouched for the session.

    @param _program The program's name.
    @param _publicInput The public input.
    @param _claim The claim's name.
    @param _link The head of the chain that would pin the proof's chunks.

    @return _ Whether the session is vouched for.
  */
  function verifiedCommitted (
    bytes32 _program,
    bytes32 _publicInput,
    bytes32 _claim,
    bytes32 _link
  ) external view returns (bool) {
    return vouched[keccak256(abi.encode(_program, _publicInput, _claim, _link))];
  }
}
