// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Post-Quantum Signature Verifier
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A stateless verifier of one hash-based signature scheme whose public keys and
  messages each fit in two words. Its function is the canonical leanSPHINCS
  verifier's (`ethereum/lean-sphincs`), so that verifier serves as it is,
  unmodified: a 40-byte public key as `PK.seed` and `PK.root`, each 20 bytes at
  the start of its word, and a 40-byte message as its first 32 bytes and then
  its last eight at the start of a word. An account names its verifier and may
  rotate to another, so that a change of scheme or of parameters is a new
  verifier rather than a new account.

  @custom:date December 10th, 2026.
*/
interface IPQVerifier {

  /**
    Check a signature of a message under a public key. A malformed input, a
    signature of the wrong length or a word whose unused bytes are not zero, is
    invalid. An account treats a verifier that reverts as rejecting.

    @param _publicKeySeed The public key's first word.
    @param _publicKeyRoot The public key's second word.
    @param _message The message's first word.
    @param _messageTail The message's second word.
    @param _signature The signature.

    @return _ Whether the signature is valid.
  */
  function verify (
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot,
    bytes32 _message,
    bytes32 _messageTail,
    bytes calldata _signature
  ) external view returns (bool);
}

